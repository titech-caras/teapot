"""Rewriting one component, and the cache of rewritten components."""
from collections import Counter
from dataclasses import asdict
import fcntl
import gc
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile
import gtirb

from teapot.arch.aarch64.value_translation import ValueTranslation
from teapot.arch.riscv64.relocation_audit import audit_branch_relocations
from teapot.arch.riscv64.skipped_anchors import (PRINTER_SKIPPED_SECTIONS, rebind_skipped_anchors,
                                                 remaining_skipped_highs)
from teapot.components.common import dump, reject, require, run, sha
from teapot.components.layout import BRANCH_RANGE, component_executable_span
from teapot.components.conversion import convert_module, order_startup_arrays, rename_private_export_namesakes
from teapot.components.exports import component_bindings, exports
from teapot.components.frontend import frontend_argv, validate_frontend_diagnostics
from teapot.components.identity import link_facts
from teapot.components.targets import for_machine, target_for
from teapot.components.unwind import eh_cfi_entries
from teapot.configs.runtime import SYMBOL_SUFFIX
from teapot.datacls.linked_component import LinkedComponent
from teapot.fault_risc_assembly import emit_fault_risc_scopes, fault_risc_assembler_flags
from teapot.parts import Plan, digests, run_parts, take_over
from teapot.passes.mixins.visitor_pass_mixin import block_order
from teapot.passes.preprocessing.normalize_aarch64_got_anchors_pass import record_got_relocations
from teapot.pipeline import TeapotPipeline, refuse_reserved_names
from teapot.riscv_profile import DEFAULT, PURE, validate_elf_header, validate_flags
from teapot.utils.reproducible import load_ir
from teapot.utils.serialization import compact_for_pprinter, save_pprinter_input


def component_assembler_argv(module, compiler, assembly, output, isa, tag_storage):
    return [compiler, "-c", "-Wa,--fatal-warnings", assembly, "-o", output,
            *(['-mno-relax', '-Wa,-mno-relax'] if isa == 'RISCV64' else []),
            *(['-march=armv8.5-a+memtag'] if tag_storage == 'mte' else []),
            *fault_risc_assembler_flags(module)]


def validate_object(path, component_id, expected_exports, expected_fdes,
                    machine='EM_X86_64', target_identification='software', *,
                    riscv_profile=DEFAULT):
    isa, _ = for_machine(machine)
    target = target_for(isa, target_identification)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == machine and elf.elfclass == 64 and
                elf.little_endian, f"{path}: the assembler did not write a relocatable {machine} object")
        if isa == 'RISCV64':
            validate_flags(elf['e_flags'], riscv_profile)
            if riscv_profile == PURE:
                validate_elf_header(elf)
        table = elf.get_section_by_name(".symtab")
        symbols = {s.name: s for s in table.iter_symbols() if s.name}
        for name in expected_exports:
            symbol = symbols[name]
            require(isinstance(symbol["st_shndx"], int), name)
            section = elf.get_section(symbol["st_shndx"])
            offset = symbol["st_value"]
            require(section.name == target['text_section'], (name, section.name))
            require(section.data()[offset:offset + len(target['marker'])] == target['marker'], (
                "export is missing its full normal-to-transient marker", name))
        for name, flags in ((target['text_section'], 6), (".teapot_transient", 6),
                            (".teapot_component_guards." + component_id, 3)):
            section = elf.get_section_by_name(name)
            require(section is not None and section["sh_flags"] & 7 == flags, (name, section))
        fdes = [entry for entry in eh_cfi_entries(elf, path) if isinstance(entry, FDE)]
        require(len(fdes) >= expected_fdes, "original unwind ranges were not reconstructed")


def printer_options(args, item):
    # --layout: rewritten intervals keep their original addresses while growing, so they can
    # overlap; the pprinter finds function aliases by address and would otherwise print a
    # normal function's .size inside a transient function that shares its address.
    options = ["--policy", "complete", "--shared", "no", "--layout"]
    if item["role"] == "selected" and not args.preserve_selected_lifecycle:
        options += ["--skip-section", ".init", ".fini"]
    return options


LIFT = ("lift.gtirb", "lift/command.json", "lift/stderr", "lift/stdout", "lift/result.json")


def earlier_attempts(cache, key, key_data):
    """The folders of attempts at this entry that failed, the last one first."""
    found = []
    for folder in cache.glob(key + ".building-*"):
        try:
            if json.loads((folder / "key.json").read_text()) == key_data:
                found.append(folder)
        except (OSError, ValueError):  # it failed before the file was complete
            continue
    return sorted(found, key=lambda folder: folder.stat().st_mtime, reverse=True)


def lift_again(args, item, directory, attempts):
    """The lift of a program in parts: that of an attempt that failed, for only the same lift gives the same parts."""
    record = "lift.finished.json"
    for attempt in attempts:
        try:
            if take_over(attempt, directory, json.loads((attempt / record).read_text())):
                break
        except (OSError, ValueError):
            continue
    else:
        run(directory, "lift", frontend_argv(args, item, directory / "lift.gtirb"))
    (directory / record).write_text(json.dumps(digests(directory, LIFT)))


def lift(args, item, directory, attempts=None):
    """Disassemble an input file. The result is the lift and what was read from it before anything is changed.

    attempts: for a program in parts, the folders of the attempts that failed.
    """
    lifted = directory / "lift.gtirb"
    if attempts is None:
        run(directory, "lift", frontend_argv(args, item, lifted))
    else:
        lift_again(args, item, directory, attempts)
    ir = load_ir(lifted)
    require(len(ir.modules) == 1, f"{item['path']}: DDisasm gave {len(ir.modules)} modules")
    module = ir.modules[0]
    value_translation = None
    if item['machine'] == 'EM_AARCH64':  # before the conversion moves anything
        value_translation = ValueTranslation()
        value_translation.plan(module)
    frontend_diagnostics = validate_frontend_diagnostics(
        module, item, (directory / "lift/stderr").read_text(), args.allow_ambiguous_data_pointers)
    cfi = module.aux_data.get("cfiDirectives")
    cfi_starts = {offset.element_id.address + offset.displacement
                  for offset, directives in (cfi.data.items() if cfi else ())
                  if any(directive[0] == ".cfi_startproc" for directive in directives)}
    for fde in item["application_fdes"]:
        require(fde["start"] in cfi_starts, ("unrecovered original unwind range", fde))
    return ir, value_translation, frontend_diagnostics


def refuse_missing_addresses(path, assembly):
    """The printer writes 0 and this comment for a symbol that leads nowhere or into a section that it skips."""
    place = assembly.find("no symbol for address")
    if place >= 0:
        line = assembly[assembly.rfind("\n", 0, place) + 1:assembly.find("\n", place)].strip()
        reject('PRINTED_WITHOUT_ADDRESS', path, f'{assembly.count("no symbol for address")} addresses, first: {line}')


def print_component(args, item, ir, directory):
    """Print and assemble the rewritten component as component.o. The result is the names of the files behind it."""
    module, = ir.modules
    recorded = ["raw.S", "component.o", "compaction.json"]
    # As on the whole-program path. Analysis-only CFG and
    # code-width metadata can otherwise push a large component past protobuf's
    # message-size limit before the pretty-printer ever sees it.
    compact_stats = compact_for_pprinter(ir)
    dump(directory / "compaction.json", asdict(compact_stats))
    print("[teapot] compact component output " + json.dumps(asdict(compact_stats)), flush=True)
    instrumented, expression_sidecar = save_pprinter_input(ir, directory / "instrumented.gtirb")
    recorded.append(instrumented.name)
    printer = [args.pprinter, "--ir", instrumented, "--asm", directory / "raw.S", *printer_options(args, item)]
    if expression_sidecar is not None:
        # Release what is no longer used before the printer restores the
        # expression maps in its own process.
        gc.collect()
        printer += ["--symbolic-expression-sidecar", expression_sidecar]
        dump(directory / "printer-input.json", {
            "ir": instrumented.name, "symbolic_expression_sidecar": expression_sidecar.name,
            "sidecar_required": True, "format": "GTIRBSE1"})
        recorded += [expression_sidecar.name, "printer-input.json"]
    payload = instrumented.with_suffix('.payload')
    if payload.exists():
        printer = [sys.executable, '-m', 'teapot.components.printer_payload', '--ir', instrumented, '--', *printer]
    run(directory, "print", printer)
    if payload.exists():
        receipt = instrumented.with_suffix('.loader.json')
        recorded += [payload.name, receipt.name, json.loads(receipt.read_text())['loader_filename']]
    # The printer emits Teapot's section flags and global guard bounds itself.
    raw_assembly = (directory / "raw.S").read_text()
    refuse_missing_addresses(item['path'], raw_assembly)
    scoped_assembly = emit_fault_risc_scopes(module, raw_assembly)
    assembly = directory / "raw.S"
    if scoped_assembly != raw_assembly:
        assembly = directory / "fault-scoped.S"
        assembly.write_text(scoped_assembly)
        recorded.append(assembly.name)
    isa, _ = for_machine(item['machine'])
    run(directory, "assemble", component_assembler_argv(
        module, args.cc, assembly, directory / "component.o", isa, args.contract.tag_storage))
    return recorded


def name_sections(args, isa, pipeline, component_id):
    """The names that the linker script uses. The result is the number of coverage guards."""
    # Section names are changed only after all passes have run. Final linker
    # bounds include these application sections, never the runtime's .text.
    pipeline.text_section.name = target_for(isa, args.target_identification)['text_section']
    pipeline.guard_section.name = ".teapot_component_guards." + component_id
    guard_count = sum(interval.size for interval in pipeline.guard_section.byte_intervals) // 4
    require(args.contract.emits_coverage(args.instrumentation_options) or guard_count == 0,
            "coverage guards for a runtime without speculative coverage")
    for label in ("__guard_start" + SYMBOL_SUFFIX, "__guard_end" + SYMBOL_SUFFIX):
        symbol, = pipeline.module.symbols_named(label)
        symbol.name = label + "_" + component_id
    return guard_count


def check_skipped_anchors(args, item, module, anchor_rebinds):
    """Refuse an address that the printer would write as 0, and note the printed copies of each rebound one."""
    skipped = PRINTER_SKIPPED_SECTIONS | ({".init", ".fini"} if item["role"] == "selected" and
                                          not args.preserve_selected_lifecycle else frozenset())
    remaining = remaining_skipped_highs(module, skipped)
    if remaining:
        reject('RV64_SKIPPED_PCREL_TARGET', item['path'],
               f'{len(remaining)} PC-relative HI would print as 0, first {remaining[0]}')
    names = {symbol.name for symbol in module.symbols}
    for row in anchor_rebinds:  # the printed copies of each site label (normal and transient)
        row['labels'] = [name for name in (row['label'], row['label'] + SYMBOL_SUFFIX) if name in names]


def component_record(args, item, component_id, own_exports, **facts):
    isa, _ = for_machine(item['machine'])
    return {"component_id": component_id, "role": item["role"], "input_sha256": item["sha256"],
            "allow_runtime_symbol_lookup": item.get("allow_runtime_symbol_lookup", False),
            "allow_ambiguous_data_pointers": args.allow_ambiguous_data_pointers,
            "relocation_complete_data": args.relocation_complete_data,
            "allow_executable_weak_callbacks": args.allow_executable_weak_callbacks,
            "executable_weak_callbacks": sorted(item.get('executable_weak_callbacks', ())),
            **link_facts(args.contract, isa, args.target_identification),
            "exports": sorted(own_exports), "linked_exports": sorted(exports(item, False)),
            "version_namesakes": item.get("version_namesakes", []),
            "coverage": args.contract.emits_coverage(args.instrumentation_options), "liveness": "ddisasm",
            "liveness_contract": "standalone-ddisasm-abi-v1; missing instruction masks all-live", **facts}


def build_parts(args, item, component_id, own_exports, pipeline, count, directory, anchor_rebinds, facts, attempts):
    """The program in several parts (teapot/parts.py). Each becomes an object file of its own."""
    isa, _ = for_machine(item['machine'])
    started = time.monotonic()
    unwound = [next(iter(sorted(pipeline.ir.modules[0].code_blocks_at(fde["start"]), key=block_order)), None)
               for fde in item["application_fdes"]]
    pipeline.prepare()
    plan = Plan(pipeline, count)
    ranges = Counter(plan.part_of_original(block) or 0 for block in unwound if block is not None)
    print(f"[teapot] {plan.count} parts, {len(plan.shared)} places shared between them", flush=True)

    def complete(number, folder):
        part_id = pipeline.linked_component.component_id
        if isa == 'RISCV64':
            check_skipped_anchors(args, item, pipeline.module, anchor_rebinds)
        guard_count = name_sections(args, isa, pipeline, part_id)
        order_startup_arrays(args, pipeline.module, item, 0)
        own = {name for name in own_exports
               if any(isinstance(symbol.referent, gtirb.CodeBlock) for symbol in pipeline.module.symbols_named(name))}
        recorded = print_component(args, item, pipeline.ir, folder)
        validate_object(folder / "component.o", part_id, own, ranges[number], item['machine'],
                        args.target_identification, riscv_profile=args.contract.riscv_profile)
        if isa == 'RISCV64':
            dump(folder / 'branch-range-audit.json', audit_branch_relocations(folder / 'component.o'))
            recorded.append('branch-range-audit.json')
        return {"component_id": part_id, "guard_count": guard_count, "isa": isa, "exports": sorted(own),
                "directory": folder.name, "anchor_labels": [row.get("labels", []) for row in anchor_rebinds],
                "files": {f"{folder.name}/{name}": sha(folder / name) for name in recorded}}

    parts = run_parts(pipeline, plan, args.part_jobs, directory, complete, attempts)
    if isa == 'ARM64':
        size = sum(component_executable_span(dict(cache_path=directory / part["directory"])) for part in parts)
        if size > BRANCH_RANGE and not plan.far:  # they branch directly into each other
            reject('PARTS_BEYOND_BRANCH_RANGE', item['path'],
                   f'{size >> 20} MiB of rewritten code; the parts of an AArch64 program can have {BRANCH_RANGE >> 20}')
    defined = [name for part in parts for name in part["exports"]]
    require(sorted(defined) == sorted(own_exports), "each export has to be in one part")
    for row, *labels in zip(anchor_rebinds, *(part.pop("anchor_labels") for part in parts)):
        row["labels"] = [label for found in labels for label in found]
    files = ["key.json", "selected-version-bindings.json", *LIFT]
    result = component_record(
        args, item, component_id, own_exports, **facts, riscv_anchor_rebinds=anchor_rebinds, parts=parts,
        guard_count=sum(part["guard_count"] for part in parts), rewrite_seconds=time.monotonic() - started,
        files={**{name: sha(directory / name) for name in files},
               **{name: digest for part in parts for name, digest in part.pop("files").items()}})
    dump(directory / "component.json", result)
    return result


def linked_objects(components):
    """The records of the object files that are linked, in this order: components, and the parts of a component."""
    return [{**component, **part, "cache_path": str(Path(component["cache_path"]) / part.get("directory", ""))}
            for component in components for part in component.get("parts", ({},))]


def build_component(args, item, key_data, component_id, selected_symbols, priority, directory):
    parts = key_data.get('context', {}).get('parts', 1) if item['role'] == 'executable' else 1
    attempts = earlier_attempts(args.cache, component_id, key_data) if parts > 1 else None
    dump(directory / "key.json", key_data)
    ir, value_translation, frontend_diagnostics = lift(args, item, directory, attempts)
    module = ir.modules[0]
    isa, _ = for_machine(item['machine'])
    # The complete preflight of TeapotPipeline.run, on the untouched input: the runtime names of the selected mode,
    # the coverage hooks' import rule and the generated-name rule (teapot/pipeline.py: refuse_reserved_names). The
    # conversion below renames versioned symbols and imports from selected libraries to __teapot_selected_version_*
    # and localizes others, which would hide a runtime name from the rewrite's own check (which stays as well).
    refuse_reserved_names(ir, args.instrumentation_options, args.contract, component=True)
    if isa == 'ARM64':
        record_got_relocations(module, item)
    library_tls = convert_module(args, module, item, priority, directory)
    own_exports = exports(item)
    private_namesakes = rename_private_export_namesakes(module, item, own_exports)
    for name in own_exports:
        definitions = [symbol for symbol in module.symbols_named(name)
                       if isinstance(symbol.referent, gtirb.CodeBlock)]
        if len(definitions) != 1 or definitions[0].referent.section.name != ".text":
            raise RuntimeError("selected export is not a uniquely recovered .text entry: " + name)
    anchor_rebinds = []
    compared_end_pointers = key_data.get('context', {}).get('riscv64_compared_end_pointers', False)
    if isa == 'RISCV64':
        # A base the lift bound to a section this printer skips would print as `auipc rd,0`.
        try:
            anchor_rebinds = rebind_skipped_anchors(module, f"__teapot_rv_anchor_{component_id}_",
                                                    compared_end_pointers=compared_end_pointers)
        except ValueError as error:
            reject('RV64_SKIPPED_ANCHOR', item['path'], str(error).removeprefix('RV64_SKIPPED_ANCHOR: '))
    context = LinkedComponent(component_id, selected_symbols, own_exports)
    pipeline = TeapotPipeline(ir, args.instrumentation_options, linked_component=context,
                              runtime_contract=args.contract, value_translation=value_translation)
    if parts > 1:
        return build_parts(args, item, component_id, own_exports, pipeline, parts, directory, anchor_rebinds, dict(
            private_export_namesakes=private_namesakes, library_tls=library_tls,
            frontend_diagnostics=frontend_diagnostics), attempts)
    started = time.monotonic()
    pipeline.run()
    rewrite_seconds = time.monotonic() - started
    if isa == 'RISCV64':
        check_skipped_anchors(args, item, module, anchor_rebinds)
    guard_count = name_sections(args, isa, pipeline, component_id)
    order_startup_arrays(args, module, item, priority)
    del pipeline  # the analyses are done, and the printer needs the memory
    recorded = ["key.json", "selected-version-bindings.json", *LIFT]
    recorded += print_component(args, item, ir, directory)
    validate_object(directory / "component.o", component_id, own_exports, len(item["application_fdes"]),
                    item['machine'], args.target_identification,
                    riscv_profile=args.contract.riscv_profile)
    if isa == 'RISCV64':
        dump(directory / 'branch-range-audit.json', audit_branch_relocations(directory / 'component.o'))
        recorded.append('branch-range-audit.json')
    if args.preserve_selected_lifecycle:
        recorded.append("lifecycle.json")
    result = component_record(
        args, item, component_id, own_exports, private_export_namesakes=private_namesakes, library_tls=library_tls,
        frontend_diagnostics=frontend_diagnostics, riscv_anchor_rebinds=anchor_rebinds, guard_count=guard_count,
        rewrite_seconds=rewrite_seconds, files={name: sha(directory / name) for name in recorded})
    if compared_end_pointers:
        result['riscv64_compared_end_pointers'] = True
    dump(directory / "component.json", result)
    return result


def cached_component(args, item, context, selected_symbols, priority):
    # Provider names/types and dependency bytes affect the binding decision.
    # The executable's own bytes are deliberately not in a *library* key: a
    # different main with the same binding contract can reuse this exact object.
    bindings = component_bindings(item, context)
    context = dict(context, bindings=bindings)
    # Use exactly the contract in the key; never instrument with the larger
    # caller-specific export set and then cache under a narrowed identity.
    selected_symbols = frozenset(name for name, _ in bindings)
    key_data = {"format": "teapot-components-v3", "input_sha256": item["sha256"],
                "module_basename": Path(item["path"]).name,
                "executable_interpositions": sorted(item.get('executable_interpositions', ())),
                "executable_weak_callbacks": sorted(item.get('executable_weak_callbacks', ())),
                "role": item["role"], "priority": priority, "context": context}
    key_data = json.loads(json.dumps(key_data, sort_keys=True))
    key = hashlib.sha256(json.dumps(key_data, sort_keys=True).encode()).hexdigest()
    entry = args.cache / key
    with (args.cache / (key + ".lock")).open("a") as lock:
        # Immutable published entries may be verified by many readers at once.
        # Upgrade only for a miss, then recheck: another writer may have won
        # while flock released the shared lock during the upgrade.
        fcntl.flock(lock, fcntl.LOCK_SH)
        if not entry.exists():
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not entry.exists():
                # Preserve failed attempts, including reused container PIDs.
                temporary = Path(tempfile.mkdtemp(prefix=key + ".building-", dir=args.cache))
                result = build_component(args, item, key_data, key,
                                         selected_symbols, priority, temporary)
                temporary.rename(entry)
                return {**result, "cache_hit": False, "cache_path": str(entry), "input_path": item["path"]}
            fcntl.flock(lock, fcntl.LOCK_SH)
        require(json.loads((entry / "key.json").read_text()) == key_data, "cache key mismatch")
        result = json.loads((entry / "component.json").read_text())
        for name, expected in result["files"].items():
            require(sha(entry / name) == expected, "cached artifact hash mismatch: " + name)
        for part in result.get("parts", ()):
            validate_object(entry / part["directory"] / "component.o", part["component_id"], part["exports"], 0,
                            item['machine'], context.get('target_identification', 'software'))
        if "parts" not in result:
            validate_object(entry / "component.o", key, exports(item), len(item["application_fdes"]),
                            item['machine'], context.get('target_identification', 'software'),
                            riscv_profile=item.get('riscv_profile', DEFAULT))
    return {**result, "cache_hit": True, "cache_path": str(entry), "input_path": item["path"]}
