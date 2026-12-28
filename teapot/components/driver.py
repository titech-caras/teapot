"""The component driver: rewrites a program and its selected libraries, each once, and prepares one link of them.

All components must be linked together with the generated layout and one matching runtime; a rewritten library
cannot be loaded on its own. Results are kept in a cache under a hash of everything that shapes them. Accepted
are the ELF files that inspection.py describes.
"""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import shutil

import gtirb
import gtirb_rewriting
import teapot

from teapot import cli_options
from teapot.arch import get_arch
from teapot.components.closure import validate_closure
from teapot.components.common import dump
from teapot.components.elf_symbols import executable_export_link_flags
from teapot.components.exports import export_bindings
from teapot.components.identity import (contract_identity, dependency_versions, link_facts, native_tool_identity,
                                        portable_identity, pure_cache_identity, python_identity, toolchain_identity,
                                        tree_hash)
from teapot.components.inspection import inspect
from teapot.components.layout import component_layout
from teapot.components.link_objects import build_bti_startup, build_library_tls_adapter, build_lifecycle_dispatcher
from teapot.components.rewrite import cached_component, linked_objects
from teapot.components.targets import for_machine, target_for
from teapot.configs.blacklist import is_blacklisted_function_name
from teapot.configs.runtime import ROB_LEN
from teapot.pipeline import InstrumentationOptions
from teapot.riscv_profile import PURE, final_link_flags, validate_compiler
from teapot.runtime_contract import RuntimeContractError, load_runtime_contract


def parse_arguments():
    parser = argparse.ArgumentParser(prog="python3 -m teapot.components", description=__doc__)
    parser.add_argument("--executable", required=True, type=Path)
    parser.add_argument("--select", action="append", default=[], type=Path)
    parser.add_argument("--external", action="append", default=[], type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--runtime-contract", required=True, type=Path,
                        help="the lib<archive>.contract.json beside the libcheckpoint archive of the final link. Address "
                             "layout, tag storage, RISC-V profile, coverage and nested speculation follow it")
    parser.add_argument("--ddisasm", required=True)
    parser.add_argument("--pprinter", required=True)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--resolve-selected-versions", action="store_true")
    parser.add_argument("--preserve-selected-lifecycle", action="store_true")
    parser.add_argument("--preserve-nonlocal-jumps", action="store_true")
    parser.add_argument("--preserve-weak-imports", action="store_true")
    parser.add_argument("--allow-executable-weak-callbacks", action="store_true", default=False,
                        help="explicitly retain executable weak callbacks after full binding-closure validation")
    parser.add_argument('--allow-runtime-symbol-lookup', action='store_true', default=False,
                        help='allow executable/selected-DSO loader imports; dynamically loaded code stays uninstrumented')
    parser.add_argument('--relocation-complete-data', action='store_true', default=False,
                        help='assert all movable data pointers carry retained relocations; excludes literal-address pointers and stripped inputs')
    parser.add_argument('--allow-ambiguous-data-pointers', action='store_true', default=False,
                        help='explicitly allow unproven heuristic data-pointer guesses; warn and retain diagnostics')
    parser.add_argument('--riscv-materialize-pages', action='store_true', default=False,
                        help='pass this option on to DDisasm: it relocates an AUIPC page as a whole if it is spilled, '
                             'copied or passed on')
    parser.add_argument("--riscv64-compared-end-pointers", action="store_true",
                        help="on RISC-V, take an address in a section that is not printed, and that is only compared "
                             "(the end pointer of a loop), as the end of the data block in front of it")
    parser.add_argument("--parts", type=int, default=1, metavar="N",
                        help="rewrite the program in N parts, each in a process of its own; for programs that need too "
                             "much memory or time in one piece")
    parser.add_argument("--part-jobs", type=int, default=2, metavar="M",
                        help="how many of these processes run at the same time (default 2)")
    cli_options.add_shared_options(parser)
    cli_options.refuse_replaced(parser)
    args = parser.parse_args()
    if not 1 <= args.jobs <= 8:
        parser.error("--jobs must be 1..8")
    if args.parts < 1 or args.part_jobs < 1:
        parser.error("--parts and --part-jobs begin at 1")
    if args.parts > 1 and args.preserve_selected_lifecycle:
        parser.error("--parts does not work with --preserve-selected-lifecycle")
    try:
        args.contract = load_runtime_contract(args.runtime_contract)
    except RuntimeContractError as error:
        parser.error(str(error))
    for option in ("ddisasm", "pprinter", "cc"):
        if shutil.which(getattr(args, option)) is None:
            parser.error(f"--{option}: {getattr(args, option)} is not an executable")
    return parser, args


def tool_identities(args):
    """The tools and libraries that shape the output: with their paths for the record, and as cache key material."""
    tools = {"frontend": {"ddisasm": native_tool_identity(args.ddisasm),
                          "pprinter": native_tool_identity(args.pprinter)},
             "assembler": toolchain_identity(args.cc)}
    tool_key = {"frontend": {name: portable_identity(identity)
                             for name, identity in tools["frontend"].items()},
                "assembler": {name: portable_identity(identity)
                              for name, identity in tools["assembler"].items()},
                "python": python_identity(),
                "dependency_versions": dependency_versions()}
    return tools, tool_key


def main():
    parser, args = parse_arguments()
    source_hashes = {name: tree_hash(Path(package.__file__).resolve().parent)
                     for name, package in (("teapot", teapot), ("rewriting", gtirb_rewriting))}
    # Identify every tool and library that shapes the output, with its shared
    # libraries, before creating --out: an LLVM, assembler or frontend upgrade
    # must not reuse old components, and a failure here leaves nothing behind.
    tools, tool_key = tool_identities(args)
    args.out.mkdir(parents=True, exist_ok=False)
    args.cache.mkdir(parents=True, exist_ok=True)
    dump(args.out / "tools.json", tools)
    conversion_options = {name: getattr(args, name) for name in (
        "resolve_selected_versions", "preserve_selected_lifecycle",
        "preserve_nonlocal_jumps", "preserve_weak_imports", "allow_executable_weak_callbacks", "allow_runtime_symbol_lookup")}
    profile = args.contract.riscv_profile
    if profile == PURE:
        dump(args.out / 'riscv-compiler.json', validate_compiler(args.cc))
        conversion_options['riscv_profile'] = profile
    executable = inspect(args.executable, "executable", **conversion_options)
    isa, target = for_machine(executable['machine'])
    target_for(isa, args.target_identification)
    args.instrumentation_options = InstrumentationOptions(**cli_options.shared_fields(args))
    # Once, before any cache lookup: a cached component skips the pipeline and
    # with it the rewrite-time check against this runtime.
    from gtirb_rewriting.abi import _ABIS
    probe = get_arch(gtirb.Module(name="contract-check", isa=getattr(gtirb.Module.ISA, isa)))
    try:
        args.contract.check(probe, probe.register_abi(_ABIS), args.instrumentation_options)
    except RuntimeContractError as error:
        parser.error(str(error))
    selected = [inspect(path, "selected", **conversion_options,
                executable_weak_callbacks=executable["executable_weak_callbacks"]) for path in args.select]
    external = [inspect(path, "external", riscv_profile=profile) for path in args.external]
    order = validate_closure(executable, selected, external)
    args.selected_sonames = {item["soname"] for item in selected}
    bindings = export_bindings(executable, selected, external)
    selected_symbols = frozenset(name for name, owner in bindings)
    if any(is_blacklisted_function_name(name) for name in selected_symbols):
        raise RuntimeError("selected exports include an uninstrumented/trusted startup entry")
    context = {**source_hashes, "bindings": sorted(bindings),
               "selected_libraries": sorted((item["soname"], item["sha256"]) for item in selected),
               "external_libraries": sorted((item["soname"], item["sha256"]) for item in external),
               **tool_key,
               "runtime_contract": contract_identity(args.contract),
               "options": asdict(args.instrumentation_options), "ROB_LEN": ROB_LEN,
               "target_identification": args.target_identification,
               "liveness_contract": "standalone-ddisasm-abi-v1",
               "conversion_options": conversion_options,
               "allow_runtime_symbol_lookup": args.allow_runtime_symbol_lookup,
               "allow_ambiguous_data_pointers": args.allow_ambiguous_data_pointers,
               "relocation_complete_data": args.relocation_complete_data,
               "dift_layout": args.contract.abi['dift.layout'], 'isa': isa}
    if profile == PURE:
        context.update(pure_cache_identity())
    if args.riscv64_compared_end_pointers:
        context['riscv64_compared_end_pointers'] = True
    if args.riscv_materialize_pages:
        context['riscv_materialize_pages'] = True
    if args.parts > 1:
        context['parts'] = args.parts
    dump(args.out / "inputs.json", {"executable": executable, "selected": selected, "external": external})
    # Do the expensive reusable library work first. Keep final link order main,
    # then selected libraries, independently of the order of cache population.
    libraries = [cached_component(args, item, context, selected_symbols,
                                  100 + order.index(item["soname"])) for item in selected]
    components = [cached_component(args, executable, context, selected_symbols, 0)] + libraries
    link_support = []
    if args.preserve_selected_lifecycle:
        objects = [Path(component["cache_path"]) / "component.o" for component in components]
        link_support.append(build_lifecycle_dispatcher(args, objects[0], objects[1:], order).name)
    if args.target_identification == 'aarch64-bti-pac':
        link_support.append(build_bti_startup(args).name)
    tls_adapter = build_library_tls_adapter(args, selected)
    if tls_adapter:
        link_support.append(tls_adapter.name)
    pieces = linked_objects(components)
    layout = component_layout(pieces, args.target_identification, executable.get("tls_layout"))
    (args.out / "layout.ld").write_text(layout)
    total_guards = sum(component['guard_count'] for component in components)
    required_linker_flags = executable_export_link_flags(executable)
    if isa == 'ARM64':
        required_linker_flags.append('--emit-relocs')
    for index, piece in enumerate(pieces):
        shutil.copyfile(Path(piece["cache_path"]) / "component.o",
                        args.out / ("component-{:03d}.o".format(index)))
    dump(args.out / "components.json", {"components": components, "total_guards": total_guards,
                                       "allow_runtime_symbol_lookup": args.allow_runtime_symbol_lookup,
                                       "runtime_lookup_limitations": (
                                           "loaded modules are uninstrumented; merged selected definitions need not be discoverable"
                                           if args.allow_runtime_symbol_lookup else "no alternate runtime symbol lookup"),
                                       "allow_ambiguous_data_pointers": args.allow_ambiguous_data_pointers,
                                       "relocation_complete_data": args.relocation_complete_data,
                                       **link_facts(args.contract, isa, args.target_identification),
                                       "runtime_contract": contract_identity(args.contract),
                                       "link_support": link_support,
                                       **({'required_linker_flags': required_linker_flags}
                                          if required_linker_flags else {}),
                                       **({'riscv_final_link_requirements': {
                                           'status': 'required_not_linked',
                                           'profile': profile,
                                           'compiler_driver_flags': final_link_flags(profile)}}
                                          if isa == 'RISCV64' else {}),
                                       "status": "objects_ready_final_link_and_behavior_not_yet_verified"})
    print(json.dumps({"components": len(components), "cache_hits": sum(c["cache_hit"] for c in components),
                      "allow_runtime_symbol_lookup": args.allow_runtime_symbol_lookup,
                      "allow_ambiguous_data_pointers": args.allow_ambiguous_data_pointers,
                      "relocation_complete_data": args.relocation_complete_data,
                      "total_guards": total_guards}), flush=True)
