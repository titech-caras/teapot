import gc
from dataclasses import dataclass
from typing import Optional

import gtirb
from capstone import CS_GRP_CALL
from gtirb_rewriting.decoder import GtirbInstructionDecoder
from teapot.utils.decoder import CachedGtirbInstructionDecoder
from gtirb_rewriting import PassManager
from gtirb_rewriting.abi import _ABIS

from teapot.arch import get_arch
from teapot.configs.blacklist import wrapper_destinations
from teapot.configs.runtime import (
    ASAN_TAG_STORAGE_MTE, ASAN_TAG_STORAGE_SHADOW, COVERAGE_HOOK_SYMBOLS, is_generated_name)
from teapot.passes.common.asan_stack_pass import AsanStackPass
from teapot.passes.common.insert_checkpoints_pass import InsertCheckpointsPass
from teapot.passes.preprocessing.create_trampolines_pass import CreateTrampolinesPass
from teapot.passes.preprocessing.dift_ext_call_pass import DiftExtCallPass, ExternalCallTags
from teapot.passes.preprocessing.import_symbols_pass import ImportSymbolsPass
from teapot.passes.preprocessing.normalize_data_block_alignment_pass import (
    NormalizeDataBlockAlignmentPass,
)
from teapot.passes.text.indirect_targets import potential_indirect_targets, unsymbolized_data_targets
from teapot.passes.text.text_indirect_branch_transform_pass import TextIndirectBranchTransformPass
from teapot.passes.text.text_initialize_library_pass import TextInitializeLibraryPass
from teapot.passes.text.text_skipped_transform_restore_pass import TextSkippedTransformRestorePass
from teapot.passes.transient.indirect_branch_check_pass import (
    TransientIndirectBranchCheckDestPass, TransientIndirectTargetPolicyPass,
)
from teapot.passes.transient.gadget_policy.store import TransientStorePolicyPass
from teapot.passes.transient.transient_coverage import TransientCoveragePass
from teapot.passes.transient.transient_insert_restore_points_pass import TransientInsertRestorePointsPass
from teapot.preprocess.copy_section import (
    SHF_ALLOC,
    SHF_WRITE,
    SHT_PROGBITS,
    copy_elf_section_properties,
    copy_section,
    create_section_bounds,
    set_elf_section_properties,
)
from teapot.preprocess.contract_record import add_contract_record
from teapot.preprocess.create_guards import create_guards
from teapot.preprocess.integral_code_targets import normalize_integral_code_targets
from teapot.preprocess.unused_dynamic_anchors import remove_unused_dynamic_anchors
from teapot.preprocess.runtime_names import refuse_runtime_names, rename_local_runtime_symbols
from teapot.preprocess.printable_names import rename_unprintable_symbols
from teapot.runtime_exports import runtime_owned_names
from teapot.liveness import LivenessMetadataError, LiveRegisterManager
from teapot.modes import validate_options
from teapot.rewrite_state import RewriteState
from teapot.utils.layout import (
    TEAPOT_SECTION_ALIGNMENT, DeterministicLayoutPass, remember_input_order, set_interval_alignment)

ARCH_INFO_AUX_TYPE = "mapping<string,string>"
AARCH64_MTE_ARCH_FEATURE = "mte"

_TLS_SYMBOL_ATTRIBUTES = {
    gtirb.SymbolicExpression.Attribute.TLS,
    gtirb.SymbolicExpression.Attribute.TLSGD,
    gtirb.SymbolicExpression.Attribute.TLSLD,
    gtirb.SymbolicExpression.Attribute.TLSLDM,
    gtirb.SymbolicExpression.Attribute.TLSCALL,
    gtirb.SymbolicExpression.Attribute.TLSDESC,
    gtirb.SymbolicExpression.Attribute.TPREL,
    gtirb.SymbolicExpression.Attribute.TPOFF,
    gtirb.SymbolicExpression.Attribute.DTPREL,
    gtirb.SymbolicExpression.Attribute.DTPOFF,
    gtirb.SymbolicExpression.Attribute.DTPMOD,
    gtirb.SymbolicExpression.Attribute.NTPOFF,
    gtirb.SymbolicExpression.Attribute.GOTNTPOFF,
    gtirb.SymbolicExpression.Attribute.INDNTPOFF,
    gtirb.SymbolicExpression.Attribute.TLSLDO,
}


def _integral_tls_symbol_values(module: gtirb.Module):
    """Capture integral TLS symbols that layout must not turn into labels."""
    symbols = {}
    for byte_interval in module.byte_intervals:
        for expression in byte_interval.symbolic_expressions.values():
            if not expression.attributes.intersection(_TLS_SYMBOL_ATTRIBUTES):
                continue
            for symbol in expression.symbols:
                if symbol.value is not None:
                    symbols[symbol] = symbol.value
    return tuple(symbols.items())


def _restore_integral_symbol_values(symbol_values):
    # gtirb-layout assigns integral symbols to blocks when their numeric value
    # happens to fall in a laid-out interval.  That is invalid for TLS offsets:
    # their value is relative to the thread pointer, not a module address.
    for symbol, value in symbol_values:
        symbol.value = value


def _export_static_dso_handle(module):
    """Expose the CRT object for atexit newly linked from libc_nonshared."""
    symbols = list(module.symbols_named('__dso_handle'))
    if not symbols:
        return  # Do not invent a missing CRT definition; the link still refuses it.
    info = module.aux_data['elfSymbolInfo'].data
    if len(symbols) != 1 or info.get(symbols[0], (None, None))[1] != 'OBJECT':
        raise ValueError('static __dso_handle must be one CRT OBJECT definition')
    symbol, entry = symbols[0], info[symbols[0]]
    if not isinstance(symbol.referent, gtirb.DataBlock) or symbol.at_end:
        raise ValueError('static __dso_handle must name its CRT data')
    if entry[2] == 'LOCAL':
        info[symbol] = (entry[0], entry[1], 'GLOBAL', 'HIDDEN', entry[4])


def _add_arch_feature(module: gtirb.Module, feature: str):
    aux_data = module.aux_data.get("archInfo")
    if aux_data is None:
        aux_data = gtirb.AuxData({}, ARCH_INFO_AUX_TYPE)
        module.aux_data["archInfo"] = aux_data

    features = set(aux_data.data.get("features", "").replace(",", " ").split())
    features.add(feature)
    aux_data.data["features"] = " ".join(sorted(features))


@dataclass(frozen=True)
class InstrumentationOptions:
    assume_private_jump_tables: bool = False
    enable_dift: bool = True
    eager_transient_dift: bool = False
    enable_asan: bool = True
    enable_gadgets: bool = True
    enable_memlog: bool = True
    enable_checkpoints: bool = True
    enable_nested_speculation: bool = False
    enable_indirect_transform: bool = True
    enable_indirect_check: bool = True
    enable_conditional_branch_relax: bool = True
    enable_mem_operand_gadgets: bool = True
    enable_port_gadgets: bool = True
    enable_gadget_asan_check: bool = True
    aarch64_tag_storage: str = ASAN_TAG_STORAGE_SHADOW
    target_identification: str = "software"
    debug_source: Optional[str] = None
    conservative_flags: bool = False
    force_checkpoint_df: bool = False
    x64_vector_state: str = 'auto'
    # Internal, training-only API. No CLI/backend activation in this stage.
    enable_fault_training: bool = False
    enable_fault_publishing: bool = False
    # None distinguishes an omitted option from an explicit zero without nesting.
    nested_density: Optional[int] = None
    # Rewrite-time fault-continue (both default off; byte-identical output off).
    enable_fault_continue: bool = False
    enable_fault_continue_secret_indirect: bool = False
    enable_transient_store_guard: bool = False
    enable_transient_store_guard_gated: bool = False
    aarch64_narrow_table_islands: bool = False
    aarch64_value_translation: bool = False


def runtime_imports(arch, runtime_contract, options=None):
    """The runtime names Teapot's code refers to, which ImportSymbolsPass imports."""
    symbols = [*arch.checkpoint_lib_symbols(), runtime_contract.anchor]
    if runtime_contract.shadow_mapping_enforcement:
        symbols += ["teapot_shadow_registry", "teapot_shadow_registry_count",
                    "teapot_shadow_mapping_ready", "teapot_shadow_register_owned", "memory_history"]
    if options is not None and options.enable_transient_store_guard:
        from teapot.passes.transient.gadget_policy.store import GUARD_SYMBOLS
        symbols += [*GUARD_SYMBOLS, "restore_checkpoint_SIGSEGV"]
    return symbols


def runtime_names(arch, runtime_contract, options):
    """Every name by which the rewritten program refers to the runtime, which the program must not use: the
    imports and the wrappers DiftExtCallPass redirects external calls to."""
    return [*runtime_imports(arch, runtime_contract, options),
            *wrapper_destinations(options.enable_dift, runtime_contract.shadow_mapping_enforcement).values()]


def refuse_reserved_names(ir: gtirb.IR, options: "InstrumentationOptions", runtime_contract,
                          component: bool = False) -> None:
    """Rename LOCAL runtime definitions, then refuse remaining uses of runtime or generated names
    (teapot/preprocess/runtime_names.py): the runtime names of the mode the options select, the
    coverage hooks' import rule, the four public weak annotation fallbacks and the generated-name rule.
    TeapotPipeline.run does this before anything else.
    The component driver also does it on its untouched input, since its converter renames and localizes symbols
    before the rewrite (experiments/reusable_libraries/rewrite_components.py)."""
    arch = get_arch(ir.modules[0])
    mode = validate_options(options, arch.name, component=component)
    if mode.architecture is not None:
        arch = mode.architecture()
    # The import list is not the runtime's full namespace: internal/hidden and
    # optional-mode globals are owned too. Preserve the established diagnostics
    # for generated names, which the same refusal call already checks below.
    owned = runtime_owned_names()
    names = [*runtime_names(arch, runtime_contract, options),
             *(name for name in owned if not is_generated_name(name))]
    for module in ir.modules:
        rename_local_runtime_symbols(module, [*names, *owned])
        refuse_runtime_names(module, names, interfaces=COVERAGE_HOOK_SYMBOLS, generated=is_generated_name)


class TeapotPipeline:
    def __init__(self, ir: gtirb.IR, dift_layout_name=None,
                 options: InstrumentationOptions = InstrumentationOptions(), *,
                 linked_component=None, runtime_contract=None, fault_training_sites=(), fault_training_threshold=2,
                 riscv_profile="lp64d", narrow_table_candidates=None, narrow_table_leave_unclaimed=(),
                 value_translation=None):
        self.ir = ir
        self.dift_layout_name = dift_layout_name
        self.options = options
        if narrow_table_candidates is not None and not options.aarch64_narrow_table_islands:
            raise ValueError('--aarch64-narrow-table-islands-assume-unproved requires --aarch64-narrow-table-islands')
        self.narrow_table_candidates = narrow_table_candidates
        if narrow_table_leave_unclaimed and narrow_table_candidates is None:
            raise ValueError('leave_unclaimed_fields requires --aarch64-narrow-table-islands-assume-unproved')
        self.narrow_table_leave_unclaimed = frozenset(narrow_table_leave_unclaimed)
        # Planned on the fresh lift (teapot/arch/aarch64/value_translation.py).
        if (value_translation is not None) != options.aarch64_value_translation:
            raise ValueError('--aarch64-value-translation needs its plan, made before anything moves code')
        self.value_translation = value_translation
        self.linked_component = linked_component
        self.fault_training_sites = tuple(fault_training_sites)
        self.fault_training_threshold = fault_training_threshold
        # --fault-continue: {input number: capture slot of a store's address} (lazy_dift).
        self.fault_continue_slots = {}
        self.fault_continue_replayed = set()
        # The libcheckpoint archive this rewrite will be linked with, as
        # teapot.runtime_contract.load_runtime_contract read it.
        self.runtime_contract = runtime_contract
        from teapot.riscv_profile import profile_name
        self.riscv_profile = profile_name(riscv_profile)
        self.reg_manager = None
        self.component_guard_base = None
        self.checkpoint_df_blocks = set()
        self.checkpoint_vector_cases = None
        self.checkpoint_site_indices = {}
        self.rv_retry_loops = ()
        self.vector_state = None
        self.transient_section = None
        self.text_section_start_symbol = self.text_section_end_symbol = None
        self.transient_section_start_symbol = self.transient_section_end_symbol = None
        self.local_section_bounds = ()
        # The results passes hand to later passes; a fresh one per run.
        self.state = RewriteState()

    def run(self):
        from teapot.riscv_profile import RiscvProfileError
        if self.riscv_profile == "lp64-pure" and (self.options.enable_fault_training or
                                                  self.options.enable_fault_publishing):
            raise RiscvProfileError("lp64-pure adaptive fault prechecks are not yet supported: "
                                    "the pure profile has no adaptive backend")
        if not self.options.enable_fault_publishing and self.options.enable_fault_training != bool(self.fault_training_sites):
            raise ValueError("training-only mode requires explicit fault/stub symbol pairs; no backend yet")
        if self.options.enable_fault_publishing and (not self.options.enable_fault_training or self.fault_training_sites):
            raise ValueError("publisher mode owns its sites and requires fault training")
        self.state = RewriteState()
        # Decoded instructions are cached by block UUID, which survives loading
        # the same IR again: start each rewrite without another one's entries.
        CachedGtirbInstructionDecoder.cache.clear()
        if not self.options.enable_indirect_transform:
            for product in (self.state.text_targets, self.state.direct_entry_pads,
                            self.state.potential_targets, self.state.flags_dead_blocks):
                product.disable("--disable-indirect-transform")
        if self.options.debug_source is not None and len(self.ir.modules) != 1:
            raise ValueError("source-line preservation requires one ELF module")
        # GTIRB allows an edge without a label, but the passes read every edge's
        # type and directness.
        unlabeled = sum(1 for edge in self.ir.cfg if edge.label is None)
        if unlabeled:
            raise ValueError(f"{unlabeled} CFG edge(s) without a label; Teapot needs each "
                             "edge's type and directness")
        self.module = self.ir.modules[0]
        # Before anything changes: later layouts keep the input's section order.
        remember_input_order(self.module)
        self.arch = get_arch(self.module)
        if self.linked_component is not None and len(self.ir.modules) != 1:
            raise ValueError("separate component rewriting requires one ELF module")
        # The mode table (teapot/modes.py) checks the options once, here.
        self.mode = validate_options(self.options, self.arch.name, component=self.linked_component is not None)
        if self.mode.architecture is not None:
            self.arch = self.mode.architecture()
        if self.value_translation is not None:
            if self.arch.name != 'aarch64' or self.options.aarch64_narrow_table_islands:
                raise ValueError('--aarch64-value-translation requires AArch64 without islands')
            object.__setattr__(self.arch, 'value_translation', True)
        self.narrow_table_islands = None
        if self.options.aarch64_narrow_table_islands:
            if self.arch.name != 'aarch64':
                raise ValueError('--aarch64-narrow-table-islands requires AArch64')
            from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
            self.narrow_table_islands = NarrowTableIslands(self.arch.MAGIC_WORDS, self.narrow_table_candidates,
                                                           self.narrow_table_leave_unclaimed)
            object.__setattr__(self.arch, "narrow_table_islands", self.narrow_table_islands)
        object.__setattr__(self.arch, "assume_private_jump_tables", self.options.assume_private_jump_tables)
        object.__setattr__(self.arch, "hashed_nested", self.options.enable_nested_speculation)
        from teapot.riscv_profile import PURE
        if self.riscv_profile == PURE:
            if self.arch.name != "riscv64":
                raise RiscvProfileError("lp64-pure requires RV64")
            object.__setattr__(self.arch, "riscv_profile", PURE)
        if self.runtime_contract is None:
            raise ValueError("select the runtime this rewrite will be linked with: the "
                             "lib<archive>.contract.json of its libcheckpoint archive (--runtime-contract)")
        # Before anything is rewritten: the program must not use the names by
        # which the rewrite refers to the runtime, or those of the symbols it
        # generates (teapot/preprocess/runtime_names.py).
        refuse_reserved_names(self.ir, self.options, self.runtime_contract,
                              component=self.linked_component is not None)
        renamed = rename_unprintable_symbols(self.module)
        if renamed:
            print(f"[teapot] symbols with unprintable names renamed: {renamed}", flush=True)
        self.abi = self.arch.register_abi(_ABIS)
        # Before anything is rewritten: the runtime must match what Teapot emits
        # and provide what the options need. Its DIFT layout is the rewrite's.
        self.contract_requirements, self.dift_layout = self.runtime_contract.check(
            self.arch, self.abi, self.options, self.dift_layout_name,
            **(dict(riscv_profile=self.riscv_profile) if self.riscv_profile == PURE else {}))
        print(f"[teapot] speculative coverage: "
              f"{'pushed' if self.runtime_contract.emits_coverage(self.options) else 'none'} "
              f"(runtime coverage mode {int(self.runtime_contract.coverage)})", flush=True)
        if self.options.aarch64_tag_storage == ASAN_TAG_STORAGE_MTE:
            _add_arch_feature(self.module, AARCH64_MTE_ARCH_FEATURE)
        self.text_section = [section for section in self.module.sections if section.name == ".text"][0]
        self.decoder = CachedGtirbInstructionDecoder(self.module.isa)
        if self.value_translation is not None:
            self.value_translation.emit(self.module)
        remove_unused_dynamic_anchors(self.module)
        if self.arch.name == "aarch64":
            # Before any CFG consumer: LLVM 32-bit jump tables the lift left as raw offsets.
            from teapot.arch.aarch64.dest32_tables import recover_dest32_tables
            recovered = recover_dest32_tables(self.module, self.decoder)
            print(f"[teapot] AArch64 32-bit jump tables recovered: {recovered}", flush=True)
        rebound = normalize_integral_code_targets(self.module, self.decoder, self.arch)
        print(f"[teapot] integral direct transfers rebound: {rebound}", flush=True)
        unsupported = self.arch.unsupported_instructions(self.text_section, self.decoder)
        if unsupported:
            raise ValueError(f"module {self.module.name!r} uses {len(unsupported)} pointer-authenticated calls or "
                             f"returns the lift does not mark as such ({', '.join(unsupported[:5])}): their "
                             "return sites would get no marker. Teapot supports the hint forms "
                             "(PACIASP/AUTIASP, as -mbranch-protection emits them) and BL/BLR/RET")
        self.checkpoint_df_blocks, self.vector_state = set(), None
        if self.arch.name == 'x64':
            from teapot.arch.x64.checkpoint_state import df_checkpoint_blocks, vector_state
            self.checkpoint_df_blocks = df_checkpoint_blocks(self.module, self.decoder, self.abi)
            self.vector_state = vector_state(self.options.x64_vector_state)
            print(f'[teapot] x64 vector state: {self.vector_state}; '
                  f'DF-sensitive blocks: {len(self.checkpoint_df_blocks)}', flush=True)
        # Teapot's manager refuses a lift without DDisasm's validated masks under
        # the flag rule (teapot/liveness.py); there is no analysis to fall back to.
        self.reg_manager = LiveRegisterManager(
            self.module, self.abi, self.decoder, conservative_flags=self.options.conservative_flags)
        self._count_liveness_coverage()
        if self.arch.name == 'x64':
            from teapot.arch.x64.checkpoint_state import vector_checkpoint_cases
            self.checkpoint_vector_cases = vector_checkpoint_cases(
                self.module, self.reg_manager, self.options.x64_vector_state)
        if self.options.enable_indirect_transform:
            self._find_potential_indirect_targets()
        if self.linked_component is not None:
            # A standalone ELF is analyzed at ABI boundaries. Preserve its
            # masks, including genuinely live arguments/results; do not
            # replace them with the liveness of a particular linked caller
            # or force every register live. Missing masks remain all-live
            # in LiveRegisterManager, as for ordinary instrumentation.
            print("[teapot] component liveness: standalone DDisasm ABI masks; "
                  "missing masks remain all-live", flush=True)

        source_lines = None
        if self.options.debug_source is not None:
            # No imports, metadata or extra rewrite rounds on the default path.
            from teapot.debug_lines import SourceLines
            source_lines = SourceLines(self.module, self.options.debug_source,
                                       self.arch.name, self.decoder)

        self._run_normalize_passes()
        self._split_outside_conditional_branches()
        self.rv_retry_loops = ()
        if self.arch.name == "riscv64":
            from teapot.arch.riscv64.lrsc import retry_loops
            self.rv_retry_loops = retry_loops(self.text_section, self.decoder)
            self.rv_retry_code = [b"".join(block.contents for block in loop.blocks)
                                  for loop in self.rv_retry_loops]
            object.__setattr__(self.arch, "lrsc_heads",
                               {loop.blocks[0].uuid for loop in self.rv_retry_loops})
            object.__setattr__(self.arch, "lrsc_blocks",
                               {block.uuid for loop in self.rv_retry_loops for block in loop.blocks})
            print(f"[teapot] preserved RV64 LR/SC loops: {len(self.rv_retry_loops)}", flush=True)
        if self.narrow_table_islands and self.narrow_table_islands.insertions:
            manager = PassManager()
            manager.add(self.narrow_table_islands)
            self._run_pass_manager(manager, 'narrow table base registers')
        self._create_instrumentation_sections()
        self._run_pad_passes()
        if self.rv_retry_loops:
            object.__setattr__(self.arch, "lrsc_copy_blocks", {
                self.text_transient_mapping.code_blocks_map[uuid].uuid
                for uuid in self.arch.lrsc_blocks
            })
        self.checkpoint_df_blocks |= {
            self.text_transient_mapping.code_blocks_map[uuid].uuid
            for uuid in tuple(self.checkpoint_df_blocks)
            if uuid in self.text_transient_mapping.code_blocks_map}
        if self.checkpoint_vector_cases is not None:
            self.checkpoint_vector_cases.update({
                self.text_transient_mapping.code_blocks_map[uuid].uuid: case
                for uuid, case in tuple(self.checkpoint_vector_cases.items())
                if uuid in self.text_transient_mapping.code_blocks_map})
        self._run_preprocess_passes()
        self._run_dift_ext_call_passes()

        if self.arch.run_text_passes_before_transient():
            self._run_text_passes()

        self._run_transient_passes()

        if not self.arch.run_text_passes_before_transient():
            self._run_text_passes()

        # Anchor the pads after every pass that writes to the copy: an indirect
        # branch must land on the marker, not on the guard push, memory logging
        # or landing restore those passes insert at the copy's block starts.
        # The move is size-neutral, so the relaxers still see the final layout.
        # RISC-V inserts late landing entries at copy block starts, so its pads
        # are anchored after them; the AArch64 branch relaxer edits raw byte
        # intervals and must not be followed by a rewriting context, so its
        # pads are anchored before it.
        if not self.arch.needs_late_text_checkpoints():
            self._run_anchor_passes()
        # Once the copy is complete, and its pads are at its block starts: an
        # unanchored pad sits between the patches at a block's start and the
        # others. Before the relaxers, which must see the final layout.
        self._run_transient_coalescing_passes()

        if self.narrow_table_islands:
            self.narrow_table_islands.emit(self.module, require_marked_targets=self.options.enable_indirect_transform)

        if self.options.target_identification == 'aarch64-bti-pac':
            # Outline before the in-place branch relaxer grows joined byte
            # intervals. A later rewriting context would see stale interior
            # alignment residues; final layout belongs to the printer.
            self.arch.outline_native_landings(self)
        if self.options.enable_conditional_branch_relax and self.arch.needs_conditional_branch_relax():
            integral_tls_symbols = _integral_tls_symbol_values(self.module)
            try:
                self.arch.relax_conditional_branches(
                    self.module, direct_pads=self.state.direct_entry_pads.get(
                        "the conditional-branch relaxer", disabled={}))
            finally:
                _restore_integral_symbol_values(integral_tls_symbols)
                self._refresh_register_analysis()

        if self.arch.needs_late_text_checkpoints():
            self._run_late_text_checkpoint_passes()
            self._run_anchor_passes()
        # Software mode needs no layout: its indirect-target check tests only
        # the marker pair, so the linker may place the copy anywhere.
        if self.options.target_identification == "aarch64-bti-pac":
            self.arch.finalize_bti_layout(self)
        fault_sites = None
        fault_continue_table = None
        if self.options.enable_fault_publishing:
            if self.arch.name == "x64":
                from teapot.preprocess.fault_windows import add_fault_windows
                fault_sites = add_fault_windows(self.module, self.transient_section, self.local_section_bounds[2:],
                                               threshold=self.fault_training_threshold, marker=self.arch.nop_bytes)
            else:
                from teapot.preprocess.fault_risc_windows import add_risc_fault_windows
                fault_sites = add_risc_fault_windows(self.module, self.transient_section, self.local_section_bounds[2:],
                    self.reg_manager, self.arch.name, threshold=self.fault_training_threshold, marker=self.arch.nop_bytes)
        if self.options.enable_fault_continue:
            from teapot.preprocess.fault_continue import add_fault_continue_table
            result = add_fault_continue_table(
                self.module, self.transient_section, self.decoder, self.arch, self.abi,
                secret_indirect=self.options.enable_fault_continue_secret_indirect,
                slots=self.fault_continue_slots, replayed=self.fault_continue_replayed)
            if result is not None:
                fault_continue_table, site_count, gen_count = result
                print(f"[teapot] fault-continue sites: {site_count} ({gen_count} instrumentation)",
                      flush=True)
        self._pin_section_bounds()
        self._verify_target_markers()
        if self.rv_retry_loops:
            from collections import Counter
            from teapot.arch.riscv64.lrsc import retry_loops
            preserved = Counter(b"".join(block.contents for block in loop.blocks)
                                for loop in retry_loops(self.text_section, self.decoder))
            if Counter(self.rv_retry_code) - preserved:
                raise ValueError("rewriting changed an RV64 LR/SC retry loop")
        if source_lines is not None:
            source_lines.finish(GtirbInstructionDecoder(self.module.isa))
        # Last: a new section without addresses, after every rewrite.
        if self.options.enable_fault_training and not self.options.enable_fault_publishing:
            from teapot.preprocess.fault_sites import add_fault_site_table
            # The internal API accepts input symbols: resolve their derived
            # copy symbols only now, after all instruction motion. Component
            # metadata uses LOCAL bounds, never the link-wide external bounds.
            pairs = tuple((*(self.text_transient_mapping.symbols_map.get(symbol.uuid, symbol)
                             for symbol in site[:3]), site[3]) for site in self.fault_training_sites)
            fault_sites = add_fault_site_table(
                self.module, pairs, self.fault_training_threshold, *self.local_section_bounds[2:])
        if self.linked_component is None:
            _export_static_dso_handle(self.module)
        add_contract_record(self.module, self.runtime_contract, self.contract_requirements, self.options,
                            self.linked_component.component_id if self.linked_component is not None else None,
                            fault_sites=fault_sites, fault_continue_table=fault_continue_table)

    def runtime_imports(self):
        """The runtime names Teapot's code refers to, which ImportSymbolsPass imports (runtime_imports)."""
        return runtime_imports(self.arch, self.runtime_contract, self.options)

    def runtime_names(self):
        """The names the program must not use (runtime_names)."""
        return runtime_names(self.arch, self.runtime_contract, self.options)

    def _count_liveness_coverage(self):
        """Count what stays all-live: instructions without a mask, discarded entries.

        Both are safe, since every register stays live there; the count says how
        many there are (the A2 coverage ledger found none on the evaluation
        corpus). Teapot's manager has already refused unusable tables.
        """
        manager = self.reg_manager
        masks = manager.masks
        instructions = missing = 0
        for block in self.text_section.code_blocks:
            if not block.size:
                continue
            for instruction in self.decoder.get_instructions(block):
                instructions += 1
                if block.address is None or gtirb.Offset(
                        block, instruction.address - block.address) not in masks:
                    missing += 1
        print(f"[teapot] live-register masks: {instructions} original instructions, {missing} without "
              f"a mask (all-live), {manager.discarded} invalid entries discarded", flush=True)

    def _pin_section_bounds(self):
        """Put the section bounds back at their intervals' ends.

        They are zero-size labels. gtirb-rewriting can place code inserted at a
        section's first block in front of or behind such a label, depending on
        set order, so the start bound could exclude that code in one run and
        not in the next. Component bounds are external symbols and stay as
        they are; the local ones, unused there, are pinned as well.
        """
        current = (self.text_section_start_symbol, self.text_section_end_symbol,
                   self.transient_section_start_symbol, self.transient_section_end_symbol)
        for symbols in (current, self.local_section_bounds):
            for symbol, at_end in zip(symbols, (False, True, False, True)):
                block = symbol.referent if symbol is not None else None
                if (isinstance(block, gtirb.CodeBlock) and not block.size and
                        block.byte_interval is not None):
                    block.offset = block.byte_interval.size if at_end else 0

    def _verify_target_markers(self):
        """Fail closed unless every padded target still starts with its marker.

        Passes after the pad passes insert code at block starts, and the anchor
        pass finds displaced copy pads by their bytes. Check the end state:
        each symbol of a normal-text block padded at its start, and each padded
        block of the copy, must name the marker pair.
        """
        markers = {bytes(self.arch.nop_bytes)}
        words = tuple(self.arch.transient_pad_words())
        if words:
            markers.add(b"".join(word.to_bytes(4, "little") for word in words))
        width = len(next(iter(markers)))

        def starts_with_marker(block, at_end=False):
            interval = block.byte_interval
            offset = block.offset + (block.size if at_end else 0)
            return bytes(interval.contents[offset:offset + width]) in markers

        missing = []
        symbols = self.state.text_targets.get("the target-marker check", disabled=())
        for symbol in symbols:
            block = symbol.referent
            if (isinstance(block, gtirb.CodeBlock) and block.byte_interval is not None and
                    not starts_with_marker(block, symbol.at_end)):
                missing.append(f"{symbol.name} at {block.address:#x}" if block.address is not None
                               else symbol.name)
        padded = self.state.pads.require("the target-marker check").padded_blocks
        copied = calls = 0
        transient_section = self.transient_section
        if transient_section is not None:
            # Every recorded block, not only those still there: a pass that
            # drops or empties one must not drop it from the check too.
            blocks = {block.uuid: block for block in transient_section.code_blocks}
            for uuid in sorted(padded, key=str):
                block = blocks.get(uuid)
                if block is None or not block.size:
                    missing.append(f"copy block {uuid} (gone or empty)")
                    continue
                copied += 1
                if not starts_with_marker(block):
                    missing.append(f"copy block at {block.address:#x}" if block.address is not None
                                   else f"copy block {block.uuid}")
            calls, misplaced = self._verify_copy_return_sites(
                transient_section, self.state.pads.require("the target-marker check").resumptions)
            if misplaced:
                raise ValueError(f"{len(misplaced)} calls in the copy do not end their block, so a return "
                                 f"would miss its pad, e.g. {', '.join(misplaced[:5])}")
        if missing:
            raise ValueError(f"{len(missing)} padded targets do not start with the marker, "
                             f"e.g. {', '.join(missing[:5])}")
        print(f"[teapot] target markers verified: {len(symbols)} normal-text symbols, "
              f"{copied} copy blocks, {calls} copy calls", flush=True)

    def _verify_copy_return_sites(self, transient_section, resumptions):
        """A return lands right after its call, so nothing may sit between them.

        The pad pass recorded every return site of the copy's calls (from the
        lift's call edges and by decoding); the check above proves each starts
        with the marker. Here the block that ends where the return site starts
        must end with that call, or a return would land on the code after it
        and roll back. Returns the number of return sites checked and the
        misplaced ones.
        """
        # The cached decoder may hold contents from before the last rewrite.
        decoder = GtirbInstructionDecoder(transient_section.module.isa)
        blocks = {block.uuid: block for block in transient_section.code_blocks}
        ends_by_interval = {}
        checked, misplaced = 0, []
        for uuid in sorted(resumptions, key=str):
            site = blocks.get(uuid)
            if site is None or not site.size:
                misplaced.append(f"the recorded return site {uuid} is gone or empty")
                continue
            checked += 1
            interval = site.byte_interval
            if interval not in ends_by_interval:
                ends_by_interval[interval] = {block.offset + block.size: block for block in interval.blocks
                                              if isinstance(block, gtirb.CodeBlock) and block.size}
            where = f"{site.address:#x}" if site.address is not None else str(site.uuid)
            call = ends_by_interval[interval].get(site.offset)
            if transient_section.module.isa == gtirb.Module.ISA.ARM64:
                from teapot.passes.common.aarch64_preserving_transfers import (
                    return_pad_predecessor, is_relaxed_call_to_pad)
                call, pad_offsets = return_pad_predecessor(site, ends_by_interval[interval])
                if is_relaxed_call_to_pad(call, interval, pad_offsets):
                    continue
            if call is None:
                misplaced.append(f"nothing ends right before the return site at {where}")
                continue
            last = list(decoder.get_instructions(call))[-1]
            if not (self.abi.is_call_instruction(last) or last.group(CS_GRP_CALL)):
                misplaced.append(f"the return site at {where} follows {last.mnemonic} {last.op_str}".strip())
        return checked, misplaced

    def _find_potential_indirect_targets(self):
        """Normal-text blocks to pad beyond the lift's indirect edges, on the original IR.

        On x64 also record the blocks whose flags are dead on entry, where a pad
        needs no flag save. Masks are read here because the text round runs after
        other rounds have inserted code at block starts, which reads as all-live.
        """
        from gtirb_functions import Function

        # Lifts always name their functions; without them there is nothing to add.
        if "functionEntries" not in self.module.aux_data:
            self.state.potential_targets.set(frozenset())
            self.state.flags_dead_blocks.set(frozenset())
            return
        functions = Function.build_functions(self.module)
        rules = potential_indirect_targets(self.module, self.text_section, functions,
                                           self.decoder, self.arch)
        # Few on the evaluation corpus (0-2 per binary beyond the other rules).
        rules["unsymbolized-data-word"] = unsymbolized_data_targets(self.module, self.text_section)
        self.state.potential_targets.set(frozenset().union(*rules.values()))
        counts = ", ".join(f"{name} {len(blocks)}" for name, blocks in sorted(rules.items()))
        print(f"[teapot] potential indirect targets: {counts}", flush=True)
        flag = self.abi.flag_register()
        if self.arch.name != "x64" or flag is None:
            self.state.flags_dead_blocks.set(frozenset())
            return
        dead = set()
        for function in functions:
            self.reg_manager.analyze(function)
            for block in function.get_all_blocks():
                if (isinstance(block, gtirb.CodeBlock) and block.section is self.text_section and
                        flag not in self.reg_manager.live_registers(function, block, 0)):
                    dead.add(block.uuid)
        self.state.flags_dead_blocks.set(frozenset(dead))

    def _run_pass_manager(self, pass_manager: PassManager, label: str):
        print(f"[teapot] begin {label}", flush=True)
        integral_tls_symbols = _integral_tls_symbol_values(self.module)
        # Last, so its begin_module follows every registration: the round's
        # layouts do not depend on set order (teapot/utils/layout.py).
        pass_manager.add(DeterministicLayoutPass())
        try:
            pass_manager.run(self.ir)
        finally:
            _restore_integral_symbol_values(integral_tls_symbols)
            self._refresh_register_analysis()
        gc.collect()
        print(f"[teapot] end {label}", flush=True)

    def _refresh_register_analysis(self):
        if self.reg_manager is None:
            CachedGtirbInstructionDecoder.cache.clear()
            return
        # These rounds preserve application register dependencies: inserted
        # patches save their clobbers and replacements retain original effects.
        # A transformation changing those effects must invalidate, not opt in.
        try:
            # Revalidates the tables and the flag rule as on input.
            self.reg_manager.refresh(preserve_liveness=True)
        except LivenessMetadataError as error:
            raise RuntimeError(f"a rewrite round left the live-register masks unusable: {error}") from None

    def _run_normalize_passes(self):
        native_hint_passes = self.arch.native_hint_passes(self.decoder)
        if native_hint_passes:
            pass_manager = PassManager()
            for arch_pass in native_hint_passes:
                pass_manager.add(arch_pass)
            self._run_pass_manager(pass_manager, "native hints")
        pass_manager = PassManager()
        pass_manager.add(NormalizeDataBlockAlignmentPass())
        for arch_pass in self.arch.normalize_passes(self.decoder, self.reg_manager):
            pass_manager.add(arch_pass)
        self._run_pass_manager(pass_manager, "normalize")
        late_passes = self.arch.late_normalize_passes(self.decoder)
        if late_passes:
            pass_manager = PassManager()
            for arch_pass in late_passes:
                pass_manager.add(arch_pass)
            self._run_pass_manager(pass_manager, "late normalize")

    def _split_outside_conditional_branches(self):
        """Before the copy: a conditional branch whose taken target is outside
        .text (an x64 conditional tail call) gets a taken successor in .text,
        so it gets a checkpoint (split_outside_conditional_branches_pass.py).
        Without such a branch there is no round, and the output is unchanged."""
        split = self.arch.outside_conditional_branch_pass(self.text_section, self.decoder)
        if split is None or not split.candidates(self.module):
            return
        pass_manager = PassManager()
        pass_manager.add(split)
        self._run_pass_manager(pass_manager, "split outside conditional branches")

    def _create_instrumentation_sections(self):
        self.transient_section, self.transient_section_start_symbol, self.transient_section_end_symbol, \
            self.text_transient_mapping = copy_section(self.text_section, ".teapot_transient", self.decoder)
        # Before any pass inserts code into the copy: all of it is input now.
        self.arch.mark_transient_input(self.transient_section, self.decoder)
        if self.options.enable_fault_continue:
            from teapot.preprocess.fault_continue import mark_inputs
            mark_inputs(self.transient_section, self.decoder)
        self.text_section_start_symbol, self.text_section_end_symbol = create_section_bounds(
            self.text_section, "text")
        # The local bounds stay in the IR in component mode too, where the
        # pipeline uses the external ones instead; both are pinned at the end.
        self.local_section_bounds = (
            self.text_section_start_symbol, self.text_section_end_symbol,
            self.transient_section_start_symbol, self.transient_section_end_symbol)
        if self.options.enable_fault_publishing:
            from teapot.fault_x64 import mark_input
            mark_input(self.transient_section, self.decoder)
            # Only known old-value loads receive MEMLOG labels; ordinary
            # generated instructions are never inferred to be memlog accesses.
            object.__setattr__(self.arch, "fault_memlog_markers", True)
        self.component_guard_base = None
        if self.linked_component is not None:
            (self.text_section_start_symbol, self.text_section_end_symbol,
             self.transient_section_start_symbol, self.transient_section_end_symbol) = \
                self.linked_component.bounds(self.module)
            self.component_guard_base = self.linked_component.external_symbol(
                self.module, self.linked_component.guard_base_name)

        self._refresh_register_analysis()

        self.trampoline_section = gtirb.Section(
            name=".teapot_trampolines", flags=self.transient_section.flags, module=self.module)
        copy_elf_section_properties(self.transient_section, self.trampoline_section)
        gtirb.ByteInterval(section=self.trampoline_section)

        writable_section_flags = {
            gtirb.Section.Flag.Readable,
            gtirb.Section.Flag.Writable,
            gtirb.Section.Flag.Loaded,
            gtirb.Section.Flag.Initialized,
        }
        self.guard_section = gtirb.Section(
            name=".teapot_guards", flags=writable_section_flags, module=self.module)
        set_elf_section_properties(self.guard_section, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE)
        gtirb.ByteInterval(section=self.guard_section)

        self.branch_counter_section = gtirb.Section(
            name=".teapot_branch_counters", flags=writable_section_flags, module=self.module)
        set_elf_section_properties(self.branch_counter_section, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE)
        gtirb.ByteInterval(section=self.branch_counter_section)

        # The input's sections keep the alignment their addresses imply
        # (teapot/utils/layout.py); these have no input address, so they get
        # an explicit one instead of whatever a layout leaves them.
        for section in (self.transient_section, self.trampoline_section, self.guard_section,
                        self.branch_counter_section):
            for interval in section.byte_intervals:
                set_interval_alignment(interval, TEAPOT_SECTION_ALIGNMENT)

        self.landing_pad_targets = set()
        self.checkpoint_spare_registers = {}
        self.checkpoint_site_indices = {}

    def _run_pad_passes(self):
        """Arch pad passes for the freshly made speculative copy (design step 5)."""
        # Commit entry replacements before inserting markers and recording
        # their owners; a replacement may split or retarget an input block.
        for arch_pass in self.arch.transient_pad_passes(self.transient_section, self.decoder, self.state):
            pass_manager = PassManager()
            pass_manager.add(arch_pass)
            self._run_pass_manager(pass_manager, "transient-pads")

    def _run_anchor_passes(self):
        """Move pads that later copy-writing passes displaced off block starts."""
        pass_manager = PassManager()
        for arch_pass in self.arch.transient_anchor_passes(self.transient_section, self.state):
            pass_manager.add(arch_pass)
        self._run_pass_manager(pass_manager, "transient-anchor")

    def _run_preprocess_passes(self):
        pass_manager = PassManager()
        pass_manager.add(ImportSymbolsPass(self.runtime_imports()))
        trampolines = CreateTrampolinesPass(
            self.text_section,
            self.trampoline_section,
            self.branch_counter_section,
            self.text_transient_mapping,
            self.decoder,
            self.arch,
            self.reg_manager,
            self.landing_pad_targets,
            self.checkpoint_spare_registers,
            hashed_nested=self.options.enable_nested_speculation,
            checkpoint_site_indices=self.checkpoint_site_indices)
        pass_manager.add(trampolines)
        for arch_pass in self.arch.preprocess_passes(
                text_section=self.text_section,
                transient_section=self.transient_section,
                text_transient_mapping=self.text_transient_mapping,
                landing_pad_targets=self.landing_pad_targets,
                decoder=self.decoder):
            pass_manager.add(arch_pass)
        self._run_pass_manager(pass_manager, "preprocess")
        # Only generated trampolines may be checkpoint destinations. In
        # particular, conditionals leaving the copied region were omitted.
        self.checkpoint_block_uuids = set(trampolines.processed_blocks)
        if self.checkpoint_vector_cases is not None:
            from collections import Counter
            counts = Counter(self.checkpoint_vector_cases.get(u, 2)
                             for u in self.checkpoint_block_uuids)
            print(f'[teapot] x64 checkpoint sites: integer={counts[0]} '
                  f'xmm0-7={counts[1]} full={counts[2]}', flush=True)
            if self.options.x64_vector_state == 'auto':
                reasons = self.reg_manager.checkpoint_vector_reasons
                full_reasons = Counter(reasons.get(u, 'new-or-missing-mask')
                                       for u in self.checkpoint_block_uuids
                                       if self.checkpoint_vector_cases.get(u, 2) == 2)
                print(f'[teapot] full vector-save reasons: {dict(full_reasons)}', flush=True)

    def _run_dift_ext_call_passes(self):
        pass_manager = PassManager()
        pass_manager.add(DiftExtCallPass(
            self.text_section, self.decoder,
            wrap_dift_calls=self.options.enable_dift,
            enforce_mappings=self.runtime_contract.shadow_mapping_enforcement,
            linked_function_symbols=(self.linked_component.linked_function_symbols
                                     if self.linked_component else ())))
        self._run_pass_manager(pass_manager, "dift-ext-calls")

    def _run_text_passes(self):
        pass_manager = PassManager()
        target_transform = None
        if self.options.enable_indirect_transform:
            target_transform = TextIndirectBranchTransformPass(
                self.text_section,
                self.text_transient_mapping,
                self.decoder,
                self.arch,
                self.reg_manager,
                self.landing_pad_targets,
                required_target_symbols=(self.linked_component.exported_function_symbols
                                         if self.linked_component else ()),
                potential_targets=self.state.potential_targets.require("the text indirect-branch transform"),
                flags_dead_blocks=self.state.flags_dead_blocks.require("the text indirect-branch transform"),
                state=self.state)
        if target_transform is not None:
            # Every legal normal target address must start with the full
            # marker, not just a separately rewritten component's exports.
            # Register this before all other entry effects in the SAME round:
            # an active indirect call redirects before normal stack poisoning
            # or runtime initialization, without instrumenting the bouncer.
            pass_manager.add(target_transform)
        pass_manager.add(TextInitializeLibraryPass(self.text_section, self.decoder, self.arch,
                                                   self.vector_state))
        if self.options.enable_asan:
            pass_manager.add(AsanStackPass(
                self.reg_manager, self.text_section, self.decoder, self.arch, False,
                dift_layout=self.dift_layout, tag_storage=self.options.aarch64_tag_storage))
        if self.options.enable_indirect_transform:
            if self.options.enable_checkpoints:
                pass_manager.add(TextSkippedTransformRestorePass(
                    self.text_section, self.arch))
        external_calls = None
        if self.options.enable_dift:
            dift_pass = self.arch.create_text_dift_pass(
                self.reg_manager, self.text_section, self.decoder, self.dift_layout)
            dift_pass.external_calls = external_calls = ExternalCallTags(
                self.arch.name, soft_float=self.riscv_profile == "lp64-pure",
                linked_function_symbols=(self.linked_component.linked_function_symbols
                                         if self.linked_component else ()))
            pass_manager.add(dift_pass)
        # Register checkpoints while offsets still identify application branches: once RISC-V
        # target guards split blocks, an original UUID can belong to a guard's checkpoint_cnt
        # branch inside its first-spill lifetime.
        if self.options.enable_checkpoints:
            pass_manager.add(InsertCheckpointsPass(
                self.reg_manager, self.text_section, self.decoder, self.arch,
                self.checkpoint_block_uuids, self.checkpoint_spare_registers,
                self.checkpoint_df_blocks, self.options.force_checkpoint_df,
                self.checkpoint_vector_cases, self.checkpoint_site_indices))
        self._add_value_lookups(pass_manager, lambda block: block)
        self._run_pass_manager(pass_manager, "text")
        if external_calls is not None and external_calls.unlisted:
            print("[teapot] library calls on no DFSan ABI list, results untagged: "
                  + ", ".join(sorted(external_calls.unlisted)), flush=True)

    def _run_transient_passes(self):
        pass_manager = PassManager()
        if self.rv_retry_loops:
            from teapot.arch.riscv64.lrsc import RollbackBeforeLRSC
            pass_manager.add(RollbackBeforeLRSC(self.arch, self.text_transient_mapping))
        memory_policy = port_policy = None
        extra_policies = []
        if self.options.enable_asan:
            pass_manager.add(AsanStackPass(
                self.reg_manager, self.transient_section, self.decoder, self.arch, self.options.enable_memlog,
                dift_layout=self.dift_layout, tag_storage=self.options.aarch64_tag_storage, transient=True))
        # Speculative coverage only for a runtime that replays it into a fuzzer
        # (the contract's coverage mode); any other runtime discards the pushes.
        # Without them the guard section stays empty.
        if self.runtime_contract.emits_coverage(self.options):
            pass_manager.add(TransientCoveragePass(
                self.reg_manager, self.transient_section, self.decoder, self.guard_section, self.arch,
                index_base_symbol=self.component_guard_base))
        else:
            create_guards(self.guard_section, 0)
        if self.options.enable_gadgets:
            extra_policies.append(TransientIndirectTargetPolicyPass(
                self.reg_manager, self.transient_section, self.decoder, self.arch,
                dift_layout=self.dift_layout))
            if self.options.enable_mem_operand_gadgets:
                extra_policies.append(TransientStorePolicyPass(
                    self.reg_manager, self.transient_section, self.decoder, self.arch,
                    dift_layout=self.dift_layout,
                    store_guard=self.options.enable_transient_store_guard,
                    store_guard_gated=(self.options.enable_transient_store_guard_gated)))
                memory_policy = self.arch.create_transient_mem_operand_policy_pass(
                    self.reg_manager,
                    self.transient_section,
                    self.decoder,
                    dift_layout=self.dift_layout,
                    enable_asan_check=self.options.enable_gadget_asan_check,
                    asan_tag_storage=self.options.aarch64_tag_storage)
            if self.options.enable_port_gadgets:
                port_policy = self.arch.create_transient_port_contention_policy_pass(
                    self.reg_manager,
                    self.transient_section,
                    self.decoder,
                    dift_layout=self.dift_layout)
        if self.options.enable_dift:
            from teapot.passes.transient.lazy_dift import transient_replay_pass
            replay = transient_replay_pass(
                self.arch, self.reg_manager, self.transient_section, self.decoder,
                dift_layout=self.dift_layout, insert_memlog=self.options.enable_memlog,
                memory_policy=memory_policy, port_policy=port_policy, extra_policies=extra_policies,
                shadow_mapping_enforcement=self.runtime_contract.shadow_mapping_enforcement,
                immediate=self.options.eager_transient_dift)
            if self.options.enable_fault_continue:
                replay.fault_continue_slots = self.fault_continue_slots
                replay.fault_continue_replayed = self.fault_continue_replayed
            pass_manager.add(replay)
        else:
            for policy in (memory_policy, port_policy, *extra_policies):
                if policy is not None:
                    pass_manager.add(policy)
        if self.options.enable_memlog:
            pass_manager.add(self.arch.create_transient_memlog_pass(
                self.reg_manager, self.transient_section, self.decoder))
        if self.options.enable_checkpoints:
            pass_manager.add(TransientInsertRestorePointsPass(
                self.reg_manager, self.text_section, self.transient_section, self.decoder, self.arch,
                linked_function_symbols=(self.linked_component.linked_function_symbols
                                         if self.linked_component else ()),
                target_marker_check=self.options.enable_indirect_check))
        if self.options.enable_indirect_check:
            pass_manager.add(TransientIndirectBranchCheckDestPass(
                self.reg_manager,
                self.transient_section,
                self.decoder,
                self.transient_section_start_symbol,
                self.transient_section_end_symbol,
                self.text_section_start_symbol,
                self.text_section_end_symbol,
                self.arch))
        if self.options.enable_checkpoints and self.options.enable_nested_speculation:
            pass_manager.add(InsertCheckpointsPass(
                self.reg_manager,
                self.transient_section,
                self.decoder,
                self.arch,
                {self.text_transient_mapping.code_blocks_map[uuid].uuid
                 for uuid in self.checkpoint_block_uuids},
                self.checkpoint_spare_registers,
                self.checkpoint_df_blocks, self.options.force_checkpoint_df,
                self.checkpoint_vector_cases, self.checkpoint_site_indices))
        # Replacements must follow insertions at the same original offset.
        for arch_pass in self.arch.transient_instruction_passes(
                self.reg_manager, self.transient_section, self.decoder, self.dift_layout, self.options):
            pass_manager.add(arch_pass)
        self._add_value_lookups(pass_manager, lambda block: self.text_transient_mapping.code_blocks_map[block.uuid])
        self._run_pass_manager(pass_manager, "transient")

    def _add_value_lookups(self, pass_manager, block_of):
        if self.value_translation is not None:
            from teapot.arch.aarch64.value_translation import ValueLookupPass
            pass_manager.add(ValueLookupPass(self.value_translation, block_of, self.reg_manager))

    def _run_transient_coalescing_passes(self):
        # A round of its own: it reads the patches the earlier rounds applied.
        # Its refresh keeps the masks (_refresh_register_analysis): it removes
        # only saves of a value the slot holds and restores nothing reads, so no
        # application instruction sees another register value or dependency.
        passes = self.arch.transient_coalescing_passes(self.reg_manager, self.transient_section, self.decoder)
        if not passes:
            return
        pass_manager = PassManager()
        for coalescing_pass in passes:
            pass_manager.add(coalescing_pass)
        self._run_pass_manager(pass_manager, "transient-coalescing")

    def _run_late_text_checkpoint_passes(self):
        pass_manager = PassManager()
        # These passes run no live-register analysis, so caching the expanded text
        # disassembly would only raise the peak during rewrite application.
        checkpoint_decoder = GtirbInstructionDecoder(self.module.isa)
        for arch_pass in self.arch.late_text_checkpoint_passes(
                text_section=self.text_section,
                transient_section=self.transient_section,
                text_transient_mapping=self.text_transient_mapping,
                landing_pad_targets=self.landing_pad_targets,
                decoder=checkpoint_decoder):
            pass_manager.add(arch_pass)
        self._run_pass_manager(pass_manager, "text-checkpoints")
        self.arch.relax_late_branches(
            module=self.module,
            text_section=self.text_section,
            transient_section=self.transient_section,
            text_transient_mapping=self.text_transient_mapping,
            landing_pad_targets=self.landing_pad_targets,
            run_pass_manager=self._run_pass_manager,
        )
