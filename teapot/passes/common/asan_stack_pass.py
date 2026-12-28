from collections import Counter
import warnings

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_functions import Function
from teapot.liveness import LiveRegisterManager
from gtirb_rewriting import Patch, RewritingContext

from teapot.arch.architecture import Architecture
from teapot.configs.runtime import ASAN_TAG_STORAGE_SHADOW
from teapot.configs.blacklist import function_symbol_names, is_blacklisted_function
from teapot.passes.mixins import RegInstAwarePassMixin, VisitorPassMixin
from teapot.utils.misc import distinguish_edges
from teapot.passes.common.return_slot_analysis import ReturnSlotAnalysis, UnsupportedReturnSlot
from teapot.passes.common.canary_slot_analysis import CanarySlotAnalysis

_X64_ENTRY_CFA = (7, 8)  # rsp + 8, behind the return address


def mid_frame_entries(module):
    """The uuids of x64 blocks that look like function entries in the middle of a frame.

    GCC moves rare code of a function into a part of its own, `name.cold`, which the function
    enters with a jump, so rsp need not be at a return address there. The part's unwind
    information tells; without any, the name has to do."""
    directives = module.aux_data.get("cfiDirectives")
    found = {symbol.referent.uuid for symbol in module.symbols
             if ".cold" in symbol.name and isinstance(symbol.referent, gtirb.CodeBlock)}
    for offset, rows in (directives.data if directives is not None else {}).items():
        if not any(name == ".cfi_startproc" for name, _, _ in rows):
            continue
        found.discard(offset.element_id.uuid)
        cfa = _X64_ENTRY_CFA
        for name, operands, _ in rows:
            if name == ".cfi_def_cfa":
                cfa = tuple(operands)
            elif name == ".cfi_def_cfa_offset":
                cfa = (cfa[0], operands[0])
            elif name == ".cfi_def_cfa_register":
                cfa = (operands[0], cfa[1])
            elif name == ".cfi_escape" and operands[0] == 0x0f:  # DW_CFA_def_cfa_expression
                cfa = None, None
        if cfa != _X64_ENTRY_CFA:
            found.add(offset.element_id.uuid)
    return found


class AsanStackPass(VisitorPassMixin, RegInstAwarePassMixin):
    section: gtirb.Section

    def __init__(self, reg_manager: LiveRegisterManager,
                 section: gtirb.Section, decoder: GtirbInstructionDecoder, arch: Architecture,
                 insert_memlog: bool, *, dift_layout, tag_storage: str = ASAN_TAG_STORAGE_SHADOW,
                 transient: bool = False, accept_pac: bool = False, mid_frame_entries=frozenset()):
        RegInstAwarePassMixin.__init__(self, reg_manager, decoder)
        self.section = section
        self.arch = arch
        self.insert_memlog = insert_memlog
        self.transient = transient
        self.accept_pac = accept_pac
        self.mid_frame_entries = mid_frame_entries
        self.dift_layout = dift_layout
        self.tag_storage = tag_storage
        self.coverage = Counter()
        self.unsupported_reasons = Counter()
        self.canary_coverage = Counter()
        self.canary_unsupported_reasons = Counter()

    def begin_module(self, module: gtirb.Module, functions, rewriting_ctx: RewritingContext) -> None:
        VisitorPassMixin.begin_module(self, module, functions, rewriting_ctx)
        self.visit_functions(functions, self.section)

    def visit_function(self, function: Function):
        if any(name == "main" for name in function_symbol_names(function)) or is_blacklisted_function(function, getattr(self, "ifunc_resolver_index", None)):
            return
        self._poison_return_slot(function)
        self._poison_canary_slot(function)

    def _poison_canary_slot(self, function: Function):
        """Poison the stack-protector canary slot from its store to each epilogue
        check, as the saved return slot, and again from the check's reload until
        the frame is left. Normal code has no shadow checks; in the copy the
        unpoison precedes the check's reload and its policy check."""
        if self.tag_storage != ASAN_TAG_STORAGE_SHADOW:
            return
        analysis = CanarySlotAnalysis(self.arch, self.decoder)
        try:
            sites = analysis.analyze(function)
        except UnsupportedReturnSlot as error:
            self.canary_coverage["unsupported"] += 1
            self.canary_unsupported_reasons[str(error)] += 1
            return
        if sites:
            self._insert_slot_sites(function, sites, analysis.live_bases)
            self.canary_coverage["instrumented"] += 1
            self.canary_coverage["sites"] += len(sites)

    def _insert_slot_sites(self, function: Function, sites, live_bases=None):
        self.reg_manager.analyze(function)
        # From a reload to its final clear the slot is named by the reload's base. Keep an
        # allocatable base (x64 rbp) live there, before this round's later passes allocate:
        # otherwise a patch on the callee-saved pops before `pop rbp` may take rbp as a free
        # scratch, and the clear then unpoisons the wrong granule.
        allocatable = set(self.reg_manager.abi._scratch_registers())
        for (block, index), bases in (live_bases or {}).items():
            self.reg_manager.add_live_registers(function, block, index, bases & allocatable)
        for site in sites:
            self.reg_manager.add_live_registers(function, site.block, site.instruction_index, {site.base})
            patch = self.arch.asan_stack_patch(
                self.reg_manager.abi, poison=site.poison,
                insert_memlog=self.insert_memlog,
                shadow_offset=self.dift_layout.asan_shadow_offset,
                tag_storage=self.tag_storage, slot=(site.base, site.displacement))
            patch = self.allocate_registers(function, site.block, site.instruction_index)(patch)
            instructions = tuple(self.decoder.get_instructions(site.block))
            offset = sum(inst.size for inst in instructions[:site.instruction_index])
            self.insert_at(site.block, offset, Patch.from_function(patch))

    def _poison_return_slot(self, function: Function):
        if not self.arch.return_address_is_stack_resident():
            if self.tag_storage != ASAN_TAG_STORAGE_SHADOW:
                self.coverage["MTE omitted"] += 1
                return
            try:
                # Checkpoint/trampoline transfers enter a copied instruction
                # with its original frame state, not a fresh ABI entry frame.
                checkpoint_sources = {section for section in self.module.sections
                                      if self.transient and section.name in {".text", ".teapot_trampolines"}}
                sites = ReturnSlotAnalysis(self.arch, self.decoder).analyze(
                    function, checkpoint_sources=checkpoint_sources,
                    accept_pac=self.accept_pac)
            except UnsupportedReturnSlot as error:
                self.coverage["unsupported"] += 1
                self.unsupported_reasons[str(error)] += 1
                warnings.warn(f"Saved-return poisoning omitted for {function.get_name()}: {error}",
                              RuntimeWarning)
                return
            if not sites:
                self.coverage["no saved slot"] += 1
                return
            self._insert_slot_sites(function, sites)
            self.coverage["instrumented"] += 1
            return

        self.reg_manager.analyze(function)
        for block in function.get_entry_blocks():
            if block.uuid in self.mid_frame_entries:
                continue
            patch = self.arch.asan_stack_patch(
                self.reg_manager.abi, poison=True,
                insert_memlog=self.insert_memlog,
                shadow_offset=self.dift_layout.asan_shadow_offset,
                tag_storage=self.tag_storage)
            patch = self.allocate_registers(function, block, 0)(patch)
            self.insert_at(block, 0, Patch.from_function(patch))

        for block in function.get_exit_blocks():
            non_fallthrough_edges, _ = distinguish_edges(block.outgoing_edges)
            if len(non_fallthrough_edges) == 0:
                continue

            instructions = list(self.decoder.get_instructions(block))
            patch = self.arch.asan_stack_patch(
                self.reg_manager.abi, poison=False,
                insert_memlog=self.insert_memlog,
                shadow_offset=self.dift_layout.asan_shadow_offset,
                tag_storage=self.tag_storage)
            patch = self.allocate_registers(function, block, len(instructions) - 1)(patch)
            self.insert_at(block, sum(inst.size for inst in instructions[:-1]), Patch.from_function(patch))

    def end_module(self, module, functions):
        if self.tag_storage == ASAN_TAG_STORAGE_SHADOW:
            counts = ", ".join(f"{key}={value}" for key, value in sorted(self.canary_coverage.items())) or "none"
            print(f"[teapot] canary-slot poisoning {self.section.name}: {counts}", flush=True)
            if self.canary_unsupported_reasons:
                reasons = "; ".join(f"{reason}={count}"
                                    for reason, count in sorted(self.canary_unsupported_reasons.items()))
                print(f"[teapot] canary-slot omissions {self.section.name}: {reasons}", flush=True)
        if not self.arch.return_address_is_stack_resident():
            counts = ", ".join(f"{key}={value}" for key, value in sorted(self.coverage.items()))
            print(f"[teapot] saved-return poisoning {self.section.name}: {counts}", flush=True)
            if self.unsupported_reasons:
                reasons = "; ".join(f"{reason}={count}"
                                    for reason, count in sorted(self.unsupported_reasons.items()))
                print(f"[teapot] saved-return omissions {self.section.name}: {reasons}", flush=True)
        super().end_module(module, functions)
