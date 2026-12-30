from gtirb_rewriting import patch_constraints
from gtirb_rewriting import PassManager
from gtirb_rewriting.assembly import X86Syntax

from teapot.arch.architecture import Architecture
from teapot.arch.x64.abi import _X86_64_ELF
from teapot.arch.x64.asan import X64AsanPatchesMixin
from teapot.arch.x64.checkpoint import X64CheckpointPatchesMixin
from teapot.arch.x64.control_flow import X64ControlFlowPatchesMixin
from teapot.arch.x64.dift import X64DiftPatchesMixin
from teapot.arch.x64.gadget import X64GadgetPatchesMixin
from teapot.arch.x64.memlog import X64MemlogPatchesMixin
from teapot.arch.x64.operands import X64OperandMixin
from teapot.arch.x64.registers import X64RegisterMixin
from teapot.arch.x64.runtime import X64RuntimeMixin
from teapot.passes.mixins.visitor_pass_mixin import block_order
from teapot.utils.instruction_marks import mark_instructions


class X64Architecture(
        X64RuntimeMixin,
        X64RegisterMixin,
        X64AsanPatchesMixin,
        X64MemlogPatchesMixin,
        X64OperandMixin,
        X64DiftPatchesMixin,
        X64GadgetPatchesMixin,
        X64CheckpointPatchesMixin,
        X64ControlFlowPatchesMixin,
        Architecture):
    MAGIC_WORDS = (0x90db8748, 0x90d28748)

    def __init__(self):
        marker_bytes = b"".join(word.to_bytes(4, "little") for word in self.MAGIC_WORDS)
        super().__init__("x64", marker_bytes, _X86_64_ELF())

    def constraints(self, **kwargs):
        return patch_constraints(x86_syntax=X86Syntax.INTEL, **kwargs)

    def return_address_is_stack_resident(self) -> bool:
        return True

    def outside_conditional_branch_pass(self, text_section, decoder):
        # LLVM folds tail calls into conditional branches on x86 (conditional
        # tail calls), through the PLT for preemptible or external callees.
        from teapot.passes.preprocessing.split_outside_conditional_branches_pass import (
            SplitOutsideConditionalBranchesPass,
        )
        return SplitOutsideConditionalBranchesPass(text_section, decoder, self)

    def relax_conditional_branches(self, module, *, direct_pads, far_parts=False) -> None:
        from gtirb_capstone.instructions import GtirbInstructionDecoder
        from teapot.utils.decoder import CachedGtirbInstructionDecoder

        from teapot.passes.common.x64_relax_jcxz_pass import X64RelaxJcxzPass

        print("[teapot] begin x64-relax", flush=True)
        from teapot.utils.layout import DeterministicLayoutPass

        pass_manager = PassManager()
        pass_manager.add(X64RelaxJcxzPass(
            GtirbInstructionDecoder(module.isa), self))
        pass_manager.add(DeterministicLayoutPass())
        pass_manager.run(module.ir)
        CachedGtirbInstructionDecoder.cache.clear()
        print("[teapot] end x64-relax", flush=True)

    def create_text_dift_pass(self, reg_manager, section, decoder, dift_layout):
        from teapot.passes.text.dift.x64 import X64TextDiftPropagationLLVMPass
        return X64TextDiftPropagationLLVMPass(
            reg_manager, section, decoder, self, dift_layout=dift_layout)

    def transient_instruction_passes(self, reg_manager, section, decoder, dift_layout, options):
        from teapot.passes.transient.x64_rep import X64TransientRepPass
        return [X64TransientRepPass(
            reg_manager, section, decoder, self, dift_layout=dift_layout,
            insert_memlog=options.enable_memlog, enable_dift=options.enable_dift,
            enable_checkpoints=options.enable_checkpoints,
            enable_mem_policy=options.enable_gadgets and options.enable_mem_operand_gadgets,
            enable_asan_check=options.enable_gadget_asan_check,
            enable_port_policy=options.enable_gadgets and options.enable_port_gadgets)]

    def mark_transient_input(self, section, decoder):
        from teapot.passes.transient.x64_wrapper_coalescing import INPUT_TAG
        mark_instructions(section.module, sorted(section.code_blocks, key=block_order), decoder, INPUT_TAG)

    def transient_coalescing_passes(self, reg_manager, section, decoder):
        from gtirb_capstone.instructions import GtirbInstructionDecoder
        from teapot.passes.transient.x64_wrapper_coalescing import X64WrapperCoalescingPass
        # Coalescing reads each expanded block once, registers only deletions,
        # and never performs register allocation. Retaining its decoded patch
        # instructions until after application needlessly raises the peak.
        return [X64WrapperCoalescingPass(
            reg_manager, section, GtirbInstructionDecoder(section.module.isa))]

    def create_transient_memlog_pass(self, reg_manager, section, decoder):
        from teapot.passes.transient.memlog.x64 import X64TransientMemlogPass
        return X64TransientMemlogPass(reg_manager, section, decoder, self)

    def create_transient_mem_operand_policy_pass(self, reg_manager, section, decoder, *,
                                                 dift_layout, enable_asan_check: bool,
                                                 asan_tag_storage: str = "shadow"):
        from teapot.passes.transient.gadget_policy.mem_operand.x64 import (
            X64TransientMemOperandPoliciesPass,
        )
        return X64TransientMemOperandPoliciesPass(
            reg_manager, section, decoder, self,
            dift_layout=dift_layout, enable_asan_check=enable_asan_check)

    def create_transient_port_contention_policy_pass(self, reg_manager, section, decoder, *,
                                                     dift_layout):
        from teapot.passes.transient.gadget_policy.port_contention.x64 import (
            X64TransientPortContentionPolicyPass,
        )
        return X64TransientPortContentionPolicyPass(
            reg_manager, section, decoder, self, dift_layout=dift_layout)
