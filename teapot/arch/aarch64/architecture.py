from teapot.arch.aarch64.assembly import AArch64AssemblyMixin
from teapot.arch.aarch64.abi import _ARM64_ELF
from teapot.arch.aarch64.asan import AArch64AsanPatchesMixin
from teapot.arch.aarch64.checkpoint import AArch64CheckpointPatchesMixin
from teapot.arch.aarch64.control_flow import AArch64ControlFlowPatchesMixin
from teapot.arch.aarch64.dift import AArch64DiftPatchesMixin
from teapot.arch.aarch64.gadget import AArch64GadgetPatchesMixin
from teapot.arch.aarch64.memlog import AArch64MemlogPatchesMixin
from teapot.arch.aarch64.operands import AArch64OperandMixin
from teapot.arch.aarch64.registers import AArch64RegisterMixin
from teapot.arch.aarch64.runtime import AArch64RuntimeMixin
from teapot.arch.aarch64.spill import AArch64ShadowStackMixin
from teapot.arch.architecture import Architecture
from teapot.configs.runtime import CHECKPOINT_TARGET_SCRATCH_REG_OFFSET


class AArch64Architecture(
        AArch64RuntimeMixin,
        AArch64AssemblyMixin,
        AArch64RegisterMixin,
        AArch64AsanPatchesMixin,
        AArch64MemlogPatchesMixin,
        AArch64OperandMixin,
        AArch64DiftPatchesMixin,
        AArch64GadgetPatchesMixin,
        AArch64CheckpointPatchesMixin,
        AArch64ControlFlowPatchesMixin,
        AArch64ShadowStackMixin,
        Architecture):
    MAGIC_WORDS = (0xd280229f, 0xd280a29f)
    CHECKPOINT_TARGET_SCRATCH_REG_ADDR = CHECKPOINT_TARGET_SCRATCH_REG_OFFSET
    MAX_BRANCH_RELAXATION_ITERATIONS = 8
    INVERSE_CONDITIONS = {
        "eq": "ne",
        "ne": "eq",
        "cs": "cc",
        "hs": "lo",
        "cc": "cs",
        "lo": "hs",
        "mi": "pl",
        "pl": "mi",
        "vs": "vc",
        "vc": "vs",
        "hi": "ls",
        "ls": "hi",
        "ge": "lt",
        "lt": "ge",
        "gt": "le",
        "le": "gt",
    }

    def __init__(self):
        marker_bytes = b"".join(word.to_bytes(4, "little") for word in self.MAGIC_WORDS)
        super().__init__("aarch64", marker_bytes, _ARM64_ELF())

    def normalize_passes(self, decoder, reg_manager):
        from teapot.passes.preprocessing.normalize_aarch64_got_anchors_pass import (
            NormalizeAArch64GotAnchorsPass,
        )
        if getattr(self, 'value_translation', False):
            from teapot.arch.aarch64.value_translation import AArch64ValueTranslationPass
            return [NormalizeAArch64GotAnchorsPass(decoder), AArch64ValueTranslationPass()]
        from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import (
            WidenAArch64ByteJumpTablesPass,
        )

        # DDisasm supplies relocatable page/GOT references. Widening remains a
        # rewriter transformation because instrumentation can grow the table.
        return [NormalizeAArch64GotAnchorsPass(decoder), WidenAArch64ByteJumpTablesPass(
            assume_private_jump_tables=getattr(self, 'assume_private_jump_tables', False),
            islands=getattr(self, 'narrow_table_islands', None))]

    def relax_conditional_branches(self, module, *, direct_pads) -> None:
        from gtirb_capstone.instructions import GtirbInstructionDecoder
        from teapot.utils.decoder import CachedGtirbInstructionDecoder

        from teapot.passes.common.aarch64_relax_conditional_branches_pass import (
            AArch64RelaxConditionalBranchesPass,
        )

        print("[teapot] begin aarch64-relax", flush=True)
        adjusted_by_iteration = []
        for iteration in range(1, self.MAX_BRANCH_RELAXATION_ITERATIONS + 1):
            relax = AArch64RelaxConditionalBranchesPass(
                GtirbInstructionDecoder(module.isa),
                direct_pads=direct_pads,
            )
            relax.begin_module(module, [], None)
            adjusted_by_iteration.append(relax.relaxed_instructions)
            CachedGtirbInstructionDecoder.cache.clear()
            print(
                f"[teapot] AArch64 branch-relax iteration {iteration} "
                f"adjusted {relax.relaxed_instructions} instructions",
                flush=True,
            )
            if relax.relaxed_instructions == 0:
                break
        else:
            raise RuntimeError(
                "AArch64 branch relaxation did not converge within "
                f"{self.MAX_BRANCH_RELAXATION_ITERATIONS} iterations: "
                f"{adjusted_by_iteration}"
            )
        print("[teapot] end aarch64-relax", flush=True)

    def create_text_dift_pass(self, reg_manager, section, decoder, dift_layout):
        from teapot.passes.text.dift.aarch64 import AArch64TextDiftPropagationLLVMPass
        return AArch64TextDiftPropagationLLVMPass(
            reg_manager, section, decoder, self, dift_layout=dift_layout)

    def create_transient_memlog_pass(self, reg_manager, section, decoder):
        from teapot.passes.transient.memlog.aarch64 import AArch64TransientMemlogPass
        return AArch64TransientMemlogPass(reg_manager, section, decoder, self)

    def create_transient_mem_operand_policy_pass(self, reg_manager, section, decoder, *,
                                                 dift_layout, enable_asan_check: bool,
                                                 asan_tag_storage: str = "shadow"):
        from teapot.passes.transient.gadget_policy.mem_operand.aarch64 import (
            AArch64TransientMemOperandPoliciesPass,
        )
        return AArch64TransientMemOperandPoliciesPass(
            reg_manager, section, decoder, self,
            dift_layout=dift_layout, enable_asan_check=enable_asan_check,
            asan_tag_storage=asan_tag_storage)

    def create_transient_port_contention_policy_pass(self, reg_manager, section, decoder, *,
                                                     dift_layout):
        from teapot.passes.transient.gadget_policy.port_contention.aarch64 import (
            AArch64TransientPortContentionPolicyPass,
        )
        return AArch64TransientPortContentionPolicyPass(
            reg_manager, section, decoder, self, dift_layout=dift_layout)
