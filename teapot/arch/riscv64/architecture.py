from teapot.arch.architecture import Architecture
from teapot.arch.riscv64.abi import _RISCV64_ELF
from teapot.arch.riscv64.assembly import RISCV64AssemblyMixin
from teapot.arch.riscv64.asan import RISCV64AsanPatchesMixin
from teapot.arch.riscv64.checkpoint import RISCV64CheckpointPatchesMixin
from teapot.arch.riscv64.control_flow import RISCV64ControlFlowPatchesMixin
from teapot.arch.riscv64.dift import RISCV64DiftPatchesMixin
from teapot.arch.riscv64.gadget import RISCV64GadgetPatchesMixin
from teapot.arch.riscv64.landing_pads import RISCV64LandingPadPatchesMixin
from teapot.arch.riscv64.memlog import RISCV64MemlogPatchesMixin
from teapot.arch.riscv64.operands import RISCV64OperandMixin
from teapot.arch.riscv64.registers import RISCV64RegisterMixin
from teapot.arch.riscv64.runtime import RISCV64RuntimeMixin
from teapot.arch.riscv64.spill import RISCV64FirstSpillMixin
from teapot.configs.runtime import CHECKPOINT_TARGET_SCRATCH_REG_OFFSET


class RISCV64Architecture(
        RISCV64RuntimeMixin,
        RISCV64AssemblyMixin,
        RISCV64RegisterMixin,
        RISCV64AsanPatchesMixin,
        RISCV64MemlogPatchesMixin,
        RISCV64OperandMixin,
        RISCV64DiftPatchesMixin,
        RISCV64GadgetPatchesMixin,
        RISCV64LandingPadPatchesMixin,
        RISCV64CheckpointPatchesMixin,
        RISCV64ControlFlowPatchesMixin,
        RISCV64FirstSpillMixin,
        Architecture):
    MAGIC_WORDS = (0x11400013, 0x51400013)
    CHECKPOINT_TARGET_SCRATCH_REG_ADDR = CHECKPOINT_TARGET_SCRATCH_REG_OFFSET
    MAX_BRANCH_RELAXATION_ITERATIONS = 8

    def __init__(self):
        marker_bytes = b"".join(word.to_bytes(4, "little") for word in self.MAGIC_WORDS)
        super().__init__("riscv64", marker_bytes, _RISCV64_ELF())

    def restore_entries_pass(self, blocks, text_section):
        from teapot.passes.preprocessing.riscv64_landing_pads_pass import RISCV64RestoreEntriesPass
        return RISCV64RestoreEntriesPass(blocks, text_section, self)

    def normalize_passes(self, decoder, reg_manager):
        from teapot.passes.preprocessing.normalize_riscv64_gp_references_pass import (
            NormalizeRISCV64GPReferencesPass,
        )
        from teapot.passes.preprocessing.riscv64_materialize_pages_pass import (
            RISCV64MaterializePagesPass,
        )
        # First: the GP pass refuses any materialized page this pass leaves.
        return [RISCV64MaterializePagesPass(decoder, self),
                NormalizeRISCV64GPReferencesPass(decoder, reg_manager, self)]

    def transient_pad_passes(self, transient_section, decoder, state):
        from teapot.passes.preprocessing.riscv64_local_pcrel_pass import RISCV64LocalPcrelPass
        # Rematerialize on the fresh input blocks, then mark the resulting
        # entries. Replacements can split or retarget a block at offset zero.
        return [RISCV64LocalPcrelPass(transient_section, decoder, self),
                *super().transient_pad_passes(transient_section, decoder, state)]

    def preprocess_passes(self, *, text_section, transient_section,
                          text_transient_mapping, landing_pad_targets,
                          decoder):
        from teapot.passes.preprocessing.riscv64_landing_pads_pass import RISCV64LandingPadsPass
        return [
            RISCV64LandingPadsPass(
                text_section,
                transient_section,
                text_transient_mapping,
                self,
                landing_pad_targets,
                insert_code=False,
                decoder=decoder)
        ]

    def late_text_checkpoint_passes(self, *, text_section, transient_section,
                                    text_transient_mapping, landing_pad_targets,
                                    decoder):
        from teapot.passes.preprocessing.riscv64_landing_pads_pass import RISCV64LandingPadsPass
        return [
            RISCV64LandingPadsPass(
                text_section,
                transient_section,
                text_transient_mapping,
                self,
                landing_pad_targets,
                decoder=decoder)
        ]

    def relax_late_branches(self, *, module, text_section, transient_section,
                            text_transient_mapping, landing_pad_targets,
                            run_pass_manager):
        """Drive text/transient jumps and their landing pads to a fixed point."""
        from gtirb_rewriting.decoder import GtirbInstructionDecoder
        from gtirb_rewriting import PassManager

        from teapot.passes.common.riscv64_relax_unconditional_branches_pass import (
            RISCV64RelaxUnconditionalBranchesPass,
        )
        from teapot.passes.preprocessing.riscv64_landing_pads_pass import (
            RISCV64LandingPadsPass,
        )

        adjusted_by_iteration = []
        for iteration in range(1, self.MAX_BRANCH_RELAXATION_ITERATIONS + 1):
            previous_landing_targets = set(landing_pad_targets)
            relax = RISCV64RelaxUnconditionalBranchesPass(
                text_section,
                transient_section,
                text_transient_mapping,
                landing_pad_targets,
                GtirbInstructionDecoder(module.isa),
                self,
            )
            manager = PassManager()
            manager.add(relax)
            # Applying this manager also relayouts the module, so the next
            # decoder observes distances after every replacement in this round.
            run_pass_manager(manager, f"riscv64-relax-{iteration}")
            adjusted_by_iteration.append(relax.relaxed)

            new_landing_targets = landing_pad_targets - previous_landing_targets
            if new_landing_targets:
                landing_manager = PassManager()
                landing_manager.add(RISCV64LandingPadsPass(
                    text_section,
                    transient_section,
                    text_transient_mapping,
                    self,
                    new_landing_targets,
                    decoder=GtirbInstructionDecoder(module.isa),
                ))
                run_pass_manager(
                    landing_manager,
                    f"riscv64-relax-landing-pads-{iteration}",
                )

            print(
                f"[teapot] RV64 branch-relax iteration {iteration} "
                f"adjusted {relax.relaxed} instructions",
                flush=True,
            )
            if relax.relaxed == 0:
                return tuple(adjusted_by_iteration)

        raise RuntimeError(
            "RV64 branch relaxation did not converge within "
            f"{self.MAX_BRANCH_RELAXATION_ITERATIONS} iterations: "
            f"{adjusted_by_iteration}"
        )

    def create_text_dift_pass(self, reg_manager, section, decoder, dift_layout):
        from teapot.passes.text.dift.riscv64 import RISCV64TextDiftPropagationLLVMPass
        return RISCV64TextDiftPropagationLLVMPass(
            reg_manager, section, decoder, self, dift_layout=dift_layout)

    def create_transient_memlog_pass(self, reg_manager, section, decoder):
        from teapot.passes.transient.memlog.riscv64 import RISCV64TransientMemlogPass
        return RISCV64TransientMemlogPass(reg_manager, section, decoder, self)

    def create_transient_mem_operand_policy_pass(self, reg_manager, section, decoder, *,
                                                 dift_layout, enable_asan_check: bool,
                                                 asan_tag_storage: str = "shadow"):
        from teapot.passes.transient.gadget_policy.mem_operand.riscv64 import (
            RISCV64TransientMemOperandPoliciesPass,
        )
        return RISCV64TransientMemOperandPoliciesPass(
            reg_manager, section, decoder, self,
            dift_layout=dift_layout, enable_asan_check=enable_asan_check)

    def create_transient_port_contention_policy_pass(self, reg_manager, section, decoder, *,
                                                     dift_layout):
        from teapot.passes.transient.gadget_policy.port_contention.riscv64 import (
            RISCV64TransientPortContentionPolicyPass,
        )
        return RISCV64TransientPortContentionPolicyPass(
            reg_manager, section, decoder, self, dift_layout=dift_layout)
