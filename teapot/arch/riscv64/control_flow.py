import re
from typing import Optional
from uuid import UUID

import gtirb
from teapot.arch.riscv64.instructions import riscv64_link_register

from teapot.configs.runtime import SYMBOL_SUFFIX
from teapot.utils.misc import generate_distinct_label_name


class RISCV64ControlFlowPatchesMixin:
    def pure_marker_assembly(self):
        """Spell the existing marker as code only in the proved pure profile.

        A .word patch is executable data to the strict emitted-code proof.
        These exact historical words are ordinary ADDI-to-zero instructions;
        instruction spelling preserves their bytes and has no machine effect.
        The two immediates cannot use a compressed encoding.
        """
        if getattr(self, 'riscv_profile', 'lp64d') != 'lp64-pure':
            return None
        from teapot.riscv_profile import RiscvProfileError
        if tuple(self.MAGIC_WORDS) != (0x11400013, 0x51400013):
            raise RiscvProfileError('pure software marker is not the exact reviewed ADDI pair')
        return 'addi zero, zero, 276\naddi zero, zero, 1300\n'

    def direct_transfer_expression(self, block, instructions):
        # R_RISCV_CALL[_PLT] belongs to AUIPC, not the following JALR.
        # DDisasm may also represent the same pair with PCREL HI/LO.
        if len(instructions) < 2:
            return None
        hi, lo = instructions[-2:]
        if hi.size != 4 or lo.size != 4 or hi.address + 4 != lo.address:
            return None
        interval = block.byte_interval
        offset = block.offset + hi.address - block.address
        words = interval.contents[offset:offset + 8]
        if len(words) != 8:
            return None
        upper = int.from_bytes(words[:4], 'little')
        lower = int.from_bytes(words[4:], 'little')
        source = (upper >> 7) & 31
        if (upper & 127 != 0x17 or lower & 0x707f != 0x67 or
                source == 0 or source != (lower >> 15) & 31):
            return None
        expression = interval.symbolic_expressions.get(offset)
        if not isinstance(expression, gtirb.SymAddrConst):
            return None
        attrs = gtirb.SymbolicExpression.Attribute
        low_expression = interval.symbolic_expressions.get(offset + 4)
        if expression.attributes in (set(), {attrs.PLT}):
            return expression if low_expression is None else None
        if (expression.attributes == {attrs.PCREL, attrs.HI} and
                isinstance(low_expression, gtirb.SymAddrConst) and
                low_expression.attributes == {attrs.PCREL, attrs.LO} and
                low_expression.offset == 0 and low_expression.symbol.value is None and
                low_expression.symbol.referent is not None and
                low_expression.symbol.referent.address == hi.address):
            return expression
        return None

    def skipped_text_restore_guard_patch(self):
        """Guard untransformed text using only a temporary stack slot."""
        return self.constraints()(lambda ctx: f"""
            addi sp, sp, -16
            sd t0, 0(sp)
            {self.load_address("t0", "checkpoint_cnt")}
            ld t0, 0(t0)
            beqz t0, 1f
            {self.jump_symbol("restore_checkpoint_EXT_LIB", "t0")}
        1:
            ld t0, 0(sp)
            addi sp, sp, 16
        """)

    def adjust_insertion_offset(self, block: gtirb.CodeBlock, offset: int, instructions) -> int:
        if offset != 0 or block.byte_interval is None:
            return offset

        if not instructions or instructions[0].mnemonic != "auipc":
            return offset

        symbolic = block.byte_interval.symbolic_expressions.get(block.offset)
        if not isinstance(symbolic, gtirb.SymAddrConst):
            return offset

        attrs = symbolic.attributes
        if (
            (
                gtirb.SymbolicExpression.Attribute.PCREL in attrs and
                gtirb.SymbolicExpression.Attribute.HI in attrs
            ) or
            gtirb.SymbolicExpression.Attribute.GOT in attrs or
            gtirb.SymbolicExpression.Attribute.TLSGD in attrs
        ):
            return instructions[0].size
        return offset

    @staticmethod
    def retarget_last_operand(mnemonic: str, op_str: str, target_symbol_name: str) -> str:
        operands = [operand.strip() for operand in op_str.split(",") if operand.strip()]
        if not operands:
            return f"{mnemonic} {target_symbol_name}"

        operands[-1] = target_symbol_name
        return f"{mnemonic} {', '.join(operands)}"

    @classmethod
    def materialize_target(cls, target_reg: str, operand_str: str) -> str:
        operand = operand_str.strip()
        mem = re.match(r"^(-?(?:0x[0-9a-fA-F]+|\d+))\(([^()]+)\)$", operand)
        if mem:
            offset = int(mem.group(1), 0)
            base = mem.group(2).strip()
            return cls.add_constant_from_base(target_reg, base, target_reg, offset)

        return f"mv {target_reg}, {operand}"

    def trampoline_patch(self, block_uuid: UUID, transient_block_uuid: UUID, mnemonic: str, op_str: str,
                         conditional_target_symbol_name: str, non_conditional_target_symbol_name: str,
                         use_long_jumps: bool = False, jump_register: str = None,
                         conditional_jump_register: str = None, non_conditional_jump_register: str = None,
                         conditional_use_long_jump: bool = None, non_conditional_use_long_jump: bool = None,
                         preserve_jump_registers_with_landing: bool = False,
                         checkpoint_spare_registers=()):
        conditional_taken = generate_distinct_label_name(".__trampoline_taken_", block_uuid)
        conditional_branch = self.retarget_last_operand(mnemonic, op_str, conditional_taken)
        conditional_use_long_jump = use_long_jumps if conditional_use_long_jump is None else conditional_use_long_jump
        non_conditional_use_long_jump = (
            use_long_jumps if non_conditional_use_long_jump is None else non_conditional_use_long_jump)
        conditional_needs_allocated_register = conditional_use_long_jump and conditional_jump_register is None
        non_conditional_needs_allocated_register = (
            non_conditional_use_long_jump and non_conditional_jump_register is None)
        needs_allocated_jump_register = (
            jump_register is None and
            (conditional_needs_allocated_register or non_conditional_needs_allocated_register)
        )
        checkpoint_restore = "\n".join(
            f"mv {fixed}, {spare}"
            for fixed, spare in zip(self.CHECKPOINT_FIXED_REGISTERS, checkpoint_spare_registers)
        )

        @self.constraints(scratch_registers=1 if needs_allocated_jump_register else 0)
        def patch(ctx):
            allocated_jump_reg = jump_register
            if needs_allocated_jump_register:
                allocated_jump_reg = ctx.scratch_registers[0]
            conditional_reg = conditional_jump_register or allocated_jump_reg
            non_conditional_reg = non_conditional_jump_register or allocated_jump_reg
            non_conditional_jump = (
                self.jump_symbol_with_first_spill_restore(non_conditional_target_symbol_name, non_conditional_reg)
                if non_conditional_use_long_jump and preserve_jump_registers_with_landing else
                self.jump_symbol(non_conditional_target_symbol_name, non_conditional_reg)
                if non_conditional_use_long_jump else f"j {non_conditional_target_symbol_name}"
            )
            conditional_jump = (
                self.jump_symbol_with_first_spill_restore(conditional_target_symbol_name, conditional_reg)
                if conditional_use_long_jump and preserve_jump_registers_with_landing else
                self.jump_symbol(conditional_target_symbol_name, conditional_reg)
                if conditional_use_long_jump else f"j {conditional_target_symbol_name}"
            )
            return f"""
        {generate_distinct_label_name(".__trampoline_landing_", block_uuid)}:
        {generate_distinct_label_name(".__trampoline_landing_", transient_block_uuid)}:
            {self.load_address("t0", "checkpoint_target_metadata")}
            ld t0, {self.CHECKPOINT_TARGET_SCRATCH_REG_ADDR}(t0)
            {checkpoint_restore}
        {generate_distinct_label_name(".__trampoline_", block_uuid)}:
        {generate_distinct_label_name(".__trampoline_", transient_block_uuid)}:
            {conditional_branch}
            {non_conditional_jump}
        {conditional_taken}:
            {conditional_jump}
        """

        return patch

    def indirect_branch_target_patch(self, target_symbol: gtirb.Symbol, *, use_scratch_registers: bool = False,
                                     use_long_jump: bool = True, jump_register: str = None,
                                     restore_before_jump: bool = True):
        scratch_count = 0
        if use_scratch_registers:
            scratch_count = 1 + (1 if use_long_jump and jump_register is None else 0)

        @self.constraints(scratch_registers=scratch_count)
        def patch(ctx):
            counter_reg = "t0"
            jump_reg = jump_register
            prologue = self.save_regs_to_first_spill(self.FIRST_SPILL_T0_T1)
            done_epilogue = self.restore_regs_from_first_spill(self.FIRST_SPILL_T0_T1)
            checkpoint_epilogue = self.restore_regs_from_first_spill(self.FIRST_SPILL_T0_T1) \
                if restore_before_jump else ""

            if use_scratch_registers:
                counter_reg = ctx.scratch_registers[0]
                if use_long_jump and jump_reg is None:
                    jump_reg = ctx.scratch_registers[1]
                prologue = ""
                done_epilogue = ""
                checkpoint_epilogue = ""

            if use_long_jump and jump_reg is None:
                jump_reg = "t0"

            target_name = target_symbol.name if hasattr(target_symbol, "name") else str(target_symbol)
            target_jump = self.jump_symbol(target_name, jump_reg) if use_long_jump else f"j {target_name}"
            if not use_scratch_registers and not restore_before_jump:
                checkpoint_taken = self.jump_symbol_with_first_spill_restore(
                    target_name, jump_reg, already_saved=True)
            else:
                checkpoint_taken = f"""
                    {checkpoint_epilogue}
                    {target_jump}
                """
            marker = self.pure_marker_assembly()
            first_marker, second_marker = (marker.splitlines() if marker is not None else
                [f'.word 0x{word:08x}' for word in self.MAGIC_WORDS])
            return f"""
                {first_marker}
                {second_marker}
                {prologue}
                {self.load_address(counter_reg, "checkpoint_cnt")}
                ld {counter_reg}, 0({counter_reg})
                beqz {counter_reg}, .L__indbr_transform_done{SYMBOL_SUFFIX}
                {checkpoint_taken}
            .L__indbr_transform_done{SYMBOL_SUFFIX}:
                {done_epilogue}
            """

        return patch

    def indirect_transform_uses_live_registers(self) -> bool:
        return True

    def indirect_transform_landing_pad_label(self, block_uuid: UUID):
        return self.landing_pad_entry_label(block_uuid)

    def indirect_transform_fallback_patch(self, target_symbol: gtirb.Symbol, *, landing_target_uuid=None,
                                          flags_live=True):
        target_symbol_name = self.landing_pad_entry_label(landing_target_uuid)
        return self.indirect_branch_target_patch(
            target_symbol_name, use_long_jump=True, jump_register="t0", restore_before_jump=False)

    def trampoline_target_names(self, fallthrough_target_symbol_name: str, branch_target_symbol_name: str, *,
                                fallthrough_target_uuid: UUID, branch_target_uuid: UUID,
                                landing_pad_targets=None):
        if landing_pad_targets is not None:
            landing_pad_targets.add(fallthrough_target_uuid)
            landing_pad_targets.add(branch_target_uuid)
        return (
            self.landing_pad_entry_label(fallthrough_target_uuid),
            self.landing_pad_entry_label(branch_target_uuid),
            {
                "use_long_jumps": True,
                "jump_register": "t0",
                "preserve_jump_registers_with_landing": True,
            },
        )

    def indirect_branch_operand(self, edge_type, last_inst, block: gtirb.CodeBlock = None) -> Optional[str]:
        if edge_type == gtirb.cfg.Edge.Type.Return or self.is_return_instruction(last_inst):
            return "ra"

        # The target is the last operand: `offset(base)` of a jalr, the address of a jal or branch.
        operands = [operand.strip() for operand in last_inst.op_str.split(",") if operand.strip()]
        if operands:
            return operands[-1]
        return None

    def instruction_must_rollback(self, instruction) -> bool:
        return instruction.mnemonic in {
            "ecall", "ebreak", "fence", "fence.i", "fence.tso", "sfence.vma",
            "wfi", "sret", "mret", "uret",
        }

    @staticmethod
    def is_return_instruction(instruction) -> bool:
        """`jalr zero, 0(ra)`, the real form of ret and c.jr ra."""
        operands = instruction.operands
        return (instruction.mnemonic == "jalr" and len(operands) == 3 and
                riscv64_link_register(instruction) == "zero" and
                instruction.reg_name(operands[1].reg) == "ra" and operands[2].imm == 0)

    @staticmethod
    def is_unconditional_jump(instruction) -> bool:
        """A direct jump without a link: `jal zero, target`, the real form of j and c.j."""
        return instruction.mnemonic == "jal" and riscv64_link_register(instruction) == "zero"

    @staticmethod
    def is_jump_at(contents, offset) -> bool:
        half = int.from_bytes(contents[offset:offset + 2], "little")
        if half & 3 == 3:
            return half & 0xfff == 0x6f or half & 0x7f == 0x63  # jal zero, and conditional branches
        return half & 3 == 1 and half >> 13 in (5, 6, 7)  # c.j, c.beqz, c.bnez

    def is_control_transfer_instruction(self, instruction) -> bool:
        mnemonic = instruction.mnemonic
        return mnemonic in {"jal", "jalr"} or mnemonic.startswith("b")

    def is_direct_transfer_instruction(self, instruction) -> bool:
        """Jumps and branches take an immediate target; JALR is indirect."""
        mnemonic = instruction.mnemonic.lower()
        if mnemonic.startswith("c."):
            mnemonic = mnemonic[2:]
        return mnemonic in {"j", "jal"} or mnemonic.startswith("b")

    def transient_pad_words(self):
        """The marker pair this mode places at the copy's reachable targets."""
        return tuple(self.MAGIC_WORDS)

    def transient_pad_passes(self, transient_section, decoder, state):
        """Design step 5: marker pads at the copy's reachable indirect targets."""
        from teapot.passes.transient.pad_transient_targets_pass import PadTransientTargetsPass

        return [PadTransientTargetsPass(transient_section, decoder, self.transient_pad_words(),
                                        arch=self, pad_return_sites=True, state=state,
                                        marker_assembly=self.pure_marker_assembly())]

    def transient_anchor_passes(self, transient_section, state):
        """Design step 5: pads displaced by later passes move back to block starts."""
        from teapot.passes.transient.pad_transient_targets_pass import AnchorTransientPadsPass

        pads = state.pads.require("the transient anchor pass")

        return [AnchorTransientPadsPass(transient_section, self.transient_pad_words(),
                                        padded=pads.padded_blocks, originals=pads.copy_blocks,
                                        marker_assembly=self.pure_marker_assembly())]

    def indirect_branch_check_patch(self, operand_str: str, transient_start_symbol: gtirb.Symbol,
                                    transient_end_symbol: gtirb.Symbol, text_start_symbol: gtirb.Symbol,
                                    text_end_symbol: gtirb.Symbol, reads_registers=None):
        @self.constraints(scratch_registers=3,
                          reads_registers=reads_registers or set())
        def patch(ctx):
            target_reg, temp_reg, magic_reg = ctx.scratch_registers[:3]
            # Every target in normal text and the copy carries the marker pair,
            # return sites included, and uninstrumented code does not. A wild
            # target faults on the load, and the runtime rolls that back.
            return f"""
                {self.materialize_target(target_reg, operand_str)}
                lw {temp_reg}, 0({target_reg})
                li {magic_reg}, 0x{self.MAGIC_WORDS[0]:08x}
                bne {temp_reg}, {magic_reg}, 2f
                lw {temp_reg}, 4({target_reg})
                li {magic_reg}, 0x{self.MAGIC_WORDS[1]:08x}
                beq {temp_reg}, {magic_reg}, 3f
            2:
                {self.jump_symbol("restore_checkpoint_MALFORMED_INDIRECT_BR", target_reg)}
            3:
                nop
            """

        return patch
