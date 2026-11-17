import re
from dataclasses import dataclass
from typing import Optional, Set

import gtirb
from capstone import CsInsn, CS_GRP_JUMP
from gtirb_rewriting import InsertionContext, patch_constraints
from gtirb_rewriting.assembly import Register, X86Syntax

from teapot.configs.runtime import SCRATCHPAD_SIZE
from teapot.passes.common.dift.x64 import X64DiftOperandHelpers
from teapot.passes.text.dift.base import TextDiftInstructionEffects, TextDiftLLVMBase


@dataclass(frozen=True)
class X64LLVMRegisterUsage:
    registers: Set[Register]
    has_reg_spill: bool


class X64TextDiftPropagationLLVMPass(TextDiftLLVMBase, X64DiftOperandHelpers):
    EXPECTED_ARCH = "x64"
    TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
    ASM_RETURN_BRANCH = "jmp"
    ALLOCATE_INST_PATCH_REGISTERS = True
    ALLOCATE_BLOCK_PATCH_REGISTERS = True
    # gtirb-rewriting's x86 scratch-register ABI allocates and spills GPRs.
    # Keep LLVM's generated replay snippets in that register class as well;
    # otherwise backend store combining can introduce XMM temporaries that the
    # GPR allocator cannot substitute or preserve.  The DIFT IR is integer and
    # pointer-only, so disabling SIMD changes only its lowering strategy.
    TARGET_FEATURES = (
        "-mmx,-sse,-sse2,-sse3,-ssse3,-sse4.1,-sse4.2,-sse4a,"
        "-avx,-avx2,-avx512f"
    )
    """
    LLVM optimized version of x64 text-section DIFT propagation.

    x64 still has target-specific operand capture: memory operands are captured
    with x86 addressing syntax and the generated LLVM assembly is remapped onto
    scratch registers selected by the live-register manager.
    """

    def __init__(self, reg_manager, section, decoder, arch, *, dift_layout):
        super().__init__(reg_manager, section, decoder, arch, dift_layout=dift_layout, insert_memlog=False)
        assert not self.insert_memlog

    def visit_inst(self, inst, inst_idx, inst_offset, block, function=None, live_registers=None):
        effects = self._rep_string_effects(inst)
        if effects is not None:
            # REP observes tag state between LLVM batches; its shared tag loop
            # runs after the original instruction, using the completed count.
            self._flush_dift(block, function, inst_idx, inst_offset)
            self._insert_rep_dift(effects, inst, inst_idx, inst_offset, block, function)
            return
        super().visit_inst(inst, inst_idx, inst_offset, block, function, live_registers)

    def _instruction_effects(self, block: gtirb.CodeBlock, inst: CsInsn):
        effects = self._x64_instruction_effects(block, inst)
        if effects is None:
            return None

        return TextDiftInstructionEffects(
            regs_read=effects.regs_read,
            regs_write=effects.regs_write,
            clear_dest_tags=effects.clear_dest_tags,
            mem_read=effects.mem_read_operand_str,
            mem_write=effects.mem_write_operand_str,
            mem_write_size=effects.mem_write_size,
            conditional=effects.conditional)

    def _block_flush_index(self, instructions):
        # CMP/TEST only produce flags, which have no DIFT tags. Flush before
        # their definition rather than spilling live flags between CMP and Jcc.
        if (len(instructions) >= 2 and instructions[-1].group(CS_GRP_JUMP)
                and instructions[-1].mnemonic not in ("jmp", "ljmp")
                and instructions[-2].mnemonic in ("cmp", "test")):
            return len(instructions) - 2
        return super()._block_flush_index(instructions)

    @staticmethod
    def _should_skip_effects(effects: TextDiftInstructionEffects) -> bool:
        if TextDiftLLVMBase._should_skip_effects(effects):
            return True
        return (
            not effects.clear_dest_tags
            and effects.mem_read == effects.mem_write
            and len(effects.regs_read) == 0
            and len(effects.regs_write) == 0
        )

    def _get_register_usage(self, asm):
        regs = {
            self.rewriting_ctx._abi.get_register(r)
            for r in re.findall("%([0-9a-zA-Z]+)", asm)
            if r not in ("rip", "rsp")
        }

        has_reg_spill = "%rsp" in asm or "push" in asm
        return X64LLVMRegisterUsage(regs, has_reg_spill)

    def _build_store_values_patch(self, inst: CsInsn, capture_operands, scratch_plan=None,
                                  conditional: Optional[str] = None, conditional_slot: Optional[int] = None):
        has_segmented_operand = any(
            self.arch.mem_operand_segment(mem_operand_str) is not None
            for _, mem_operand_str, _ in capture_operands)
        scratch_registers = (2 if has_segmented_operand else 1) if capture_operands else 0
        asm = ""

        def store_r1(scratchpad_idx: int):
            return f"mov scratchpad+{scratchpad_idx * 8}, {{0}}\n"

        if conditional:
            asm += f"mov qword ptr scratchpad+{conditional_slot * 8}, 0\n"
            asm += f"set{conditional} byte ptr scratchpad+{conditional_slot * 8}\n"

        for scratchpad_idx, mem_operand_str, _ in capture_operands:
            asm += self.arch.effective_address_snippet(
                "{0}", mem_operand_str, "{1}" if has_segmented_operand else None)
            asm += store_r1(scratchpad_idx)

        @patch_constraints(x86_syntax=X86Syntax.INTEL, scratch_registers=scratch_registers)
        def patch(ctx: InsertionContext):
            if not (capture_operands or conditional):
                return ""
            if not capture_operands:
                return asm

            r1: Register = ctx.scratch_registers[0]
            segment_reg = ctx.scratch_registers[1] if has_segmented_operand else None
            return asm.format(r1.name, segment_reg.name if segment_reg else "")

        return patch

    def _build_optimized_dift_values_patch(self, assembly: str, registers: X64LLVMRegisterUsage, *,
                                           scratch_plan=None):
        # High-byte operands forbid a REX prefix on the whole instruction.
        # Keep every participating GPR in its original LLVM register, including
        # the destination: remapping even that to r8-r15 makes AH/BH/CH/DH illegal.
        fixed = set()
        for line in assembly.splitlines():
            if re.search(r"%[abcd]h\b", line):
                fixed.update(self._get_register_usage(line).registers)
        remapped = registers.registers - fixed

        @patch_constraints(scratch_registers=len(remapped), clobbers_flags=True,
                           clobbers_registers={reg.name for reg in fixed})
        def patch(ctx: InsertionContext):
            asm = assembly.strip()
            if registers.has_reg_spill:
                asm = f"""
                    movq %rsp, old_rsp
                    leaq scratchpad+{SCRATCHPAD_SIZE - 16}, %rsp
                """ + asm

            # Map LLVM registers to allocated scratch slots canonically; the
            # usage set is otherwise ordered by the process's random hash seed.
            for reg_idx, register in enumerate(self._ordered_registers(remapped)):
                for size, name in register.sizes.items():
                    asm = asm.replace(f"%{name}", f"%tmpr{reg_idx}:{size}")

            for reg_idx, register in enumerate(ctx.scratch_registers):
                for size, name in register.sizes.items():
                    asm = asm.replace(f"%tmpr{reg_idx}:{size}", f"%{name}")

            if registers.has_reg_spill:
                asm += """
                    movq old_rsp, %rsp
                """

            return asm

        return patch
