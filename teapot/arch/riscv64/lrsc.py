"""Identify short compiler-generated LR/SC retry loops in ordinary RV code."""

from bisect import bisect_left
from dataclasses import dataclass

import gtirb
from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG
from gtirb_rewriting import Pass, Patch

from teapot.arch.riscv64.operands import riscv64_atomic_memory_access
from teapot.utils.misc import symbol_address

# Integer operations emitted inside short atomic compare/exchange loops.
_INTEGER = {
    "add", "addi", "addiw", "addw", "and", "andi", "li", "lui", "mv", "nop",
    "or", "ori", "sll", "slli", "slliw", "sllw", "slt", "slti", "sltiu", "sltu",
    "sra", "srai", "sraiw", "sraw", "srl", "srli", "srliw", "srlw", "sub",
    "subw", "xor", "xori",
}
_BRANCH = {"beq", "beqz", "bne", "bnez", "blt", "bltu", "bge", "bgeu"}


@dataclass(frozen=True)
class RetryLoop:
    blocks: tuple
    size: int


def _target(interval, instruction):
    offset = instruction.address - interval.address
    for delta in range(instruction.size):
        expr = interval.symbolic_expressions.get(offset + delta)
        if expr is not None:
            if isinstance(expr, gtirb.SymAddrConst):
                address = symbol_address(expr.symbol)
                if address is not None:
                    return address + expr.offset
            return None
    operand = instruction.operands[-1]
    if operand.type == CS_OP_IMM:
        # The production RV decoder expands branch immediates to targets.
        return operand.imm
    return None


def _nonzero_test(instruction, status):
    mnemonic = instruction.mnemonic.removeprefix("c.")
    registers = [instruction.reg_name(op.reg) for op in instruction.operands if op.type == CS_OP_REG]
    return ((mnemonic == "bnez" and registers == [status]) or
            (mnemonic == "bne" and sorted(registers) == sorted((status, "zero"))))


def _address_register(instruction):
    for op in instruction.operands:
        if op.type == CS_OP_MEM:
            return op.mem.base
    return None


def _retry_end(interval, instructions):
    lr = next(instructions, None)
    if lr is None:
        return None
    operation = riscv64_atomic_memory_access(lr.mnemonic)
    if operation is None or operation[0] != "lr":
        return None
    address = _address_register(lr)
    if address is None:
        return None
    status = None
    for inst in instructions:
        end = inst.address + inst.size
        if end - lr.address > 64:
            break
        kind = inst.mnemonic.removeprefix("c.")
        if status is not None:
            if _nonzero_test(inst, status) and _target(interval, inst) == lr.address:
                return end
            break
        if kind in _INTEGER:
            continue
        if kind in _BRANCH:
            target = _target(interval, inst)
            if target is not None and target >= lr.address:
                continue
            break
        if (riscv64_atomic_memory_access(inst.mnemonic) == ("sc", operation[1]) and
                _address_register(inst) == address and inst.operands[0].type == CS_OP_REG):
            status = inst.reg_name(inst.operands[0].reg)
        else:
            break
    return None


def retry_loops(section, decoder):
    """Find contiguous word/doubleword LR/SC loops with an SC-failure backedge.

    The LR is a branch target and the branch closes its basic block. Decode
    just the small window at each candidate block start, across fallthrough
    blocks in the same interval. Accept both compressed and full-width retry
    branches, including a busy-lock backedge before SC.
    """
    loops = []
    for interval in section.byte_intervals:
        if interval.address is None:
            continue
        blocks = sorted((b for b in interval.blocks if isinstance(b, gtirb.CodeBlock) and b.size),
                        key=lambda b: (b.offset, b.size))
        offsets = [b.offset for b in blocks]
        contents = interval.contents
        for i, block in enumerate(blocks):
            start = block.offset
            # LR.W/LR.D have the atomic opcode and LR funct5, with rs2=0.
            word = int.from_bytes(contents[start:start + 4], "little")
            if word & 0xf9f0007f != 0x1000002f:
                continue
            disasm = decoder._get_riscv64_decoder(block)
            instructions = iter(disasm.disasm(contents[start:start + 64], block.address, count=16))
            end = _retry_end(interval, instructions)
            if end is None:
                continue
            selected = blocks[i:bisect_left(offsets, end - interval.address, i)]
            cursor = block.address
            for member in selected:
                if member.address != cursor:
                    break
                cursor += member.size
            else:
                if cursor == end:
                    loops.append(RetryLoop(tuple(selected), end - block.address))
    return loops


class RollbackBeforeLRSC(Pass):
    def __init__(self, arch, copy_mapping):
        self.arch = arch
        self.copy_mapping = copy_mapping

    def begin_module(self, module, functions, rewriting_ctx):
        # Every copied block gets its own barrier, including a target reached
        # directly by a trampoline or indirectly through a marker. The
        # existing marker and landing passes keep their entry prefixes.
        for uuid in sorted(self.arch.lrsc_blocks, key=str):
            block = self.copy_mapping.code_blocks_map[uuid]
            rewriting_ctx.insert_at(block, 0, Patch.from_function(
                self.arch.unconditional_restore_point_patch()))
