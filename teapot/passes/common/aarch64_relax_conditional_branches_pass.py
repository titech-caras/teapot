from dataclasses import dataclass
from bisect import bisect_left, bisect_right
from typing import Dict, List, Optional, Tuple

import gtirb
from gtirb_rewriting import _auxdata_offsetmap
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_rewriting import RewritingContext
from capstone import CS_OP_IMM, CS_OP_REG

from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.operands import aarch64_register_number
from teapot.parts import SHARED_PREFIX
from teapot.passes.mixins import VisitorPassMixin
from teapot.passes.mixins.visitor_pass_mixin import block_order
from teapot.passes.common.aarch64_preserving_transfers import (
    PreservingTransfers, SUB_SP, ADD_SP, SAVE_TEMP, LOAD_TEMP, TRANSFER_SLOT, RET_IP, words,
)
from teapot.utils.misc import (
    conditional_branch_edge, distinguish_edges, get_or_insert_symbol, new_label_name)


def _section_order(section: gtirb.Section):
    # module.sections is a set hashed by identity; the walk decides label names.
    return (section.address is None, section.address or 0, section.name, section.uuid.int)


@dataclass
class _BranchTarget:
    symbol: gtirb.Symbol
    addend: int
    address: Optional[int]


@dataclass
class _Replacement:
    offset: int
    bytes: bytes
    target: Optional[_BranchTarget] = None
    skip_target: Optional[_BranchTarget] = None
    symbolic_expressions: Optional[Tuple[Tuple[int, _BranchTarget, set], ...]] = None
    needs_skip_target: bool = False

    @property
    def delta(self) -> int:
        return len(self.bytes) - 4


class AArch64RelaxConditionalBranchesPass(VisitorPassMixin):
    SHORT_BRANCH_SAFETY_MARGIN = 4096
    CONDITIONAL_BRANCH_SAFETY_MARGIN = 32768
    DIRECT_BRANCH_SAFETY_MARGIN = 1048576
    ADR_SAFETY_MARGIN = 32768
    LITERAL_LOAD_SAFETY_MARGIN = 32768

    def __init__(self, decoder: GtirbInstructionDecoder, *, direct_pads, far_parts=False):
        self.decoder = decoder
        self.far_parts = far_parts
        # Kept in the pass API for callers. Trusted continuations retain the
        # exact original direct target, including entries after marker pads.
        self.relaxed_instructions = 0

    def begin_module(self, module: gtirb.Module, functions, rewriting_ctx: RewritingContext) -> None:
        super().begin_module(module, functions, rewriting_ctx)
        self.relaxed_instructions = 0
        self.replacements_by_interval: Dict[gtirb.ByteInterval, List[_Replacement]] = {}
        forwarding = module.aux_data.get("symbolForwarding")
        self.symbol_forwarding = forwarding.data if forwarding is not None else {}
        sections = sorted(module.sections, key=_section_order)
        self.preserving = PreservingTransfers(module)
        # Cross-section distances are chosen by the final linker. In a large
        # image protect all internal cross-section transfers, including the
        # trampoline's jump AFTER restoring the original x16.
        self.large_image = sum(interval.size for section in sections
                               if gtirb.Section.Flag.Executable in section.flags
                               for interval in section.byte_intervals) >= self._branch_range('b')
        self.code_block_by_address = {
            block.address: block
            for section in sections
            for block in sorted(section.code_blocks, key=block_order)
            if block.address is not None
        }
        for section in sections:
            if gtirb.Section.Flag.Executable in section.flags:
                self.visit_code_blocks(section)
        self._apply_replacements()
        shared = self.preserving.shared_landings() if self.far_parts else {}
        self.preserving.apply(self.replacements_by_interval)
        self.preserving.share(shared)
        self.relaxed_instructions += len(shared)  # they take room, too: one more round
        print(
            f"[teapot] AArch64RelaxConditionalBranchesPass relaxed {self.relaxed_instructions} instructions",
            flush=True,
        )

    def visit_code_block(self, block: gtirb.CodeBlock, function=None):
        if block.size == 0:
            return

        instructions = list(self.decoder.get_instructions(block))
        if not instructions:
            return

        instruction_offset = 0
        for idx, instruction in enumerate(instructions):
            self._visit_instruction(block, instructions, idx, instruction_offset)
            instruction_offset += instruction.size

    def _visit_instruction(self, block: gtirb.CodeBlock, instructions, instruction_idx: int, inst_offset: int):
        instruction = instructions[instruction_idx]
        if self._relax_literal_load(block, instruction, inst_offset):
            return
        if self._relax_adr(block, instruction, inst_offset):
            return

        target = self._branch_target(block, instructions, instruction_idx, inst_offset)
        if target is None:
            return
        if target.symbol.name.startswith('.L__teapot_ip_continue'):
            return  # the fixed, local skip over an eight-byte restore landing
        shared = target.symbol.name.startswith(SHARED_PREFIX)
        if shared and instruction.mnemonic.lower() in ("b", "bl"):
            # Into another part of the same program (teapot/parts.py), where X16 can be live. If all parts together are
            # small enough for a direct branch, it stays; the audit of the linked program refuses a veneer.
            if self.far_parts:
                self._relax_direct_branch(block, instruction, inst_offset, target)
            return
        if target.address is None and not shared:
            self._relax_external_direct_branch(block, instruction, inst_offset, target)
            return

        cross_section = (self.large_image and isinstance(target.symbol.referent, gtirb.CodeBlock)
                         and target.symbol.referent.byte_interval.section is not block.byte_interval.section)
        if not shared and not cross_section and not self._branch_out_of_range(
                block, inst_offset, instruction.mnemonic, target.address):
            return

        if self._relax_direct_branch(block, instruction, inst_offset, target):
            return

        inverted_branch = AArch64Architecture.invert_conditional_branch(
            instruction.mnemonic, instruction.op_str, ".")
        if inverted_branch is None:
            return
        if inst_offset + instruction.size > block.size:
            return
        replacement = self._encode_long_branch(instruction, inverted_branch)
        if replacement is None:
            return
        self.replacements_by_interval.setdefault(block.byte_interval, []).append(_Replacement(
            offset=block.offset + inst_offset,
            bytes=replacement,
            target=target,
            skip_target=self._skip_target(block, instructions, instruction_idx),
            needs_skip_target=True,
        ))
        self.relaxed_instructions += 1

    def _relax_direct_branch(self, block: gtirb.CodeBlock, instruction, inst_offset: int,
                             target: _BranchTarget) -> bool:
        """Preserve IP0 through a private restoring landing, without a veneer.

        IP1 is restored before the transfer; NZCV is untouched. RET x16 is the runtime's existing
        trusted-continuation mechanism: it has no BTI landing requirement and
        does not add an application indirect target. Calls set LR explicitly.
        """
        mnemonic = instruction.mnemonic.lower()
        if mnemonic not in ("b", "bl"):
            return False
        if not isinstance(target.symbol.referent, gtirb.CodeBlock) and not target.symbol.name.startswith(SHARED_PREFIX):
            return False
        if self.preserving.scratchpad is None:
            # The production pipeline imports this runtime symbol. Small
            # standalone IR fixtures only need it when a transfer grows long.
            self.preserving.scratchpad = gtirb.Symbol(
                'scratchpad', payload=gtirb.ProxyBlock(module=self.module), module=self.module)
        scratch = _BranchTarget(self.preserving.scratchpad, TRANSFER_SLOT, None)
        landing = _BranchTarget(self.preserving.landing(target), 0, None)
        if mnemonic == 'bl':
            # BL overwrites LR, so it is a proven-dead address temporary. Calls
            # need neither a shadow-stack access nor a temporary IP1 spill.
            replacement = words(0x9000001e, 0xf90003d0)  # ADRP x30; STR x16,[x30]
            scratch_offset = 0
        else:
            replacement = words(SUB_SP, SAVE_TEMP, 0x90000011, 0xf9000230, LOAD_TEMP, ADD_SP)
            scratch_offset = 8
        landing_offset = len(replacement)
        replacement += self._encode_adrp_add(16)
        expressions = [(scratch_offset, scratch, {gtirb.SymbolicExpression.Attribute.PAGE}),
                       (scratch_offset + 4, scratch, {gtirb.SymbolicExpression.Attribute.LO12}),
                       (landing_offset, landing, {gtirb.SymbolicExpression.Attribute.PAGE}),
                       (landing_offset + 4, landing, {gtirb.SymbolicExpression.Attribute.LO12})]
        continuation = None
        if mnemonic == 'bl':
            continuation = gtirb.Symbol(
                name=new_label_name(self.module, '.L__teapot_ip_return', block),
                payload=gtirb.CodeBlock(size=0), module=self.module)
            expressions.append((len(replacement), _BranchTarget(continuation, 0, None), set()))
            replacement += words(0x1000001e)  # ADR x30, continuation
        replacement += words(RET_IP)
        edit = _Replacement(
            offset=block.offset + inst_offset,
            bytes=replacement,
            symbolic_expressions=tuple(expressions),
        )
        self.replacements_by_interval.setdefault(block.byte_interval, []).append(edit)
        if continuation is not None:
            self.preserving.returns.append((block.byte_interval, edit, continuation))
        self.relaxed_instructions += 1
        return True

    def _relax_external_direct_branch(self, block: gtirb.CodeBlock, instruction,
                                      inst_offset: int, target: _BranchTarget) -> bool:
        """Replace an external B/BL with an inline GOT-based IP0 veneer."""
        mnemonic = instruction.mnemonic.lower()
        if mnemonic not in ("b", "bl"):
            return False
        if target.addend != 0 or not isinstance(target.symbol.referent, gtirb.ProxyBlock):
            return False

        branch = 0xD63F0200 if mnemonic == "bl" else 0xD61F0200
        replacement = self._encode_adrp_ldr(16) + branch.to_bytes(4, "little")
        self.replacements_by_interval.setdefault(block.byte_interval, []).append(_Replacement(
            offset=block.offset + inst_offset,
            bytes=replacement,
            symbolic_expressions=(
                (0, target, {
                    gtirb.SymbolicExpression.Attribute.GOT,
                    gtirb.SymbolicExpression.Attribute.PAGE,
                }),
                (4, target, {
                    gtirb.SymbolicExpression.Attribute.GOT,
                    gtirb.SymbolicExpression.Attribute.LO12,
                }),
            ),
        ))
        self.relaxed_instructions += 1
        return True

    def _relax_literal_load(self, block: gtirb.CodeBlock, instruction,
                            inst_offset: int) -> bool:
        """Replace a range-fragile GPR literal load with ADRP plus LDR.

        AArch64 literal loads have a signed 19-bit word-scaled displacement and
        therefore only reach roughly one MiB.  A symbolic literal in a different
        section has no stable range after the linker lays out large rewritten
        sections.  Reusing the destination GPR as the temporary page base keeps
        the transformation register-neutral.
        """
        if instruction.mnemonic.lower() != "ldr":
            return False
        if len(instruction.operands) < 2 or instruction.operands[1].type != CS_OP_IMM:
            return False

        target = self._symbolic_target(block, inst_offset, instruction)
        if target is None or target.address is None:
            return False
        if gtirb.SymbolicExpression.Attribute.GOT in self._symbolic_attributes(
                block, inst_offset, instruction):
            return False
        if not self._literal_load_needs_relaxation(block, inst_offset, target):
            return False

        reg_num = self._destination_register_number(instruction)
        if reg_num is None:
            return False
        reg_name = instruction.reg_name(instruction.operands[0].reg)
        if not reg_name.startswith("x"):
            return False

        replacement = self._encode_adrp_ldr(reg_num)
        self.replacements_by_interval.setdefault(block.byte_interval, []).append(_Replacement(
            offset=block.offset + inst_offset,
            bytes=replacement,
            symbolic_expressions=(
                (0, target, {gtirb.SymbolicExpression.Attribute.PAGE}),
                (4, target, {gtirb.SymbolicExpression.Attribute.LO12}),
            ),
        ))
        self.relaxed_instructions += 1
        return True

    def _literal_load_needs_relaxation(self, block: gtirb.CodeBlock,
                                       inst_offset: int, target: _BranchTarget) -> bool:
        source_interval = block.byte_interval
        target_interval = getattr(target.symbol.referent, "byte_interval", None)
        if (source_interval is not None and target_interval is not None and
                source_interval.section is not target_interval.section):
            return True

        source_address = self._block_layout_address(block)
        if source_address is None or target.address is None:
            return False
        source_address += inst_offset
        literal_range = 1048576 - self.LITERAL_LOAD_SAFETY_MARGIN
        delta = target.address - source_address
        return delta < -literal_range or delta > literal_range - 4

    def _relax_adr(self, block: gtirb.CodeBlock, instruction, inst_offset: int) -> bool:
        if instruction.mnemonic.lower() != "adr":
            return False

        target = self._symbolic_target(block, inst_offset, instruction)
        if target is None or target.address is None:
            return False
        if not self._adr_needs_relaxation(block, inst_offset, target):
            return False
        if gtirb.SymbolicExpression.Attribute.GOT in self._symbolic_attributes(block, inst_offset, instruction):
            return False

        reg_num = self._destination_register_number(instruction)
        if reg_num is None:
            return False

        replacement = self._encode_adrp_add(reg_num)
        self.replacements_by_interval.setdefault(block.byte_interval, []).append(_Replacement(
            offset=block.offset + inst_offset,
            bytes=replacement,
            symbolic_expressions=(
                (0, target, {gtirb.SymbolicExpression.Attribute.PAGE}),
                (4, target, {gtirb.SymbolicExpression.Attribute.LO12}),
            ),
        ))
        self.relaxed_instructions += 1
        return True

    def _adr_needs_relaxation(self, block: gtirb.CodeBlock,
                              inst_offset: int, target: _BranchTarget) -> bool:
        source_interval = block.byte_interval
        target_interval = getattr(target.symbol.referent, "byte_interval", None)
        if (source_interval is not None and target_interval is not None and
                source_interval.section is not target_interval.section):
            return True
        return self._adr_out_of_range(block, inst_offset, target.address)

    def _branch_target(self, block: gtirb.CodeBlock, instructions, instruction_idx: int,
                       inst_offset: int) -> Optional[_BranchTarget]:
        instruction = instructions[instruction_idx]
        symbolic_target = self._symbolic_target(block, inst_offset, instruction)
        if symbolic_target is not None:
            return self._forward_branch_target(symbolic_target)

        if instruction_idx == len(instructions) - 1:
            edge_target = self._terminator_branch_target(block)
            if edge_target is not None:
                symbol = get_or_insert_symbol(
                    new_label_name(self.module, ".L__aarch64_long_branch_target", edge_target),
                    edge_target,
                    self.module,
                )
                return _BranchTarget(symbol, 0, self._block_layout_address(edge_target))

        immediate_target = self._immediate_target(instruction)
        if immediate_target is None:
            return None
        target_block = self.code_block_by_address.get(immediate_target)
        if target_block is None:
            return None
        symbol = get_or_insert_symbol(
            new_label_name(self.module, ".L__aarch64_long_branch_target", target_block),
            target_block,
            self.module,
        )
        return _BranchTarget(symbol, 0, self._block_layout_address(target_block))

    def _forward_branch_target(self, target: _BranchTarget) -> _BranchTarget:
        symbol = target.symbol
        seen = set()
        while symbol in self.symbol_forwarding and symbol not in seen:
            seen.add(symbol)
            symbol = self.symbol_forwarding[symbol]
        if symbol is target.symbol:
            return target
        symbol_address = self._symbol_address(symbol)
        address = None if symbol_address is None else symbol_address + target.addend
        return _BranchTarget(symbol, target.addend, address)

    @staticmethod
    def _symbolic_target(block: gtirb.CodeBlock, inst_offset: int, instruction) -> Optional[_BranchTarget]:
        symexpr = AArch64RelaxConditionalBranchesPass._instruction_symbolic_expression(
            block, inst_offset, instruction
        )
        if not isinstance(symexpr, gtirb.SymAddrConst):
            return None

        symbol_address = AArch64RelaxConditionalBranchesPass._symbol_address(symexpr.symbol)
        if symbol_address is None and not isinstance(symexpr.symbol.referent, gtirb.ProxyBlock):
            return None

        address = None if symbol_address is None else symbol_address + symexpr.offset
        return _BranchTarget(symexpr.symbol, symexpr.offset, address)

    @staticmethod
    def _symbolic_attributes(block: gtirb.CodeBlock, inst_offset: int, instruction):
        symexpr = AArch64RelaxConditionalBranchesPass._instruction_symbolic_expression(
            block, inst_offset, instruction
        )
        if not isinstance(symexpr, gtirb.SymAddrConst):
            return set()
        return set(symexpr.attributes)

    @staticmethod
    def _instruction_symbolic_expression(block: gtirb.CodeBlock, inst_offset: int, instruction):
        interval = block.byte_interval
        if interval is None:
            return None

        offsets = []
        imm_offset = getattr(instruction, "imm_offset", None)
        if imm_offset is not None:
            offsets.append(block.offset + inst_offset + imm_offset)
        offsets.append(block.offset + inst_offset)

        for offset in dict.fromkeys(offsets):
            symexpr = interval.symbolic_expressions.get(offset)
            if symexpr is not None:
                return symexpr
        return None

    @staticmethod
    def _symbol_address(symbol: gtirb.Symbol) -> Optional[int]:
        payload = symbol.referent
        if payload is None:
            return None
        if isinstance(payload, gtirb.ProxyBlock):
            return None
        return AArch64RelaxConditionalBranchesPass._block_layout_address(payload)

    @staticmethod
    def _block_layout_address(block) -> Optional[int]:
        interval = getattr(block, "byte_interval", None)
        if interval is not None and interval.address is not None:
            return interval.address + block.offset
        return getattr(block, "address", None)

    @classmethod
    def _branch_out_of_range(cls, block: gtirb.CodeBlock, inst_offset: int, mnemonic: str,
                             target_address: int) -> bool:
        source_address = cls._block_layout_address(block)
        if source_address is None:
            return False
        source_address += inst_offset

        branch_range = cls._branch_range(mnemonic)
        if branch_range is None:
            return False

        delta = target_address - source_address
        return delta < -branch_range or delta > branch_range - 4

    @classmethod
    def _adr_out_of_range(cls, block: gtirb.CodeBlock, inst_offset: int, target_address: int) -> bool:
        source_address = cls._block_layout_address(block)
        if source_address is None:
            return False
        source_address += inst_offset

        adr_range = 1048576 - cls.ADR_SAFETY_MARGIN
        delta = target_address - source_address
        return delta < -adr_range or delta > adr_range - 4

    @classmethod
    def _branch_range(cls, mnemonic: str) -> Optional[int]:
        mnemonic = mnemonic.lower()
        if mnemonic in ("tbz", "tbnz"):
            return 32768 - cls.SHORT_BRANCH_SAFETY_MARGIN
        if mnemonic in ("cbz", "cbnz") or mnemonic.startswith("b."):
            return 1048576 - cls.CONDITIONAL_BRANCH_SAFETY_MARGIN
        if mnemonic in ("b", "bl"):
            return 134217728 - cls.DIRECT_BRANCH_SAFETY_MARGIN
        return None

    @staticmethod
    def _terminator_branch_target(block: gtirb.CodeBlock) -> Optional[gtirb.CodeBlock]:
        branch_edge = conditional_branch_edge(block)
        if branch_edge is None or not isinstance(branch_edge.target, gtirb.CodeBlock):
            return None
        return branch_edge.target

    def _skip_target(self, block: gtirb.CodeBlock, instructions, instruction_idx: int) -> Optional[_BranchTarget]:
        if instruction_idx != len(instructions) - 1:
            return None

        _, fallthrough_edges = distinguish_edges(block.outgoing_edges)
        if not fallthrough_edges or not isinstance(fallthrough_edges[0].target, gtirb.CodeBlock):
            return None

        fallthrough_target = fallthrough_edges[0].target
        symbol = get_or_insert_symbol(
            new_label_name(self.module, ".L__aarch64_long_branch_fallthrough", fallthrough_target),
            fallthrough_target,
            self.module,
        )
        return _BranchTarget(symbol, 0, self._block_layout_address(fallthrough_target))

    @staticmethod
    def _immediate_target(instruction) -> Optional[int]:
        immediates = [operand.imm for operand in instruction.operands if operand.type == CS_OP_IMM]
        if immediates:
            return immediates[-1]
        return None

    @staticmethod
    def _encode_long_branch(instruction, inverted_branch: str) -> Optional[bytes]:
        if not inverted_branch:
            return None
        try:
            word = int.from_bytes(bytes(instruction.bytes), "little")
        except AttributeError:
            return None

        mnemonic = instruction.mnemonic.lower()
        if mnemonic in ("cbz", "cbnz") or mnemonic.startswith("b."):
            word &= ~0x00ffffe0
            word |= 2 << 5
            if mnemonic in ("cbz", "cbnz"):
                word ^= 1 << 24
            else:
                word ^= 1
        elif mnemonic in ("tbz", "tbnz"):
            word &= ~0x0007ffe0
            word |= 2 << 5
            word ^= 1 << 24
        else:
            return None

        # The inverted branch skips over the symbolic unconditional branch
        # when the original condition is false.
        return word.to_bytes(4, "little") + (0x14000000).to_bytes(4, "little")

    @staticmethod
    def _destination_register_number(instruction) -> Optional[int]:
        if not instruction.operands or instruction.operands[0].type != CS_OP_REG:
            return None
        return aarch64_register_number(instruction.reg_name(instruction.operands[0].reg))

    @staticmethod
    def _encode_adrp_add(reg_num: int) -> bytes:
        adrp = 0x90000000 | reg_num
        add = 0x91000000 | (reg_num << 5) | reg_num
        return adrp.to_bytes(4, "little") + add.to_bytes(4, "little")

    @staticmethod
    def _encode_adrp_ldr(reg_num: int) -> bytes:
        adrp = 0x90000000 | reg_num
        ldr = 0xF9400000 | (reg_num << 5) | reg_num
        return adrp.to_bytes(4, "little") + ldr.to_bytes(4, "little")

    def _apply_replacements(self) -> None:
        for interval, replacements in self.replacements_by_interval.items():
            replacements.sort(key=lambda replacement: replacement.offset)
            if not replacements:
                continue
            old_size = interval.size
            self._rewrite_interval_contents(interval, replacements)
            self._rewrite_interval_symbolic_expressions(interval, replacements)
            self._rewrite_instruction_offsets(interval, replacements)
            self._rewrite_interval_blocks(interval, replacements)
            self._create_missing_skip_targets(interval, replacements)
            added_symexpr_offsets = self._add_replacement_symbolic_expressions(interval, replacements)
            self._rewrite_symbolic_expression_sizes(interval, replacements, added_symexpr_offsets)
            total_delta = sum(replacement.delta for replacement in replacements)
            interval.size = old_size + total_delta
            if interval.initialized_size is not None:
                interval.initialized_size = len(interval.contents)
                if interval.size < interval.initialized_size:
                    interval.size = interval.initialized_size

    @staticmethod
    def _rewrite_interval_contents(interval: gtirb.ByteInterval, replacements: List[_Replacement]) -> None:
        contents = bytes(interval.contents)
        rewritten = bytearray()
        source_offset = 0
        for replacement in replacements:
            rewritten += contents[source_offset:replacement.offset]
            rewritten += replacement.bytes
            source_offset = replacement.offset + 4
        rewritten += contents[source_offset:]
        interval.contents = bytes(rewritten)

    @staticmethod
    def _rewrite_interval_symbolic_expressions(interval: gtirb.ByteInterval,
                                               replacements: List[_Replacement]) -> None:
        new_symexprs = {}
        replacement_idx = 0
        delta = 0

        for offset, symexpr in sorted(interval.symbolic_expressions.items()):
            while (replacement_idx < len(replacements) and
                   offset >= replacements[replacement_idx].offset + 4):
                delta += replacements[replacement_idx].delta
                replacement_idx += 1

            if (replacement_idx < len(replacements) and
                    replacements[replacement_idx].offset <= offset < replacements[replacement_idx].offset + 4):
                continue

            new_symexprs[offset + delta] = symexpr

        interval.symbolic_expressions = new_symexprs

    @staticmethod
    def _rewrite_instruction_offsets(interval: gtirb.ByteInterval,
                                     replacements: List[_Replacement]) -> None:
        # This relaxation edits bytes directly, bypassing RewritingContext's
        # split/join hooks. CFI describes instruction boundaries, including the
        # end of a procedure: an external BL expanded to ADRP/LDR/BLR must keep
        # its whole call inside the FDE. Masks at replaced instructions expire;
        # CFI at their start still describes the state before the replacement.
        starts = [replacement.offset for replacement in replacements]
        ends = [start + 4 for start in starts]
        deltas = [0]
        for replacement in replacements:
            deltas.append(deltas[-1] + replacement.delta)
        for table_def, remove_replaced in (
                (_auxdata_offsetmap.live_register_sets, True),
                (_auxdata_offsetmap.cfi_directives, False)):
            table = table_def.get(interval.module)
            if table is None:
                continue
            for block in interval.blocks:
                if block not in table:
                    continue
                before_block = deltas[bisect_left(starts, block.offset)]
                moved = {}
                for displacement, value in table[block].items():
                    position = block.offset + displacement
                    index = bisect_right(ends, position)
                    if remove_replaced and index < len(starts) and starts[index] <= position:
                        continue
                    moved[displacement + deltas[index] - before_block] = value
                table[block] = moved

    @staticmethod
    def _rewrite_interval_blocks(interval: gtirb.ByteInterval, replacements: List[_Replacement]) -> None:
        replacement_offsets = [replacement.offset for replacement in replacements]
        prefix_delta = [0]
        for replacement in replacements:
            prefix_delta.append(prefix_delta[-1] + replacement.delta)

        for block in list(interval.blocks):
            original_start = block.offset
            original_end = block.offset + block.size
            before_idx = bisect_left(replacement_offsets, original_start)
            end_idx = bisect_left(replacement_offsets, original_end)
            delta_before = prefix_delta[before_idx]
            delta_inside = prefix_delta[end_idx] - prefix_delta[before_idx]
            block.offset = original_start + delta_before
            block.size += delta_inside

    def _create_missing_skip_targets(self, interval: gtirb.ByteInterval, replacements: List[_Replacement]) -> None:
        delta = 0
        for replacement in replacements:
            if not replacement.needs_skip_target:
                delta += replacement.delta
                continue
            if replacement.skip_target is None:
                skip_block = gtirb.CodeBlock(
                    size=0,
                    offset=replacement.offset + delta + len(replacement.bytes),
                    byte_interval=interval,
                )
                skip_symbol = gtirb.Symbol(
                    name=new_label_name(self.module, ".L__aarch64_long_branch_skip", skip_block),
                    payload=skip_block,
                    module=self.module,
                )
                replacement.skip_target = _BranchTarget(skip_symbol, 0, None)
            delta += replacement.delta

    @staticmethod
    def _add_replacement_symbolic_expressions(interval: gtirb.ByteInterval,
                                              replacements: List[_Replacement]) -> List[int]:
        added_offsets = []
        delta = 0
        for replacement in replacements:
            if replacement.symbolic_expressions is None:
                assert replacement.skip_target is not None
                assert replacement.target is not None
                symbolic_expressions = (
                    (0, replacement.skip_target, set()),
                    (4, replacement.target, set()),
                )
            else:
                symbolic_expressions = replacement.symbolic_expressions

            for relative_offset, target, attributes in symbolic_expressions:
                offset = replacement.offset + delta + relative_offset
                interval.symbolic_expressions[offset] = gtirb.SymAddrConst(
                    offset=target.addend,
                    symbol=target.symbol,
                    attributes=attributes,
                )
                added_offsets.append(offset)
            delta += replacement.delta
        return added_offsets

    def _rewrite_symbolic_expression_sizes(self, interval: gtirb.ByteInterval, replacements: List[_Replacement],
                                           added_offsets: List[int]) -> None:
        sizes = self.module.aux_data.get("symbolicExpressionSizes")
        if sizes is None:
            self.module.aux_data["symbolicExpressionSizes"] = gtirb.AuxData(
                type_name="mapping<Offset,uint64_t>",
                data={},
            )
            sizes = self.module.aux_data["symbolicExpressionSizes"]

        new_sizes = {}
        # AuxData maps have no address ordering guarantee (especially after
        # another relaxation round). Compute each key's shift independently.
        replacement_ends = [replacement.offset + 4 for replacement in replacements]
        deltas = [0]
        for replacement in replacements:
            deltas.append(deltas[-1] + replacement.delta)
        for key, size in sizes.data.items():
            if key.element_id is not interval:
                new_sizes[key] = size
                continue

            offset = key.displacement
            replacement_idx = bisect_right(replacement_ends, offset)

            if (replacement_idx < len(replacements) and
                    replacements[replacement_idx].offset <= offset < replacements[replacement_idx].offset + 4):
                continue

            new_sizes[gtirb.Offset(element_id=interval,
                                  displacement=offset + deltas[replacement_idx])] = size

        for offset in added_offsets:
            new_sizes[gtirb.Offset(element_id=interval, displacement=offset)] = 4

        sizes.data = new_sizes
