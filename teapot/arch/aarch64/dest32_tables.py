"""Recover LLVM's uncompressed AArch64 jump tables that the lift leaves as raw data.

When LLVM cannot compress a jump table (for example because the function holds
inline assembly, whose size it cannot bound), it lowers the dispatch as
JumpTableDest32, anchored at the ADR itself:

        adrp  xT, .LJTI0_0
        add   xT, xT, :lo12:.LJTI0_0
    .Ltmp0:
        adr   xB, .Ltmp0
        ldrsw xE, [xT, xI, lsl #2]
        add   xB, xB, xE
        ...                         (unrelated instructions may be scheduled here)
        br    xB
    .LJTI0_0:
        .word .LBB0_3-.Ltmp0 ...

DDisasm 88e5c716 symbolizes the ADR and the table label but neither the
entries nor the BR's targets: the entries keep their original byte offsets
and the BR keeps a proxy edge. After relayout the rewritten BR lands at
anchor + stale offset, in normal execution as well as in simulation. In the
normal copy that is usually inside the anchor's own indirect-target check,
which then enters the transient copy at depth 0 and aborts in
restore_checkpoint (checkpoint_cnt > 0).

This recovery gives such a table the form DDisasm gives the tables it does
recover: ``.LBB - anchor`` entries and Branch edges to their blocks. The
existing machinery then keeps the transient copy's ADR on the normal anchor,
marks every case block and lets the canary pass see an intrafunction dispatch.

A table is recovered only when every fact is proven from the lift:
the exact LLVM sequence, a table address that is the same ADRP/ADD :lo12: pair
on every path into the dispatch, an index bounded by ``cmp wI|xI, #N`` +
``b.hi``/``b.ls`` on every path into the dispatch (and, for a 32-bit compare, a
32-bit definition of the index), or an unsigned CSEL/UMIN clamp, a data block that holds exactly the entries
with no other symbol or symbolic expression, and an entry that names a block
start of the same function. Any dispatch with the anchor shape that fails a
proof is refused: leaving it raw is a silent wrong jump.

The table address is proven by a forward must-analysis over the function's
lifted CFG (``_TableAddresses``): LLVM often hoists the ADRP/ADD out of a loop
into a callee-saved register, or rematerializes it on some paths after reusing
the register, so the pair need not be next to the dispatch. Every register
starts unknown wherever the lift cannot show how control arrives (function
entries, blocks with no lifted predecessor or one outside the function, and
blocks whose address the program takes); only ADRP, ADD :lo12: and register
moves give a register a known address; any other write, and a call for the
caller-saved registers (AAPCS64), makes it unknown. Raw dispatches of the same
function have no edges while they are being proven, so every recovered dispatch
is proven again once all tables are recovered (``_Recovery.verify``): then each
of their jumps is an edge of the CFG the proof ran on.

Opt-in (``guess_extent``, off by default): a dispatch whose index no bound
check covers (llparse's ``default: __builtin_unreachable()``) takes its entry
count from the binary instead (``_Recovery.guessed_count``). The table address
must still be proven. The table is taken to be the lift's whole object at that
address, every entry in it must name an instruction of the function, and the
end must be certain; anything else stays refused. Each use prints a WARNING.
"""
import collections
import contextlib
import json
from typing import Optional

import gtirb
from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG
from gtirb_functions import Function
from gtirb_rewriting._adt import BlockOrdering
from gtirb_rewriting._modify import split_block
from gtirb_rewriting._modify.cache import ModifyCache, ReferenceCache, make_return_cache

from teapot.arch.aarch64.operands import aarch64_is_atomic_rmw_mnemonic, aarch64_register_number
from teapot.utils.misc import symbol_address


class UnrecoverableJumpTable(ValueError):
    """An LLVM 32-bit AArch64 jump table whose extent or targets could not be proven."""


_COND_HI, _COND_LS = 8, 9
# Instructions defining a register with a known zero upper half: a W destination.
_MAX_CHAIN = 64


def _word(inst) -> int:
    return int.from_bytes(inst.bytes, "little")


def _is_self_adr(inst) -> bool:
    """ADR xB, . : immlo/immhi are zero, so the word is 0x10000000 | B."""
    return _word(inst) & 0xffffffe0 == 0x10000000


def _is_direct_branch(word) -> bool:
    """B, BL, B.cond/BC.cond, CBZ/CBNZ, TBZ/TBNZ: a transfer the lift gives an edge."""
    return (word & 0x7c000000 == 0x14000000 or word & 0xff000000 == 0x54000000 or
            word & 0x7e000000 in (0x34000000, 0x36000000))


def _is_table_load(inst) -> bool:
    """LDRSW Xt, [Xn, Xm, LSL #2]."""
    return _word(inst) & 0xffe0fc00 == 0xb8a07800


def _anchor_shape(instructions) -> bool:
    """The block starts with the anchor ADR and the table load: ``dispatch`` proves the rest of the
    sequence or refuses."""
    return (len(instructions) > 1 and instructions[0].mnemonic == "adr" and _is_self_adr(instructions[0])
            and _is_table_load(instructions[1]))


def _writes(inst, number) -> Optional[str]:
    """The name of the view of register ``number`` that ``inst`` writes, or None."""
    for reg in inst.regs_access()[1]:
        name = inst.reg_name(reg)
        if aarch64_register_number(name) == number:
            return name
    return None


def _writes_flags(inst) -> bool:
    return bool(inst.update_flags) or any(inst.reg_name(r) == "nzcv" for r in inst.regs_access()[1])


def _contiguous(source, target) -> bool:
    return (source.byte_interval is target.byte_interval and
            source.offset + source.size == target.offset)


def _single_fallthrough_parent(block):
    edges = list(block.incoming_edges)
    if len(edges) != 1:
        return None
    edge = edges[0]
    if (edge.label.type != gtirb.Edge.Type.Fallthrough or edge.label.conditional or
            not isinstance(edge.source, gtirb.CodeBlock) or not _contiguous(edge.source, block)):
        return None
    return edge.source


_CALLER_SAVED = frozenset(range(19)) | {30}
_LO12 = gtirb.SymbolicExpression.Attribute.LO12
_INTRA = (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough)


def _killed(inst):
    """Registers 0-30 ``inst`` may write: Capstone's write set, every register operand of an atomic (whose
    write set Capstone gets wrong, see AArch64RegisterMixin.access_registers) and, at a call or a
    system call, the caller-saved registers."""
    names = [inst.reg_name(reg) for reg in inst.regs_access()[1]]
    if aarch64_is_atomic_rmw_mnemonic(inst.mnemonic):
        names += [inst.reg_name(op.reg) for op in inst.operands if op.type == CS_OP_REG]
    killed = {number for number in map(aarch64_register_number, names) if number is not None}
    if inst.mnemonic in ("bl", "blr", "svc", "hvc", "smc") or inst.mnemonic.startswith("blra"):
        killed |= _CALLER_SAVED
    return killed


class _TableAddresses:
    """Which registers hold the same ADRP/ADD :lo12: address on every path, over one function.

    A value is ("page", symbol, offset) after ``adrp xD, symbol+offset`` or ("addr", symbol, offset) after
    the matching ``add xD, xP, :lo12:symbol+offset``; a register with no entry is unknown. ``unknown``
    is the set of the function's blocks where control may arrive in a way the lifted CFG does not show:
    every register is unknown there. A return edge needs nothing more than the fallthrough from its
    call. ``strict`` also counts a block with no lifted predecessor; without it, such a block (a case of
    a table not yet recovered) is unreached, which only proposes a table for the strict proof."""

    def __init__(self, recovery, function, strict):
        self.recovery = recovery
        members = recovery.members(function)
        entries = recovery.module.aux_data["functionEntries"].data.get(function, set())
        taken = recovery.address_taken()
        self.unknown = set()
        for block in members:
            edges = list(block.incoming_edges)
            returns = [e for e in edges if e.label.type == gtirb.Edge.Type.Return]
            edges = [e for e in edges if e.label.type != gtirb.Edge.Type.Return]
            if returns and not any(e.label.type == gtirb.Edge.Type.Fallthrough and e.source in members and
                                   recovery.ends_in_call(e.source) for e in edges):
                self.unknown.add(block)
            elif (block in entries or block in taken or (strict and not edges) or
                    any(e.label.type not in _INTRA or e.source not in members for e in edges)):
                self.unknown.add(block)
        self.entry = {block: {} for block in self.unknown}
        work = sorted(self.unknown, key=lambda b: b.address)
        while work:
            block = work.pop()
            state = self.after(block)
            for edge in block.outgoing_edges:
                target = edge.target
                if edge.label.type not in _INTRA or target not in members or target in self.unknown:
                    continue
                old = self.entry.get(target)
                new = dict(state) if old is None else {r: v for r, v in old.items() if state.get(r) == v}
                if old is None or new != old:
                    self.entry[target] = new
                    work.append(target)

    def after(self, block, stop=None):
        """The state after the first ``stop`` instructions of ``block`` (all of them by default), or
        None if no arrival reaches it."""
        state = self.entry.get(block)
        if state is None:
            return None
        instructions = self.recovery.decoded(block)
        if 4 * len(instructions) != block.size:
            return {}  # bytes the decoder could not read may write anything
        state = dict(state)
        for inst in instructions[:stop]:
            word, value = _word(inst), None
            if word & 0x9f000000 == 0x90000000:  # ADRP Xd, symbol
                expression = self.recovery._expression(block, inst)
                if isinstance(expression, gtirb.SymAddrConst) and not expression.attributes:
                    value = ("page", expression.symbol, expression.offset)
            elif word & 0xffc00000 == 0x91000000:  # ADD Xd, Xn, #imm12 (no shift)
                expression = self.recovery._expression(block, inst)
                if (isinstance(expression, gtirb.SymAddrConst) and expression.attributes == {_LO12} and
                        state.get((word >> 5) & 31) == ("page", expression.symbol, expression.offset)):
                    value = ("addr", expression.symbol, expression.offset)
            elif word & 0xffe0ffe0 == 0xaa0003e0:  # MOV Xd, Xm (ORR Xd, XZR, Xm)
                value = state.get((word >> 16) & 31)
            for number in _killed(inst):
                state.pop(number, None)
            if value is not None and word & 31 != 31:
                state[word & 31] = value
        return state


class _PageBases:
    """Which ADRP pages (symbol, offset) each register may hold on some path, over one function. The lift binds a
    :lo12: operand to its ADRP only along the paths it knows, so in a function whose table it left raw, an operand
    reached through a case keeps its original number; such an operand is found here."""

    def __init__(self, recovery, function, unknown):
        self.recovery = recovery
        members = recovery.members(function)
        self.entry = {block: {} for block in unknown}
        work = sorted(unknown, key=lambda b: b.address)
        while work:
            block = work.pop()
            state = self.after(block)
            for edge in block.outgoing_edges:
                target = edge.target
                if edge.label.type not in _INTRA or target not in members or target in unknown:
                    continue
                old = self.entry.get(target)
                new = dict(state) if old is None else {
                    r: old.get(r, frozenset()) | state.get(r, frozenset()) for r in set(old) | set(state)}
                if old is None or new != old:
                    self.entry[target] = new
                    work.append(target)

    def after(self, block, stop=None):
        state = dict(self.entry.get(block) or {})
        for inst in self.recovery.decoded(block)[:stop]:
            word, value = _word(inst), None
            if word & 0x9f000000 == 0x90000000:  # ADRP Xd, symbol
                expression = self.recovery._expression(block, inst)
                if isinstance(expression, gtirb.SymAddrConst) and not expression.attributes:
                    value = frozenset({(expression.symbol, expression.offset)})
            elif word & 0xffe0ffe0 == 0xaa0003e0:  # MOV Xd, Xm
                value = state.get((word >> 16) & 31)
            for number in _killed(inst):
                state.pop(number, None)
            if value and word & 31 != 31:
                state[word & 31] = value
        return state


class _Recovery:
    def __init__(self, module, decoder, guess_extent=False):
        self.module = module
        self.decoder = decoder
        self.guess_extent, self.guessed = guess_extent, {}
        self.function_of = {}
        self._index_functions()
        self._decoded = {}
        self._cache_context = self._cache = None
        self.split = 0
        self._analyses, self._taken = {}, None
        self.recovered = []

    def modify_cache(self, section):
        """A gtirb-rewriting modify cache ordered over ``section`` only.

        ModifyCache refuses a module with any unplaced block, and the converter has already
        added some (outside the lifted sections) when the pipeline starts. A split moves only
        blocks of its own section, so only that section's order is needed."""
        if self._cache is None:
            self._cache_context = contextlib.ExitStack()
            return_cache = self._cache_context.enter_context(make_return_cache(self.module.ir))
            reference_cache = self._cache_context.enter_context(ReferenceCache())
            return_cache.clear_function_targets()
            self._cache_context.callback(return_cache.clear_function_targets)
            cache = ModifyCache.__new__(ModifyCache)
            cache.module, cache.return_cache, cache.reference_cache = self.module, return_cache, reference_cache
            cache.functions_by_block = {block: function.uuid
                                        for function in Function.build_functions(self.module)
                                        for block in function.get_all_blocks()}
            cache.block_ordering = collections.defaultdict(BlockOrdering)
            self._cache = cache
        if section not in self._cache.block_ordering:
            if any(block.address is None for block in section.byte_blocks):
                raise UnrecoverableJumpTable(f"section {section.name} has unplaced blocks")
            self._cache.block_ordering[section].add_detached_blocks(
                sorted(section.byte_blocks, key=lambda b: (b.address, b.size != 0)))
        return self._cache

    def close(self):
        if self._cache_context is not None:
            self._cache_context.close()
            self._cache_context = self._cache = None

    def _index_functions(self):
        self.function_of = {block: function
                            for function, blocks in self.module.aux_data["functionBlocks"].data.items()
                            for block in blocks}

    def decoded(self, block):
        if block not in self._decoded:
            self._decoded[block] = tuple(self.decoder.get_instructions(block)) if block.size else ()
        return self._decoded[block]

    def members(self, function):
        return self.module.aux_data["functionBlocks"].data.get(function, set())

    def address_taken(self):
        """Code blocks whose address the program forms other than in a direct branch (a CFG edge): a
        SymAddrConst in data or in an address-forming instruction (ADR, ADRP/ADD, a literal load)
        except a dispatch's own anchor ADR, which ``dispatch`` proves feeds only its jump, or a
        relative table entry (SymAddrAddr) naming a block no indirect branch edge reaches."""
        if self._taken is None:
            self._taken = set()
            for interval in self.module.byte_intervals:
                code = gtirb.Section.Flag.Executable in interval.section.flags
                for offset, expression in interval.symbolic_expressions.items():
                    if isinstance(expression, gtirb.SymAddrConst):
                        block = expression.symbol.referent
                        if not isinstance(block, gtirb.CodeBlock):
                            continue
                        if code and any(True for _ in interval.code_blocks_on_offset(offset)):
                            if _is_direct_branch(int.from_bytes(interval.contents[offset:offset + 4], "little")):
                                continue
                            if (block.byte_interval is interval and block.offset == offset and
                                    _anchor_shape(self.decoded(block))):
                                continue
                        self._taken.add(block)
                    elif isinstance(expression, gtirb.SymAddrAddr):
                        block = expression.symbol1.referent
                        if isinstance(block, gtirb.CodeBlock) and not any(
                                e.label.type == gtirb.Edge.Type.Branch and not e.label.direct
                                for e in block.incoming_edges):
                            self._taken.add(block)
        return self._taken

    def case_block(self, dispatch, members, address):
        """The block of the dispatching function holding an instruction at ``address``, or None. A case the lift
        did not know as a target can sit inside a block: ``recover`` splits it there."""
        owners = [b for b in self.module.code_blocks_on(address) if b.size and b in members]
        if (len(owners) != 1 or (address - owners[0].address) % 4 or owners[0] is dispatch or
                owners[0].byte_interval is not dispatch.byte_interval):
            return None
        return owners[0]

    def ends_in_call(self, block):
        instructions = self.decoded(block)
        return bool(instructions) and instructions[-1].mnemonic in ("bl", "blr")

    def analysis(self, block, strict):
        function = self.function_of.get(block)
        if function is None:
            self.refuse(block, "the dispatch belongs to no function")
        if (function, strict) not in self._analyses:
            self._analyses[function, strict] = _TableAddresses(self, function, strict)
        return self._analyses[function, strict]

    def refuse(self, block, reason):
        raise UnrecoverableJumpTable(
            f"LLVM AArch64 32-bit jump table at {block.address:#x}: {reason}. The lift left its "
            "entries as raw original offsets, so the rewrite would branch to stale addresses")

    # -- shape ---------------------------------------------------------------------------------

    def dispatch(self, block):
        """(anchor index, B, T, I) for the LLVM sequence in ``block``, or None if absent; refuses a
        partial match (the anchor and its table load without the rest of the sequence)."""
        instructions = self.decoded(block)
        for index, inst in enumerate(instructions):
            if inst.mnemonic == "adr" and _is_self_adr(inst):
                break
        else:
            return None
        base = _word(inst) & 31
        rest = instructions[index + 1:]
        load = rest[0] if rest else None
        lw = _word(load) if load is not None else 0
        if load is None or not _is_table_load(load):
            # An ADR of its own address without the table load is not this idiom.
            return None
        table_reg, index_reg, entry_reg = (lw >> 5) & 31, (lw >> 16) & 31, lw & 31
        if index != 0:
            self.refuse(block, "the anchor ADR does not start its block")
        add = rest[1] if len(rest) > 1 else None
        aw = _word(add) if add is not None else 0
        # ADD Xd, Xn, Xm (shifted register, no shift)
        if (add is None or aw & 0xffe0fc00 != 0x8b000000 or aw & 31 != base or
                {(aw >> 5) & 31, (aw >> 16) & 31} != {base, entry_reg}):
            self.refuse(block, "the entry is not added to the anchor")
        last = instructions[-1]
        if _word(last) & 0xfffffc1f != 0xd61f0000 or (_word(last) >> 5) & 31 != base:
            self.refuse(block, "the computed address does not reach a BR in the same block")
        if any(_writes(inst, base) for inst in rest[2:-1]):
            self.refuse(block, "the computed address is redefined before the BR")
        if base in (table_reg, index_reg) or entry_reg == base:
            self.refuse(block, "the anchor register overlaps the table, index or entry register")
        return index, base, table_reg, index_reg

    # -- table address -------------------------------------------------------------------------

    def _expression(self, block, inst):
        return block.byte_interval.symbolic_expressions.get(block.offset + inst.address - block.address)

    def table_symbol(self, block, table_reg, strict=False):
        """The data symbol whose ADRP/ADD :lo12: address ``table_reg`` holds on every path into the table
        load of ``block``."""
        state = self.analysis(block, strict).after(block, 1)
        if state is None and not strict:
            # Reached only through cases of tables not yet recovered: what the strict proof sees.
            state = self.analysis(block, True).after(block, 1)
        if state is None:
            self.refuse(block, "the dispatch has no proven arrival")
        value = state.get(table_reg)
        if value is None or value[0] != "addr" or value[2]:
            self.refuse(block, "the table address is not the same ADRP/ADD :lo12: pair on every path")
        if not isinstance(value[1].referent, gtirb.DataBlock) or value[1].at_end:
            self.refuse(block, "the table label does not name a data block")
        return value[1]

    # -- index bound ---------------------------------------------------------------------------

    def _defined_32(self, block, stop, number, unknown):
        """True if the last definition of ``number`` before ``stop`` in ``block`` (or along a unique
        incoming chain) writes its W view, which zeroes the upper half; False if it writes X."""
        seen = set()
        while block is not None and block not in seen and len(seen) < _MAX_CHAIN:
            seen.add(block)
            instructions = self.decoded(block)
            for inst in reversed(instructions[:stop]):
                name = _writes(inst, number)
                if name is not None:
                    return name.startswith("w")
                if inst.mnemonic in ("bl", "blr"):
                    return False
            edges = [e for e in block.incoming_edges]
            if (len(edges) != 1 or edges[0].label.type not in (gtirb.Edge.Type.Fallthrough, gtirb.Edge.Type.Branch)
                    or block in unknown):
                return False
            block = edges[0].source if isinstance(edges[0].source, gtirb.CodeBlock) else None
            stop = None
        return False

    def _clamp_bound(self, dispatch, index_reg, strict):
        """Track local unsigned ranges through constants, moves and unsigned clamps.

        Start unknown at the head of a unique fallthrough chain. A select may use
        a compare only while its flags and compared register remain unchanged.
        Ranges here are exact contiguous domains from unsigned loads, constants,
        moves and certified clamps, not conservative upper bounds. A clamp count
        requires the complete 0..bound domain and a fallback no greater than bound.
        W and X comparisons are kept separate; a W select zeroes the upper half.
        """
        unknown = self.analysis(dispatch, strict).unknown
        chain = [dispatch]
        while chain[-1] not in unknown and len(chain) < _MAX_CHAIN:
            parent = _single_fallthrough_parent(chain[-1])
            if parent is None or parent in chain:
                break
            chain.append(parent)
        ranges, clamped, comparison = {}, set(), None
        for block in reversed(chain):
            instructions = self.decoded(block)[:1 if block is dispatch else None]
            if len(self.decoded(block)) * 4 != block.size:
                return None
            for inst in instructions:
                ops, word = inst.operands, _word(inst)
                width = 64 if word >> 31 else 32
                mask = (1 << width) - 1
                def value(reg):
                    if reg == 31:
                        return (0, 0)
                    known = ranges.get(reg)
                    if known is None:
                        return None
                    lo, hi = known
                    if hi <= mask:
                        return known
                    # Truncating a complete unsigned domain still gives a complete domain.
                    return (0, mask) if lo == 0 and hi == (1 << 64) - 1 else None

                result, compare, certified = None, None, False
                if word & 0x7f800000 == 0x52800000:  # MOVZ
                    constant = ((word >> 5) & 65535) << (16 * ((word >> 21) & 3))
                    result = (constant, constant)
                elif word & 0x7fe0ffe0 == 0x2a0003e0:  # MOV register
                    source = (word >> 16) & 31
                    result, certified = value(source), source in clamped
                elif (inst.mnemonic in ("ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh")
                      and len(ops) >= 2 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_MEM
                      and inst.reg_name(ops[0].reg).startswith(("w", "x"))):
                    # These unsigned loads introduce the complete value domain of their width.
                    # Unknown arithmetic is deliberately not treated as a complete domain.
                    bits = (8 if inst.mnemonic.endswith("b") else 16 if inst.mnemonic.endswith("h")
                            else 32 if inst.reg_name(ops[0].reg).startswith("w") else 64)
                    result = (0, (1 << bits) - 1)
                elif (inst.mnemonic == "umin" and len(ops) == 3
                      and all(o.type == CS_OP_REG and inst.reg_name(o.reg).startswith(("w", "x"))
                              for o in ops[:2])):
                    a = value(aarch64_register_number(inst.reg_name(ops[1].reg)))
                    b = None
                    if ops[2].type == CS_OP_IMM and 0 <= ops[2].imm <= mask:
                        b = (ops[2].imm, ops[2].imm)
                    elif ops[2].type == CS_OP_REG and inst.reg_name(ops[2].reg).startswith(("w", "x")):
                        b = value(aarch64_register_number(inst.reg_name(ops[2].reg)))
                    for source, limit in ((a, b), (b, a)):
                        if (source is not None and limit is not None and source[0] == 0
                                and limit[0] == limit[1] and source[1] >= limit[1]):
                            result, certified = (0, limit[1]), True
                            break
                elif word & 0x7fe00c00 == 0x1a800000 and comparison is not None:  # CSEL
                    reg, limit, bits = comparison
                    condition = (word >> 12) & 15
                    if bits == width and condition in (2, 3, 8, 9):  # HS, LO, HI, LS
                        left, right = (word >> 5) & 31, (word >> 16) & 31
                        source, fallback, cond = ((left, right, condition) if condition in (3, 9)
                                                  else (right, left, condition ^ 1))
                        bound = limit - (cond == 3)
                        source_range, fallback_range = value(source), value(fallback)
                        if (source == reg and source_range is not None and fallback_range is not None
                                and source_range[0] == 0 and source_range[1] >= bound >= 0
                                and 0 <= fallback_range[0] <= fallback_range[1] <= bound):
                            # The checked arm covers every value 0..bound; the other arm adds none.
                            # Even an unreachable fallback above bound invalidates this proof.
                            result, certified = (0, bound), True
                if word & 0x7fc0001f == 0x7100001f:  # CMP immediate
                    compare = ((word >> 5) & 31, (word >> 10) & 4095, width)
                elif word & 0x7fe0fc1f == 0x6b00001f:  # CMP register, no shift
                    constant = value((word >> 16) & 31)
                    if constant is not None and constant[0] == constant[1]:
                        compare = ((word >> 5) & 31, constant[0], width)
                killed = _killed(inst)
                if _writes_flags(inst) or inst.mnemonic.startswith("bl") or inst.mnemonic in ("svc", "hvc", "smc"):
                    comparison = None
                if comparison is not None and comparison[0] in killed:
                    comparison = None
                for reg in killed:
                    ranges.pop(reg, None)
                    clamped.discard(reg)
                if result is not None and word & 31 != 31:
                    ranges[word & 31] = result
                    if certified:
                        clamped.add(word & 31)
                if compare is not None and compare[0] != 31:
                    comparison = compare
        bound = ranges.get(index_reg, (0, (1 << 64) - 1))[1]
        return bound + 1 if index_reg in clamped and ranges[index_reg][0] == 0 and bound < 4096 else None

    def index_bound(self, dispatch, index_reg, strict=False):
        """The entry count: every path into the table load passes ``cmp wR|xR, #N`` + ``b.hi`` (or ``b.ls``)
        and then only register moves of R (``mov wD, wR``, ``mov xD, xR``) before the index is used."""
        clamp = self._clamp_bound(dispatch, index_reg, strict)
        if clamp is not None:
            return clamp
        unknown = self.analysis(dispatch, strict).unknown
        chain = [dispatch]
        while True:
            if chain[-1] in unknown:
                self.refuse(dispatch, f"the bound check does not cover an arrival at {chain[-1].address:#x}")
            upper = _single_fallthrough_parent(chain[-1])
            if upper is None or upper in chain or len(chain) > _MAX_CHAIN:
                break
            chain.append(upper)
        head = chain[-1]
        edges = list(head.incoming_edges)
        if not edges:
            self.refuse(dispatch, "the dispatch has no proven arrival")
        guards = set()
        for edge in edges:
            source = edge.source
            if (not edge.label.conditional or not edge.label.direct or
                    not isinstance(source, gtirb.CodeBlock) or
                    self.function_of.get(source) != self.function_of.get(dispatch)):
                self.refuse(dispatch, "an arrival is not a conditional branch of the same function")
            instructions = self.decoded(source)
            branch = instructions[-1] if instructions else None
            word = _word(branch) if branch is not None else 0
            if word & 0xff000010 != 0x54000000:
                self.refuse(dispatch, "an arrival is not a conditional branch")
            condition = word & 15
            taken = branch.address + (((word >> 5) & 0x7ffff) ^ 0x40000) * 4 - 0x40000 * 4
            if edge.label.type == gtirb.Edge.Type.Fallthrough:
                if condition != _COND_HI or not _contiguous(source, head) or taken == head.address:
                    self.refuse(dispatch, "a fallthrough arrival is not guarded by b.hi")
            elif edge.label.type == gtirb.Edge.Type.Branch:
                if condition != _COND_LS or taken != head.address:
                    self.refuse(dispatch, "a branch arrival is not guarded by b.ls")
            else:
                self.refuse(dispatch, "an arrival is neither a branch nor a fallthrough")
            guard = None
            for position in range(len(instructions) - 2, -1, -1):
                inst = instructions[position]
                if not _writes_flags(inst):
                    continue
                cw = _word(inst)
                # CMP Wn|Xn, #imm12 (SUBS wzr|xzr, no shift)
                checked = (cw >> 5) & 31
                if (cw & 0x7fc0001f == 0x7100001f and checked != 31 and
                        not any(checked in _killed(i) for i in instructions[position + 1:-1])):
                    full = bool(cw >> 31) or self._defined_32(source, position, checked, unknown)
                    guard = (checked, (cw >> 10) & 4095, full)
                break
            if guard is None:
                self.refuse(dispatch, "an arrival does not compare the index with an immediate")
            guards.add(guard)
        if len({guard[:2] for guard in guards}) != 1:
            self.refuse(dispatch, f"arrivals check different bounds {sorted(g[:2] for g in guards)}")
        checked, bound = next(iter(guards))[:2]
        # Register -> whether its whole 64-bit value is within the bound (not only its low half).
        bounded = {checked: all(guard[2] for guard in guards)}
        for block in reversed(chain):
            for inst in self.decoded(block)[:1 if block is dispatch else None]:
                word, copy = _word(inst), None
                if word & 0xffe0ffe0 == 0x2a0003e0 and (word >> 16) & 31 in bounded:  # MOV Wd, Wm
                    copy = True
                elif word & 0xffe0ffe0 == 0xaa0003e0 and (word >> 16) & 31 in bounded:  # MOV Xd, Xm
                    copy = bounded[(word >> 16) & 31]
                for number in _killed(inst):
                    bounded.pop(number, None)
                if copy is not None and word & 31 != 31:
                    bounded[word & 31] = copy
        if index_reg not in bounded:
            self.refuse(dispatch, "the index is redefined after its bound check")
        if not bounded[index_reg]:
            self.refuse(dispatch, "a 32-bit bound check does not cover the 64-bit index")
        return bound + 1

    # -- table contents ------------------------------------------------------------------------

    def recover(self, dispatch):
        shape = self.dispatch(dispatch)
        if shape is None:
            return False
        _, _, table_reg, index_reg = shape
        anchor_inst = self.decoded(dispatch)[0]
        anchor_expression = self._expression(dispatch, anchor_inst)
        if (not isinstance(anchor_expression, gtirb.SymAddrConst) or anchor_expression.offset or
                anchor_expression.attributes or anchor_expression.symbol.referent is not dispatch or
                anchor_expression.symbol.at_end):
            self.refuse(dispatch, "the anchor ADR is not symbolized as its own block")
        anchor = anchor_expression.symbol
        table = self.table_symbol(dispatch, table_reg)
        data = table.referent
        interval = data.byte_interval
        if interval.address is None or gtirb.Section.Flag.Executable in interval.section.flags:
            self.refuse(dispatch, "the table is not in a loaded data section")
        expressions = [p for p in interval.symbolic_expressions
                       if data.offset <= p < data.offset + data.size]
        edges = list(dispatch.outgoing_edges)
        if expressions:
            # Already symbolized (a frontend that recovers this idiom): nothing to do.
            if all(isinstance(e.target, gtirb.CodeBlock) for e in edges):
                return False
            self.refuse(dispatch, "the table is partly symbolized")
        if (len(edges) != 1 or not isinstance(edges[0].target, gtirb.ProxyBlock) or
                edges[0].label.type != gtirb.Edge.Type.Branch or edges[0].label.direct):
            self.refuse(dispatch, "the BR already has resolved successors")
        try:
            count = self.index_bound(dispatch, index_reg)
        except UnrecoverableJumpTable as error:
            if not self.guess_extent:
                raise
            count = self.guessed_count(dispatch, data, symbol_address(anchor), error)
        size = 4 * count
        # Validate continuous ownership across byte intervals before changing any bytes.
        table_end = data.address + size
        pieces = sorted((b for b in data.section.byte_blocks
                         if b.size and b.address is not None and b.address < table_end
                         and b.address + b.size > data.address), key=lambda b: b.address)
        cursor, groups = data.address, []
        for block in pieces:
            if block.address < cursor:
                self.refuse(dispatch, "another object overlaps the table")
            if (block.address != cursor or not isinstance(block, gtirb.DataBlock)
                    or (block is not data and any(not s.at_end or symbol_address(s) != table_end
                                                 for s in block.references))):
                self.refuse(dispatch, "another object starts inside the table")
            if block is not data and block.address + block.size > table_end:
                self.refuse(dispatch, "another object starts inside the table")
            if any(s.at_end and symbol_address(s) < table_end for s in block.references):
                self.refuse(dispatch, "an end marker lies inside the table")
            if groups and groups[-1][0].byte_interval is block.byte_interval:
                groups[-1].append(block)
            else:
                groups.append([block])
            cursor = block.address + block.size
        if cursor < table_end:
            self.refuse(dispatch, f"the table blocks hold {cursor - data.address} bytes, fewer than {count} entries")
        segments, raw = [], bytearray()
        for group in groups:
            first, last = group[0], group[-1]
            owner = first.byte_interval
            length = min(last.address + last.size, table_end) - first.address
            if any(first.offset <= p < first.offset + length for p in owner.symbolic_expressions):
                self.refuse(dispatch, "the table is partly symbolized")
            if first.offset + length > len(owner.contents):
                self.refuse(dispatch, "the table contains uninitialized bytes")
            if (first.address - data.address) % 4 or length % 4:
                self.refuse(dispatch, "an entry crosses a byte interval boundary")
            segments.append((owner, first.offset, length))
            raw.extend(owner.contents[first.offset:first.offset + length])
        function = self.function_of.get(dispatch)
        members = self.module.aux_data["functionBlocks"].data[function] if function is not None else set()
        base = symbol_address(anchor)
        contents = bytes(raw)
        addresses = []
        for position in range(0, size, 4):
            address = base + int.from_bytes(contents[position:position + 4], "little", signed=True)
            if self.case_block(dispatch, members, address) is None:
                self.refuse(dispatch, f"entry {position // 4} ({address:#x}) is not an instruction "
                                      "of the dispatching function")
            addresses.append(address)
        # Mutate only after every proof has passed.
        for group in groups:
            first, last = group[0], group[-1]
            first.size = last.address + last.size - first.address
            for block in group[1:]:
                for symbol in list(block.references):
                    symbol.referent = first  # only at_end symbols survived the checks above
                block.byte_interval.blocks.discard(block)
                for aux in self.module.aux_data.values():
                    if isinstance(aux.data, dict):
                        aux.data.pop(block, None)
        for address in sorted(set(addresses), reverse=True):
            owner = next(b for b in self.module.code_blocks_on(address) if b.size and b in members)
            if owner.address != address:
                split_block(self.modify_cache(owner.section), owner, address - owner.address)
                # The decoder caches by UUID, which the shortened first half keeps.
                getattr(self.decoder, "cache", {}).pop(owner.uuid, None)
                self._decoded.clear()
                self.split += 1
        if self.split:
            self._index_functions()
        by_address = {}
        for address in set(addresses):
            by_address[address] = next(b for b in self.module.code_blocks_at(address) if b.size)
        targets = [by_address[address] for address in addresses]
        names = {}
        for target in set(targets):
            existing = [s for s in target.references if not s.at_end and not s.name.startswith("$")]
            if existing:
                names[target] = sorted(existing, key=lambda s: s.name)[0]
            else:
                name, suffix = f".L_{target.address:x}", 0
                while any(True for _ in self.module.symbols_named(name)):
                    suffix += 1
                    name = f".L_{target.address:x}_{suffix}"
                names[target] = gtirb.Symbol(name=name, payload=target, module=self.module)
        # A split may have replaced the table object of this aux data: read it afterwards.
        widths = self.module.aux_data["symbolicExpressionSizes"].data
        for position, target in zip(range(0, size, 4), targets):
            address = data.address + position
            owner, start, length = next(seg for seg in segments
                                       if seg[0].address + seg[1] <= address < seg[0].address + seg[1] + seg[2])
            offset = address - owner.address
            if offset + 4 > start + length:
                self.refuse(dispatch, "an entry crosses a byte interval boundary")
            owner.symbolic_expressions[offset] = gtirb.SymAddrAddr(
                scale=1, offset=0, symbol1=names[target], symbol2=anchor)
            widths[gtirb.Offset(owner, offset)] = 4
        encodings = self.module.aux_data.get("encodings")
        if encodings is not None:
            encodings.data.pop(data, None)
        cfg = self.module.ir.cfg
        proxy = edges[0].target
        cfg.discard(edges[0])
        for target in sorted(set(targets), key=lambda b: b.address):
            cfg.add(gtirb.Edge(dispatch, target, gtirb.Edge.Label(
                type=gtirb.Edge.Type.Branch, conditional=False, direct=False)))
        if (not any(True for _ in proxy.incoming_edges) and not any(True for _ in proxy.outgoing_edges)
                and not any(True for _ in proxy.references)):
            self.module.proxies.discard(proxy)
        self._analyses.clear()
        self._taken = None
        self.recovered.append((dispatch, table, count))
        return True

    def guessed_count(self, dispatch, data, base, error):
        """Opt-in: the entry count of a table no bound check covers, from the binary alone.

        Contiguous intervals of a section form one address space. Every owned word must
        name a decoded instruction boundary in the dispatching function's code interval.
        Only a recovered table, nonzero-size ELF OBJECT/FUNC start, or section end
        excludes further entries.
        Gaps, local labels and non-case words are not positive boundaries. Known padding
        is never consumed. These are opt-in guesses, not proofs of an object's extent."""
        unproved = str(error).split(": ", 1)[1].split(". The lift left")[0]
        section = data.byte_interval.section
        intervals = sorted((i for i in section.byte_intervals if i.address is not None), key=lambda i: i.address)
        blocks = sorted((b for i in intervals for b in i.blocks if b.size), key=lambda b: b.address)
        expressions = {i.address + p for i in intervals for p in i.symbolic_expressions}
        boundaries = {symbol_address(t): "another recovered table" for _, t, _ in self.recovered}
        info = self.module.aux_data.get("elfSymbolInfo")
        for symbol, properties in (() if info is None else info.data.items()):
            if (isinstance(symbol.referent, (gtirb.DataBlock, gtirb.CodeBlock))
                    and symbol.referent.section is section and not symbol.at_end
                    and properties[0] > 0 and properties[1] in ("OBJECT", "FUNC")):
                boundaries.setdefault(symbol_address(symbol), "an ELF sized object/function")
        section_end = max(i.address + i.size for i in intervals)
        padding = self.module.aux_data.get("padding")
        padding_ranges = []
        if padding is not None:
            for offset, length in padding.data.items():
                owner = offset.element_id
                if getattr(owner, "section", None) is section and owner.address is not None:
                    begin = owner.address + offset.displacement
                    padding_ranges.append((begin, begin + length))
        while any(end == section_end for begin, end in padding_ranges):
            section_end = min(begin for begin, end in padding_ranges if end == section_end)
        boundaries.setdefault(section_end, "section end")
        end = data.address + data.size
        for block in blocks:
            if block is data or block.address + block.size <= data.address:
                continue
            if block.address < end:
                self.refuse(dispatch, f"{unproved}; another object overlaps the table at {data.address:#x}")
            if end in boundaries:
                break
            if (block.address != end or not isinstance(block, gtirb.DataBlock)
                    or any(not s.at_end for s in block.references)
                    or any(block.address <= p < block.address + block.size for p in expressions)):
                break
            end += block.size
        if any(begin < end and finish > data.address for begin, finish in padding_ranges):
            self.refuse(dispatch, f"{unproved}; padding overlaps the proposed table")
        if any(data.address < boundary < end for boundary in boundaries):
            self.refuse(dispatch, f"{unproved}; a positive boundary lies inside the lift's object")
        size = end - data.address
        if size % 4 or any(data.address <= p < end for p in expressions):
            self.refuse(dispatch, f"{unproved}; the lift's object at {data.address:#x} is not a run of 32-bit entries")
        members = self.members(self.function_of.get(dispatch))

        def names_case(address):
            pieces = [i for i in intervals if i.address <= address < i.address + i.size]
            if len(pieces) != 1:
                return False
            interval = pieces[0]
            position = address - interval.address
            if position + 4 > len(interval.contents):
                return False
            entry = int.from_bytes(bytes(interval.contents[position:position + 4]), "little", signed=True)
            target = self.case_block(dispatch, members, base + entry)
            return target is not None and any(
                inst.address == base + entry and inst.size == 4 and inst.id != 0
                for inst in self.decoded(target))

        count = size // 4
        bad = next((n for n in range(count) if not names_case(data.address + 4 * n)), None)
        if bad is not None:
            self.refuse(dispatch, f"{unproved}; entry {bad} of the lift's {count}-entry object at {data.address:#x} "
                                  "is not an instruction of the function")
        after = boundaries.get(end)
        if after is None:
            self.refuse(dispatch, f"{unproved}; no positive boundary at {end:#x}, so the extent is uncertain")
        record = dict(dispatch=hex(dispatch.address), load=hex(self.decoded(dispatch)[1].address),
                      table=hex(data.address), count=count, end=hex(end), after=after, boundary=after,
                      unproved=unproved)
        self.guessed[dispatch] = record
        print("[teapot] WARNING guessed AArch64 32-bit jump table extent " + json.dumps(record, sort_keys=True),
              flush=True)
        return count

    def verify(self):
        """Prove every recovered dispatch again on the CFG with all recovered tables' edges. A path into a
        dispatch through another table's jump is then a CFG path, so the proofs cover every execution
        (by induction over the jumps it takes)."""
        for dispatch, table, count in self.recovered:
            # Any other jump the lift could not resolve may enter the function anywhere, except an indirect
            # tail call: its block frees the frame (`add sp, sp, #N` or `ldp x29, x30, [sp], #N`) first.
            for block in self.members(self.function_of.get(dispatch)):
                if (any(e.label.type == gtirb.Edge.Type.Branch and not e.label.direct and
                        isinstance(e.target, gtirb.ProxyBlock) for e in block.outgoing_edges) and
                        not any(_word(i) & 0xff8003ff == 0x910003ff or _word(i) & 0xffc003e0 == 0xa8c003e0
                                for i in self.decoded(block)[:-1])):
                    self.refuse(dispatch, f"the function has an unresolved indirect jump at {block.address:#x}")
            shape = self.dispatch(dispatch)
            if shape is None or self.table_symbol(dispatch, shape[2], strict=True) is not table:
                self.refuse(dispatch, "the table address changed once the function's tables were recovered")
            if dispatch not in self.guessed and self.index_bound(dispatch, shape[3], strict=True) != count:
                self.refuse(dispatch, "the bound changed once the function's tables were recovered")

    def bind_page_offsets(self):
        """Symbolize the :lo12: operands the lift left as numbers in functions with a recovered table: an LDR/STR
        (unsigned offset) or ADD whose base holds the same ADRP page (symbol S + k) on every path and whose
        offset is the low 12 bits of S + k becomes :lo12:S+k. Any other unsymbolized use of a register that may
        hold a page is refused: its offset would be stale once data moves."""
        bound = 0
        for dispatch in {self.function_of[d]: d for d, _, _ in self.recovered}.values():
            members = self.members(self.function_of[dispatch])
            must = self.analysis(dispatch, True)
            may = _PageBases(self, self.function_of[dispatch], must.unknown)
            for block in sorted(members, key=lambda b: b.address):
                instructions = self.decoded(block)
                if block not in may.entry:
                    continue
                if 4 * len(instructions) != block.size:
                    self.refuse(dispatch, f"the decoder cannot read all of the block at {block.address:#x}")
                for position, inst in enumerate(instructions):
                    if self._expression(block, inst) is not None:
                        continue
                    word = _word(inst)
                    uses = [(aarch64_register_number(inst.reg_name(op.mem.base)), op.mem.disp)
                            for op in inst.operands if op.type == CS_OP_MEM and op.mem.base]
                    if word & 0xffc00000 == 0x91000000:  # ADD Xd, Xn, #imm12
                        uses.append(((word >> 5) & 31, (word >> 10) & 4095))
                    pages = [(reg, offset, may.after(block, position).get(reg)) for reg, offset in uses]
                    pages = [(reg, offset, page) for reg, offset, page in pages if page]
                    if not pages:
                        continue
                    # LDR/STR (unsigned immediate) or ADD (immediate): the forms a :lo12: operand takes.
                    reg, offset, page = pages[0]
                    value = must.after(block, position).get(reg)
                    lo12 = (len(page) == 1 and value is not None and value[0] == "page" and not value[1].at_end and
                            (symbol_address(value[1]) + value[2]) & 4095)
                    if (len(pages) != 1 or not (word & 0x3b000000 == 0x39000000 or word & 0xffc00000 == 0x91000000)
                            or lo12 is False or lo12 != offset):
                        self.refuse(dispatch, f"the :lo12: operand at {inst.address:#x} ({inst.mnemonic} {inst.op_str}) "
                                              "is not bound to its ADRP and cannot be bound")
                    block.byte_interval.symbolic_expressions[block.offset + inst.address - block.address] = \
                        gtirb.SymAddrConst(value[2], value[1], {_LO12})
                    bound += 1
        return bound


def recover_dest32_tables(module: gtirb.Module, decoder, guess_extent: bool = False) -> int:
    """Symbolize every LLVM 32-bit AArch64 jump table the lift left raw; refuse unprovable ones. With
    ``guess_extent`` (opt-in), a table no bound check covers takes its count from the binary (``guessed_count``)."""
    if module.isa != gtirb.Module.ISA.ARM64:
        return 0
    recovery = _Recovery(module, decoder, guess_extent)
    recovered = 0
    try:
        # Every block holding the anchor shape: one that does not end in its BR is refused too.
        # Splitting at case targets creates blocks; repeat until a pass finds nothing new (a
        # recovered table is skipped as already symbolized).
        # A dispatch whose proof fails is tried again after another table is recovered (its jumps can
        # be the only arrivals at a block); once nothing changes, any failure refuses.
        while True:
            candidates = sorted((block for block in module.code_blocks
                                 if block.size >= 8 and block.address is not None),
                                key=lambda b: (b.address, b.size))
            found, refusals = 0, []
            for block in candidates:
                try:
                    found += recovery.recover(block)
                except UnrecoverableJumpTable as refusal:
                    refusals.append(refusal)
            recovered += found
            if not found:
                if refusals:
                    raise refusals[0]
                recovery.verify()
                bound = recovery.bind_page_offsets()
                if bound:
                    print(f"[teapot] AArch64 :lo12: operands bound across recovered tables: {bound}", flush=True)
                return recovered
    finally:
        recovery.close()
