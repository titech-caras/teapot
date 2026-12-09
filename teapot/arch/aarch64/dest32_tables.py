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
the exact LLVM sequence, a table address from an ADRP/ADD pair naming one data
block, an index bounded by ``cmp wI|xI, #N`` + ``b.hi``/``b.ls`` on every path
into the dispatch (and, for a 32-bit compare, a 32-bit definition of the
index), a data block that holds exactly the entries with no other symbol or
symbolic expression, and an entry that names a block start of the same
function. Any dispatch with the anchor shape that fails a proof is refused:
leaving it raw is a silent wrong jump.
"""
import collections
import contextlib
from typing import Optional

import gtirb
from gtirb_functions import Function
from gtirb_rewriting._adt import BlockOrdering
from gtirb_rewriting._modify import split_block
from gtirb_rewriting._modify.cache import ModifyCache, ReferenceCache, make_return_cache

from teapot.arch.aarch64.operands import aarch64_register_number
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


class _Recovery:
    def __init__(self, module, decoder):
        self.module = module
        self.decoder = decoder
        self.function_of = {}
        self._index_functions()
        self._decoded = {}
        self._cache_context = self._cache = None
        self.split = 0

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
        # LDRSW Xt, [Xn, Xm, LSL #2]
        if load is None or lw & 0xffe0fc00 != 0xb8a07800:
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

    def table_symbol(self, block, table_reg):
        """The data symbol of an ADRP/ADD :lo12: pair defining ``table_reg`` in the unique parent."""
        parent = _single_fallthrough_parent(block)
        if parent is None:
            self.refuse(block, "the table address comes from more than one path")
        instructions = self.decoded(parent)
        low = page = None
        for position in range(len(instructions) - 1, -1, -1):
            inst = instructions[position]
            if _writes(inst, table_reg) is None:
                continue
            word = _word(inst)
            if low is None:
                expression = self._expression(parent, inst)
                # ADD Xd, Xn, #imm12 (no shift)
                if (word & 0xffc00000 != 0x91000000 or word & 31 != table_reg or
                        not isinstance(expression, gtirb.SymAddrConst) or
                        gtirb.SymbolicExpression.Attribute.LO12 not in expression.attributes):
                    break
                low, table_reg = expression, (word >> 5) & 31
                continue
            expression = self._expression(parent, inst)
            if (inst.mnemonic == "adrp" and isinstance(expression, gtirb.SymAddrConst) and
                    expression.symbol is low.symbol and expression.offset == low.offset):
                page = expression
            break
        if low is None or page is None or low.offset:
            self.refuse(block, "the table address is not one ADRP/ADD :lo12: pair in the parent block")
        if not isinstance(low.symbol.referent, gtirb.DataBlock) or low.symbol.at_end:
            self.refuse(block, "the table label does not name a data block")
        return parent, low.symbol

    # -- index bound ---------------------------------------------------------------------------

    def _defined_32(self, block, stop, number):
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
            if len(edges) != 1 or edges[0].label.type not in (gtirb.Edge.Type.Fallthrough, gtirb.Edge.Type.Branch):
                return False
            block = edges[0].source if isinstance(edges[0].source, gtirb.CodeBlock) else None
            stop = None
        return False

    def index_bound(self, dispatch, parent, index_reg):
        """The entry count, from ``cmp wI|xI, #N; b.hi`` (or ``b.ls``) on every path."""
        anchor_inst = self.decoded(dispatch)[0]
        if _writes(anchor_inst, index_reg):
            self.refuse(dispatch, "the anchor redefines the index")
        head, seen = parent, {dispatch}
        while True:
            if any(_writes(inst, index_reg) for inst in self.decoded(head)):
                self.refuse(dispatch, "the index is redefined after its bound check")
            seen.add(head)
            upper = _single_fallthrough_parent(head)
            if upper is None or upper in seen or len(seen) > _MAX_CHAIN:
                break
            head = upper
        edges = list(head.incoming_edges)
        if not edges:
            self.refuse(dispatch, "the dispatch has no proven arrival")
        bounds = set()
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
            bound = None
            for position in range(len(instructions) - 2, -1, -1):
                inst = instructions[position]
                if _writes(inst, index_reg) is not None:
                    break
                if not _writes_flags(inst):
                    continue
                cw = _word(inst)
                # CMP Wn|Xn, #imm12 (SUBS wzr|xzr, no shift)
                if cw & 0x7fc0001f == 0x7100001f and (cw >> 5) & 31 == index_reg:
                    bound = (cw >> 10) & 4095
                    if not cw >> 31 and not self._defined_32(source, position, index_reg):
                        self.refuse(dispatch, "a 32-bit bound check does not cover the 64-bit index")
                break
            if bound is None:
                self.refuse(dispatch, "an arrival does not compare the index with an immediate")
            bounds.add(bound)
        if len(bounds) != 1:
            self.refuse(dispatch, f"arrivals check different bounds {sorted(bounds)}")
        return bounds.pop() + 1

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
        parent, table = self.table_symbol(dispatch, table_reg)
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
        count = self.index_bound(dispatch, parent, index_reg)
        if data.size < 4 * count:
            self.refuse(dispatch, f"the table block holds {data.size} bytes, fewer than {count} entries")
        size = 4 * count
        if any(b is not data and data.offset <= b.offset < data.offset + size for b in interval.blocks):
            self.refuse(dispatch, "another object starts inside the table")
        function = self.function_of.get(dispatch)
        members = self.module.aux_data["functionBlocks"].data[function] if function is not None else set()
        base = symbol_address(anchor)
        contents = bytes(interval.contents[data.offset:data.offset + size])
        addresses = []
        for position in range(0, size, 4):
            address = base + int.from_bytes(contents[position:position + 4], "little", signed=True)
            # A case the lift did not know as a target can sit inside a block: it is split
            # there, as the lift would have split it had it recovered the table.
            owners = [b for b in self.module.code_blocks_on(address) if b.size and b in members]
            if (len(owners) != 1 or (address - owners[0].address) % 4 or owners[0] is dispatch or
                    owners[0].byte_interval is not dispatch.byte_interval):
                self.refuse(dispatch, f"entry {position // 4} ({address:#x}) is not an instruction "
                                      "of the dispatching function")
            addresses.append(address)
        # Mutate only after every proof has passed.
        for address in sorted(set(addresses), reverse=True):
            owner = next(b for b in self.module.code_blocks_on(address) if b.size and b in members)
            if owner.address != address:
                split_block(self.modify_cache(owner.section), owner, address - owner.address)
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
            interval.symbolic_expressions[data.offset + position] = gtirb.SymAddrAddr(
                scale=1, offset=0, symbol1=names[target], symbol2=anchor)
            widths[gtirb.Offset(interval, data.offset + position)] = 4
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
        return True


def recover_dest32_tables(module: gtirb.Module, decoder) -> int:
    """Symbolize every LLVM 32-bit AArch64 jump table the lift left raw; refuse unprovable ones."""
    if module.isa != gtirb.Module.ISA.ARM64:
        return 0
    recovery = _Recovery(module, decoder)
    recovered = 0
    try:
        # Every block holding the anchor shape: one that does not end in its BR is refused too.
        # Splitting at case targets creates blocks; repeat until a pass finds nothing new (a
        # recovered table is skipped as already symbolized).
        while True:
            candidates = sorted((block for block in module.code_blocks
                                 if block.size >= 8 and block.address is not None),
                                key=lambda b: (b.address, b.size))
            found = sum(recovery.recover(block) for block in candidates)
            recovered += found
            if not found:
                return recovered
    finally:
        recovery.close()
