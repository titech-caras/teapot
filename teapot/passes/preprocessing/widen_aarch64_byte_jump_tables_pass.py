"""Keep byte-relative switch tables representable after code growth."""
from functools import lru_cache
from capstone import (CS_GRP_BRANCH_RELATIVE, CS_GRP_CALL, CS_GRP_INT, CS_GRP_IRET,
                      CS_GRP_JUMP, CS_GRP_RET, CS_OP_MEM)

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_functions import Function
from gtirb_rewriting import Pass
from gtirb_rewriting._modify import join_blocks, make_modify_cache, split_block
from gtirb_rewriting._modify.edit import edit_byte_interval

from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.control_flow import AARCH64_CALL_MNEMONICS, AARCH64_PAC_BRANCHES
from teapot.arch.aarch64.operands import aarch64_register_number
from teapot.utils.misc import drop_pending_block_moves, symbol_address
from teapot.utils.return_abi import POINTER_RETURNS, has_pointer_return_contract



# AAPCS64 callee-saved general registers: preserved across every conforming call.
CALLEE_SAVED = frozenset(range(19, 29))
CONTROL_TRANSFERS = frozenset((CS_GRP_BRANCH_RELATIVE, CS_GRP_CALL, CS_GRP_INT,
                               CS_GRP_IRET, CS_GRP_JUMP, CS_GRP_RET))

class _LeaveNarrow(Exception):
    """Retry planning without these consumers; no IR has been changed yet."""
    def __init__(self, consumers, reason):
        self.consumers = set(consumers)
        self.reason = str(reason)


class WidenAArch64ByteJumpTablesPass(Pass):
    """Promote ADR(P)-based byte/halfword switch idioms to 32-bit entries.

    The original byte or halfword displacement is in instruction units. Instrumented
    case bodies can exceed that range even when GNU as accepts/truncates the
    resulting .byte. Preserve the symbolic destinations and divide-by-four
    scale, widen the table, and change both the indexed load and extension.

    Hoisted bases require one reaching address on every intrafunction path.
    Missing fields require an unsigned index bound and independently recovered
    CFG targets. This is not a decoder for arbitrary computed-jump idioms.
    """

    def __init__(self, *, assume_private_jump_tables=False, islands=None):
        self.islands = islands
        self.assume_private_jump_tables = assume_private_jump_tables

    @staticmethod
    def _expression(instruction, block):
        return block.byte_interval.symbolic_expressions.get(
            block.offset + instruction.address - block.address)

    @staticmethod
    def _address(expression):
        if not isinstance(expression, gtirb.SymAddrConst):
            return None
        address = symbol_address(expression.symbol)
        return address + expression.offset if address is not None else None

    @staticmethod
    def _tables(module):
        widths = module.aux_data.get('symbolicExpressionSizes')
        if widths is None:
            return {}
        tables = {}
        for interval in module.byte_intervals:
            if interval.address is None:
                continue
            current = None
            for position, expression in sorted(interval.symbolic_expressions.items()):
                width = widths.data.get(gtirb.Offset(interval, position))
                if not (isinstance(expression, gtirb.SymAddrAddr) and expression.scale == 4 and
                        expression.offset == 0 and not expression.attributes and
                        isinstance(expression.symbol1.referent, gtirb.CodeBlock) and
                        isinstance(expression.symbol2.referent, gtirb.CodeBlock) and
                        width in (1, 2)):
                    current = None
                    continue
                if (current is None or position != current['end'] or
                        expression.symbol2 is not current['base'] or width != current['width']):
                    current = {'interval': interval, 'start': position, 'end': position,
                               'base': expression.symbol2, 'entries': [], 'consumers': [], 'signed': set(),
                               'width': width}
                    tables[interval.address + position] = current
                current['entries'].append((position, expression))
                current['end'] = position + width
        return tables

    @staticmethod
    def _function(module, block):
        blocks = module.aux_data.get('functionBlocks')
        entries = module.aux_data.get('functionEntries')
        if blocks is None or entries is None:
            return None
        owners = [key for key, members in blocks.data.items() if block in members]
        if len(owners) != 1:
            return None
        key = owners[0]
        return blocks.data[key], entries.data.get(key, set())

    def _spilled_address(self, module, block, index, register, decoded, allowed, *, allow_frame_record=False):
        """Resolve a fixed, unaddressed caller-frame spill on every CFG path.

        Calls preserve private caller slots under AAPCS64. Reject SP escapes
        into the slot's frame prefix, changing SP, partial overwrites and any
        non-word consumer of the stored pointer. Ordinary register lifetime
        validation still checks both the producer and every reload.
        """
        context = self._function(module, block)
        load = decoded(block)[index]
        word = int.from_bytes(load.bytes, 'little')
        if context is None or word & 0xffc003e0 != 0xf94003e0:
            return None
        slot = ((word >> 10) & 4095) * 8

        # A standard frame record establishes x29 without passing SP to
        # application code. Allow it only if this function never consumes x29
        # as a value after that setup. The initial push reads the caller's x29.
        frame_setup = None
        if allow_frame_record and len(context[1]) == 1:
            entry, = context[1]
            first = decoded(entry)
            if len(first) >= 2 and (
                int.from_bytes(first[0].bytes, 'little') & 0xffc07fff == 0xa9807bfd
                and first[0].operands[-1].mem.disp < 0
                and int.from_bytes(first[1].bytes, 'little') == 0x910003fd
                and all(
                    aarch64_register_number(inst.reg_name(reg)) != 29
                    for member in context[0] for inst in decoded(member)
                    if inst.address != first[0].address for reg in inst.regs_access()[0]
                )
            ):
                frame_setup = first[1].address

        def memory(inst):
            operands = inst.operands
            if not operands or operands[-1].type != CS_OP_MEM or inst.reg_name(operands[-1].mem.base) != 'sp':
                return None
            mem = operands[-1].mem
            if mem.index or inst.writeback:
                return None
            name = inst.reg_name(operands[0].reg)
            size = 1 if inst.mnemonic.endswith('b') else 2 if inst.mnemonic.endswith('h') else {
                'w': 4, 'x': 8, 's': 4, 'd': 8, 'q': 16}.get(name[:1])
            if size is None:
                return None
            size *= 2 if inst.mnemonic.startswith(('ldp', 'stp')) else 1
            return mem.disp, size

        def definitions(origin, stop, begin, size):
            pending, seen, stores = [(origin, stop)], set(), set()
            while pending:
                current, end = pending.pop()
                if (current, end) in seen:
                    continue
                seen.add((current, end))
                for pos in range(end - 1, -1, -1):
                    inst = decoded(current)[pos]
                    if 'sp' in {inst.reg_name(r) for r in inst.regs_access()[1]}:
                        return None
                    span = memory(inst)
                    if span and inst.mnemonic.startswith('st') and span[0] < begin + size and begin < sum(span):
                        if span[0] > begin or sum(span) < begin + size:
                            return None
                        stores.add((current, pos))
                        break
                else:
                    if current in context[1]:
                        return None
                    parents = []
                    for edge in current.incoming_edges:
                        if edge.label is not None and edge.label.type == gtirb.Edge.Type.Return:
                            continue
                        if (edge.label is None or edge.label.type not in
                                (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough) or edge.source not in context[0]):
                            return None
                        parents.append(edge.source)
                    if not parents:
                        return None
                    pending.extend((p, len(decoded(p))) for p in parents)
            return stores or None

        stores = definitions(block, index, slot, 8)
        if stores is None or len(stores) != 1:
            return None
        owner, position = next(iter(stores))
        store = decoded(owner)[position]
        encoded = int.from_bytes(store.bytes, 'little')
        if encoded & 0xffc003e0 != 0xf90003e0 or ((encoded >> 10) & 4095) * 8 != slot:
            return None
        source = encoded & 31
        result = self._reaching_address(module, owner, position, source, decoded)
        if result is None:
            return None
        address, references, roots = result
        for member in context[0]:
            for pos, inst in enumerate(decoded(member)):
                reads = {inst.reg_name(r) for r in inst.regs_access()[0]}
                span = memory(inst)
                if ('sp' in reads and span is None and inst.address != frame_setup and
                        'sp' not in {inst.reg_name(r) for r in inst.regs_access()[1]}):
                    encoded = int.from_bytes(inst.bytes, 'little')
                    if (encoded & 0xffc003e0 != 0x910003e0 or
                            ((encoded >> 10) & 4095) < slot + 8):
                        return None
                if span and inst.mnemonic.startswith('ld') and span[0] < slot + 8 and slot < sum(span):
                    reaching = definitions(member, pos, span[0], span[1])
                    if reaching is None:
                        return None
                    if (owner, position) in reaching:
                        encoded = int.from_bytes(inst.bytes, 'little')
                        if reaching != stores or encoded & 0xffc003e0 != 0xf94003e0 or span != (slot, 8):
                            return None
                        roots.add((member, pos + 1, encoded & 31))
        allowed.add((owner, position, source))
        return address, references, roots

    def _reaching_address(self, module, block, index, register, decoded, page=False, spills=None,
                          *, allow_frame_record=False):
        """Find all last definitions, including loop backedges; never guess.

        Revisiting an unchanged (block, instruction index) adds no definition.
        A pure cycle therefore proves nothing; an initialized invariant loop
        is accepted only when every terminal path supplies the same address.
        Calls terminate the proof unless the register is callee-saved under
        AAPCS64 (x19-x28), which every conforming callee preserves; unknown or
        external entry paths always terminate it.
        """
        context = self._function(module, block)
        pending, seen, definitions, references = [(block, index)], set(), set(), set()
        roots = set()
        while pending:
            current, stop = pending.pop()
            if (current, stop) in seen:
                continue
            seen.add((current, stop))
            instructions = decoded(current)
            if sum(i.size for i in instructions) != current.size:
                return None
            for position in range(stop - 1, -1, -1):
                inst = instructions[position]
                if inst.mnemonic in AARCH64_CALL_MNEMONICS:
                    if register in CALLEE_SAVED:
                        # AAPCS64: every conforming callee preserves x19-x28, so
                        # a hoisted base in one survives the call unchanged.
                        continue
                    return None
                writes = {aarch64_register_number(inst.reg_name(r)) for r in inst.regs_access()[1]}
                if register not in writes:
                    continue
                word = int.from_bytes(inst.bytes, 'little')
                address = self._address(self._expression(inst, current))
                sites = (inst,)
                if page:
                    if inst.mnemonic != 'adrp' or word & 31 != register or address is None:
                        return None
                elif inst.mnemonic == 'adr' and word & 31 == register and address is not None:
                    pass
                elif spills is not None and inst.mnemonic == 'ldr':
                    spilled = self._spilled_address(module, current, position, register, decoded, spills,
                                                    allow_frame_record=allow_frame_record)
                    if spilled is None:
                        return None
                    definitions.add(spilled[0]); references.update(spilled[1]); roots.update(spilled[2])
                    break
                elif (inst.mnemonic == 'add' and word & 0xffc00000 == 0x91000000 and
                      word & 31 == register and address is not None):
                    # The page and low half may straddle a call or block edge.
                    # Apply the same all-path reaching proof to the page register;
                    # only AAPCS64 callee-saved registers can cross a call.
                    source = (word >> 5) & 31
                    high = self._reaching_address(module, current, position, source, decoded, page=True)
                    if high is None or high[0] != address:
                        return None
                    references.update(high[1])
                else:
                    return None
                definitions.add(address)
                roots.add((current, position + 1, register))
                references.update((current.byte_interval, current.offset + i.address - current.address)
                                  for i in sites)
                break
            else:
                if context is None or current in context[1]:
                    return None
                parents = []
                for edge in current.incoming_edges:
                    if edge.label is not None and edge.label.type == gtirb.Edge.Type.Return:
                        # The caller's fallthrough path still crosses the call,
                        # which is conservatively a clobber above.
                        continue
                    if (edge.label is None or edge.label.type not in
                            (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough) or
                            not isinstance(edge.source, gtirb.CodeBlock) or edge.source not in context[0]):
                        return None
                    parents.append(edge.source)
                if any(e.label is not None and e.label.type == gtirb.Edge.Type.Return
                       for e in current.incoming_edges):
                    # No-return pruning can remove the caller fallthrough even
                    # when explicit return edges still name this continuation.
                    # Recover only the physical continuation of an actual BL;
                    # scanning it below still applies the register's call ABI.
                    returns = [e for e in current.incoming_edges if e.label is not None and
                               e.label.type == gtirb.Edge.Type.Return]
                    for caller in module.code_blocks_on(current.address - 1):
                        if caller not in context[0] or caller.address + caller.size != current.address:
                            continue
                        body = decoded(caller)
                        if not body or body[-1].mnemonic not in AARCH64_CALL_MNEMONICS:
                            continue
                        callees = [e.target for e in caller.outgoing_edges if e.label is not None and
                                   e.label.type == gtirb.Edge.Type.Call and isinstance(e.target, gtirb.CodeBlock)]
                        if returns and any(all(e.source in members for e in returns) and
                                           any(c in members for c in callees)
                                           for members in module.aux_data['functionBlocks'].data.values()):
                            parents.append(caller)
                if not parents:
                    return None
                pending.extend((parent, len(decoded(parent))) for parent in parents)
        if len(definitions) != 1:
            return None
        return next(iter(definitions)), references, roots

    def _validate_base_uses(self, module, roots, loads, decoded):
        """A hoisted pointer may not also feed an unwidened byte-stride use.

        Follow each proven definition until it is overwritten. Reject pointer
        copies/escapes and unknown exits rather than widening only one user of
        an array. The recognized loads are the only permitted reads.
        """
        call_effects = {}

        def call_input_effect(block, index, register, tail=False):
            # Effects form a lattice: unproved < preserved < killed. Solve
            # the finite read-before-write graph to a greatest fixed point;
            # read-free loops are safe, without a path-depth heuristic.
            def combine(values):
                return None if any(v is None for v in values) else all(values)

            def targets(current):
                return [(e.target, 0) for e in current.outgoing_edges if e.label is not None and
                        e.label.type == gtirb.Edge.Type.Call]

            roots = ([(e.target, 0) for e in block.outgoing_edges] if tail else targets(block))
            if index != len(decoded(block)) - 1:
                return None
            if not roots:
                return False if decoded(block)[index].mnemonic == 'blr' and 9 <= register <= 15 else None
            cached = call_effects.setdefault(register, {})
            graph, reverse = {}, {}
            pending = list(roots)
            while pending:
                key = pending.pop()
                if key in graph:
                    continue
                current, start = key
                children, continuation = [], None
                value = None
                if key in cached:
                    value = cached[key]
                elif isinstance(current, gtirb.ProxyBlock):
                    names = {symbol.name for symbol in current.references}
                    # Public AAPCS64 interfaces have no x9-x15 parameters.
                    # Do not infer a clobber: keep the value tracked at return.
                    if names and names <= {'abort', '__stack_chk_fail'}:
                        # Both take no arguments and never return.
                        value = True
                    elif 9 <= register <= 15:
                        value = bool(names) and names <= {
                            'exit', '_exit', 'abort', '__assert_fail', '__stack_chk_fail', 'siglongjmp'}
                    elif register == 8 and names and names <= {
                            'strlen', 'malloc', 'free', 'realloc', 'memcpy', 'memmove',
                            'sprintf', 'fprintf', 'fputs', 'fwrite', 'putc', 'gcvt',
                            'closedir', '__ctype_b_loc', '__cxa_allocate_exception'}:
                        # These C/POSIX interfaces return scalars or void;
                        # none accepts an indirect aggregate result slot.
                        value = False
                    elif register <= 18 and names == {'__errno_location'}:
                        value = register == 0
                elif (isinstance(current, gtirb.CodeBlock) and start == 0 and
                      9 <= register <= 15 and any(current in entries for entries in
                          module.aux_data['functionEntries'].data.values())):
                    # AAPCS64 function entries have no x9-x15 inputs. Do not
                    # assume they are overwritten: track the caller on return.
                    value = False
                elif isinstance(current, gtirb.CodeBlock):
                    instructions = decoded(current)
                    if instructions and sum(i.size for i in instructions) == current.size:
                        for offset in range(start, len(instructions)):
                            inst = instructions[offset]
                            reads, writes = inst.regs_access()
                            if register in {aarch64_register_number(inst.reg_name(r)) for r in reads}:
                                break
                            if inst.mnemonic in AARCH64_CALL_MNEMONICS:
                                children = targets(current) if offset == len(instructions)-1 else []
                                if children:
                                    continuation = (current, offset+1)
                                    break
                                if inst.mnemonic == 'blr' and 9 <= register <= 15:
                                    continue
                                break
                            if inst.mnemonic in ('svc', 'hvc', 'smc'):
                                break
                            if inst.mnemonic == 'brk':
                                value = True
                                break
                            if inst.mnemonic in ('ret', 'retaa', 'retab'):
                                value = False
                                break
                            if register in {aarch64_register_number(inst.reg_name(r)) for r in writes}:
                                value = True
                                break
                        else:
                            edges = [e for e in current.outgoing_edges if e.label is None or
                                     e.label.type != gtirb.Edge.Type.Call]
                            if edges and all(e.label is not None and e.label.type in
                                    (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough) for e in edges):
                                children = [(e.target, 0) for e in edges]
                graph[key] = (value, children, continuation)
                for child in children + ([continuation] if continuation else []):
                    reverse.setdefault(child, set()).add(key)
                    pending.append(child)
            effects = {key: True for key in graph}
            work = set(graph)
            while work:
                key = work.pop()
                value, children, continuation = graph[key]
                if children:
                    value = combine([effects[c] for c in children])
                    if value is False and continuation is not None:
                        value = effects[continuation]
                if effects[key] is not value:
                    effects[key] = value
                    work.update(reverse.get(key, ()))
            cached.update(effects)
            return combine([effects[key] for key in roots])

        assumptions = set()

        def unproved_lifetime(reason):
            if not self.assume_private_jump_tables:
                raise ValueError(reason)
            assumptions.add(reason)

        for root in roots:
            context = self._function(module, root[0])
            pending, seen = [root], set()
            while pending:
                block, start, register = pending.pop()
                if (block, start, register) in seen:
                    continue
                seen.add((block, start, register))
                instructions = decoded(block)
                if sum(i.size for i in instructions) != block.size:
                    raise ValueError('unproved byte jump-table base lifetime')
                for index in range(start, len(instructions)):
                    inst = instructions[index]
                    # BRK has no ordinary fallthrough. A conservative CFG edge
                    # into post-trap padding is not a use of the table pointer.
                    if inst.mnemonic == 'brk':
                        break
                    reads, writes = inst.regs_access()
                    if (register in {aarch64_register_number(inst.reg_name(r)) for r in reads} and
                            (block, index, register) not in loads):
                        raise ValueError('unrecognized register use of widened byte jump-table base')
                    if (inst.mnemonic in AARCH64_CALL_MNEMONICS and
                            register not in CALLEE_SAVED):
                        # A callee-saved base is not an argument and survives the
                        # call (AAPCS64), so it stays tracked past it unchanged.
                        effect = call_input_effect(block, index, register)
                        if effect is True:
                            break
                        if effect is None:
                            unproved_lifetime('byte jump-table base x{} from {:#x} escapes through an unproved call at {:#x}'.format(
                                register, root[0].address, inst.address))
                    if inst.mnemonic in ('svc', 'hvc', 'smc'):
                        raise ValueError('byte jump-table base escapes through a system call')
                    if register in {aarch64_register_number(inst.reg_name(r)) for r in writes}:
                        break
                    if inst.mnemonic in ('ret', 'retaa', 'retab'):
                        if register in (0, 1):
                            owners = [key for key, members in module.aux_data['functionBlocks'].data.items()
                                      if block in members]
                            # A debug-backed, object-bound pointer return uses
                            # x0 under AAPCS64. Never infer this from the name,
                            # observed callers, or a generic liveness mask.
                            if not (register == 1 and len(owners) == 1 and
                                    has_pointer_return_contract(module, owners[0])):
                                unproved_lifetime('byte jump-table base x{} from {:#x} escapes through a return value at {:#x}'.format(
                                    register, root[0].address, inst.address))
                        break
                else:
                    edges = list(block.outgoing_edges)
                    if (instructions and instructions[-1].mnemonic == 'b' and len(edges) == 1 and
                            edges[0].label is not None and edges[0].label.type == gtirb.Edge.Type.Branch and
                            edges[0].label.direct and not edges[0].label.conditional and
                            context is not None and edges[0].target not in context[0] and
                            any(edges[0].target in entries for entries in
                                module.aux_data['functionEntries'].data.values())):
                        # A direct tail call to a known entry has no local
                        # continuation. Prove its input use just like BL, but
                        # do not let a preserved x0/x1 escape as a return value.
                        effect = call_input_effect(block, len(instructions)-1, register, tail=True)
                        if effect is True or (effect is False and register not in (0, 1)):
                            continue
                    successors = []
                    assumed_exit = False
                    for edge in block.outgoing_edges:
                        if edge.label is not None and edge.label.type == gtirb.Edge.Type.Call:
                            continue
                        if (context is None or edge.label is None or edge.label.type not in
                                (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough) or
                                not isinstance(edge.target, gtirb.CodeBlock) or edge.target not in context[0]):
                            unproved_lifetime('unproved byte jump-table base exit')
                            assumed_exit = True
                            continue
                        successors.append(edge.target)
                    if not successors and not assumed_exit:
                        # A block ending in a call with no fallthrough (DDisasm's
                        # no-return analysis, e.g. abort) ends every path through it.
                        if instructions and instructions[-1].mnemonic in AARCH64_CALL_MNEMONICS:
                            continue
                        raise ValueError('unproved byte jump-table base lifetime')
                    pending.extend((successor, 0, register) for successor in successors)

        return assumptions

    @staticmethod
    def _index_bound(block, index, load_word, decoded, *, allow_stack_reload=False, island_guards=False):
        # A W-register bound does not constrain the high half of an X index.
        extension = (load_word >> 13) & 7
        if extension not in (2, 3, 6, 7):
            return None
        index_register = (load_word >> 16) & 31
        # Address setup between the guard and load preserves the bound unless
        # it changes the indexed register or transfers control.
        copied_word = False
        table_register = (load_word >> 5) & 31
        for inst in reversed(decoded(block)[:index]):
            writes = {aarch64_register_number(inst.reg_name(r)) for r in inst.regs_access()[1]}
            word = int.from_bytes(inst.bytes, 'little')
            if index_register in writes:
                # MOV Wd,Wn transfers the checked unsigned value and clears
                # the high half of Xd. Follow that rename back to CMP Wn.
                if (word & 0xffe0ffe0 != 0x2a0003e0 or word & 31 != index_register or
                        (word >> 16) & 31 == 31):
                    return None
                index_register = (word >> 16) & 31
                copied_word = True
            elif allow_stack_reload and word & 0xffc003ff == (0xf94003e0 | table_register):
                # LDR Xt,[SP,#imm] without writeback preserves the index.
                # The separate reaching-address proof must check the slot.
                continue
            elif island_guards and word & 0xffc00000 == 0x79400000:
                # LDRH Wt,[Xn,#imm] has no writeback. The index-write check
                # above already rules out Wt aliasing the tracked register.
                continue
            elif (inst.mnemonic not in ('nop', 'adr', 'adrp', 'add', 'mov', 'movk', 'movn', 'movz')
                  and not inst.mnemonic.startswith('st')):
                return None
        counts = set()
        for edge in block.incoming_edges:
            if (edge.label is None or not edge.label.conditional or
                    not isinstance(edge.source, gtirb.CodeBlock)):
                return None
            instructions = decoded(edge.source)
            if len(instructions) < 2:
                return None
            taken = (edge.label.type == gtirb.Edge.Type.Branch and edge.label.direct
                     and instructions[-1].mnemonic == 'b.ls')
            fallthrough = (edge.label.type == gtirb.Edge.Type.Fallthrough
                           and instructions[-1].mnemonic == 'b.hi')
            if not (taken or fallthrough):
                return None
            # Clang schedules arithmetic and stores (including vector STP)
            # after CMP. Stores do not invalidate a register bound; they must
            # preserve both the compared index and NZCV until the branch.
            compare_index = len(instructions) - 2
            while compare_index >= 0 and instructions[compare_index].mnemonic != 'cmp':
                scheduled = instructions[compare_index]
                writes = {aarch64_register_number(scheduled.reg_name(r))
                          for r in scheduled.regs_access()[1]}
                if ((scheduled.mnemonic not in ('nop', 'add', 'mov', 'and') and
                     not scheduled.mnemonic.startswith('st')) or
                        scheduled.update_flags or index_register in writes):
                    return None
                compare_index -= 1
            if compare_index < 0:
                return None
            compare = instructions[compare_index]
            word = int.from_bytes(compare.bytes, 'little')
            # CMP Xn,#imm followed by the unsigned guard bounds all of Xn
            # when the load uses that full-width LSL index.
            checked_x = (island_guards and extension == 3 and index_register != 31 and
                         word & 0xffc0001f == 0xf100001f)
            if (compare.mnemonic != 'cmp' or (word & 0xffc0001f != 0x7100001f and not checked_x) or
                    (word >> 5) & 31 != index_register):
                return None
            if extension in (3, 7) and not (copied_word or checked_x):
                # Clang indexes with Xn after defining Wn just before CMP.
                # A W comparison alone says nothing about Xn's high half.
                for definition in reversed(instructions[:compare_index]):
                    writes = {definition.reg_name(r) for r in definition.regs_access()[1]}
                    if index_register in {aarch64_register_number(r) for r in writes}:
                        if 'w' + str(index_register) not in writes:
                            return None
                        break
                    if ((definition.mnemonic not in ('nop', 'add', 'mov', 'and') and
                         not definition.mnemonic.startswith('st')) or
                            definition.update_flags):
                        return None
                else:
                    return None
            if not any(e.label is not None and e.label.type == (gtirb.Edge.Type.Fallthrough if taken else gtirb.Edge.Type.Branch) and
                       e.label.conditional and (taken or e.label.direct) and e.target is not block
                       for e in edge.source.outgoing_edges):
                return None
            counts.add(((word >> 10) & 4095) + 1)
        # Entry width limits each displacement, not the number of cases.
        # CMP supplies the bound; recovery checks the complete loaded extent.
        return next(iter(counts)) if len(counts) == 1 else None

    def _recover_table(self, module, block, address, base, count, signed, pending_symbols, width=1, pending_returns=None):
        if count is None:
            raise ValueError('partial byte jump table lacks a proven unsigned index bound at ' + hex(address))
        context = self._function(module, block)
        if context is None:
            raise ValueError('partial byte jump table has ambiguous function ownership')
        intervals = [bi for bi in module.byte_intervals if bi.address is not None and
                     bi.address <= address < address + count * width <= bi.address + len(bi.contents)]
        if len(intervals) != 1:
            raise ValueError('bounded byte jump table lacks initialized data')
        interval = intervals[0]
        start = address - interval.address
        sizes = module.aux_data.get('symbolicExpressionSizes')
        if sizes is None:
            raise RuntimeError(f'AArch64 narrow table refused at {address:#x}: '
                               'cannot recover fields without symbolicExpressionSizes')
        widths = sizes.data
        for position in interval.symbolic_expressions:
            if position >= start + count * width:
                continue
            field_width = widths.get(gtirb.Offset(interval, position))
            if field_width is None or (position + field_width > start and
                    (field_width != width or position < start or (position - start) % width)):
                raise ValueError('partial byte jump table overlaps an unproved symbolic field')
        targets = {e.target for e in block.outgoing_edges if e.label is not None and
                   e.label.type == gtirb.Edge.Type.Branch and not e.label.direct}
        table = {'interval': interval, 'start': start, 'end': start + count * width, 'base': base,
                 'entries': [], 'consumers': [], 'signed': set(), 'width': width}
        base_address = symbol_address(base)
        for position in range(start, start + count * width, width):
            value = int.from_bytes(interval.contents[position:position + width], 'little', signed=signed)
            destination = base_address + 4 * value
            candidates = [b for b in module.code_blocks_at(destination)
                          if b in context[0]]
            if len(candidates) != 1:
                # A bounded switch may enter the final RET of another case,
                # skipping its value setup. DDisasm can leave that RET inside
                # a larger block and omit this one switch edge. Prove exactly
                # this fixed-width terminal instruction, not arbitrary code.
                owners = [b for b in module.code_blocks_on(destination) if b in context[0] and
                          b.address < destination == b.address + b.size - 4 and
                          (destination - b.address) % 4 == 0 and
                          bytes(b.contents[-4:]) == bytes.fromhex('c0035fd6')]
                if len(owners) != 1 or pending_returns is None:
                    raise ValueError('partial byte jump-table target lacks matching intrafunction CFG evidence')
                key = (owners[0], destination)
                if key not in pending_returns:
                    detached = gtirb.ByteInterval(address=destination, contents=bytes.fromhex('c0035fd6'))
                    anchor = gtirb.CodeBlock(size=4, byte_interval=detached)
                    pending_returns[key] = (anchor, set())
                target, dispatches = pending_returns[key]
                dispatches.add(block)
            else:
                target = candidates[0]
            expression = interval.symbolic_expressions.get(position)
            if expression is not None:
                if (not isinstance(expression, gtirb.SymAddrAddr) or expression.scale != 4 or
                        expression.offset or expression.attributes or
                        symbol_address(expression.symbol1) != destination or
                        symbol_address(expression.symbol2) != base_address):
                    raise ValueError('byte jump-table expression disagrees with its bounded lookup')
            else:
                symbol = next((s for s in target.references if not s.at_end), None)
                if symbol is None:
                    if target not in pending_symbols:
                        name = '.L__teapot_table_target_' + target.uuid.hex
                        if next(module.symbols_named(name), None) is not None:
                            raise ValueError('reserved byte jump-table target symbol collision')
                        pending_symbols[target] = gtirb.Symbol(name=name, payload=target)
                    symbol = pending_symbols[target]
                expression = gtirb.SymAddrAddr(4, 0, symbol, base)
            table['entries'].append((position, expression))
            if len(candidates) == 1 and target not in targets:
                table.setdefault('recovered_edges', set()).add((block, target))
        return table

    def _signed_halfword_target(self, module, table, position, expression, pending_symbols):
        """Repair a lifted unsigned interpretation of a proven SXTB/SXTH lookup."""
        if table['width'] not in (1, 2) or table['signed'] != {True}:
            return None
        bits = 8 * table['width']
        raw = int.from_bytes(table['interval'].contents[position:position + table['width']], 'little')
        if raw < (1 << (bits - 1)):
            return None
        base = symbol_address(expression.symbol2)
        unsigned = base + 4 * raw
        old = symbol_address(expression.symbol1)
        # DDisasm can advance the erroneous unsigned destination over NOP
        # padding. Require that exact explanation for the lifted expression.
        if old < unsigned or (old - unsigned) % 4:
            return None
        if old != unsigned:
            intervals = [bi for bi in module.byte_intervals if bi.address is not None and
                         bi.address <= unsigned < old <= bi.address + len(bi.contents)]
            if len(intervals) != 1:
                return None
            bi = intervals[0]
            if bytes(bi.contents[unsigned - bi.address:old - bi.address]) != bytes.fromhex('1f2003d5') * ((old - unsigned) // 4):
                return None
        destination = base + 4 * (raw - (1 << bits))
        targets = list(module.code_blocks_at(destination))
        if len(targets) != 1:
            return None
        target = targets[0]
        for dispatch in table['dispatches']:
            context = self._function(module, dispatch)
            if context is None or target not in context[0]:
                return None
        symbol = next((s for s in target.references if not s.at_end), None)
        if symbol is None:
            if target not in pending_symbols:
                pending_symbols[target] = gtirb.Symbol('.L__teapot_signed_table_' + target.uuid.hex, payload=target)
            symbol = pending_symbols[target]
        return gtirb.SymAddrAddr(4, 0, symbol, expression.symbol2)

    @staticmethod
    def _narrow_fields(interval, widths):
        fields = []
        for pos, expr in interval.symbolic_expressions.items():
            if isinstance(expr, gtirb.SymAddrAddr) and expr.scale == 4:
                width = widths.get(gtirb.Offset(interval, pos))
                if width is None:
                    # The printer falls back to the largest scalar data block
                    # starting at the field when there is no explicit width.
                    width = max((b.size for b in interval.data_blocks_at_offset(pos)
                                 if b.size in (1, 2, 4, 8)), default=None)
                if width in (1, 2):
                    fields.append((pos, expr, width))
        return sorted(fields)

    def _plan_narrow_audits(self, module, selected):
        """Require a widening or a known lookup extension at every scaled narrow field."""
        sizes = module.aux_data.get('symbolicExpressionSizes')
        widths = sizes.data if sizes is not None else {}
        widened = {(table['interval'], pos) for table in selected for pos, _ in table['entries']}
        registered = {(table['interval'], pos): table for table in self._narrow_tables.values()
                      for pos, _ in table['entries']}
        retained = {}
        for interval in module.byte_intervals:
            for pos, expr, _ in self._narrow_fields(interval, widths):
                key = (interval, pos)
                if key in widened:
                    continue
                if key not in registered:
                    where = (f'{interval.address + pos:#x}' if interval.address is not None
                             else f'{interval.uuid}+{pos:#x}')
                    raise ValueError(f'AArch64 narrow table refused at {where}: '
                                     'field is neither widened nor covered by a final-link audit')
                retained.setdefault(interval, []).append((expr, registered[key]))
        return retained

    def _repair_narrow_tables(self, module, retained):
        from teapot.arch.aarch64.narrow_table_audit import add_narrow_table_audit
        pending, edits, edges, records = {}, [], set(), []
        # Widening moves offsets but preserves the order and identity of retained
        # expressions. The same expression object can occur in multiple fields.
        for interval, plan in retained.items():
            fields = self._narrow_fields(interval, module.aux_data['symbolicExpressionSizes'].data)
            for (expected, table), (position, expression, width) in zip(plan, fields, strict=True):
                if expression is not expected:
                    raise ValueError(f'AArch64 narrow table changed during widening at {interval.address + position:#x}')
                raw = int.from_bytes(interval.contents[position:position + width], 'little', signed=table['signed'] == {True})
                difference = symbol_address(expression.symbol1) - symbol_address(expression.symbol2)
                if difference != raw * 4:
                    if table['signed'] != {True}:
                        raise ValueError('contradictory narrow jump-table extension at ' + hex(interval.address + position))
                    if table['proven_dispatches'] != table['dispatches']:
                        raise ValueError('unproved table provenance for signed narrow repair at ' + hex(interval.address + position))
                    current = dict(table, interval=interval)
                    fixed = self._signed_halfword_target(module, current, position, expression, pending)
                    if fixed is None:
                        raise ValueError('unproved signed narrow jump-table target at ' + hex(interval.address + position))
                    edits.append((interval, position, fixed))
                    for dispatch in table['dispatches']:
                        edges.add((dispatch, fixed.symbol1.referent))
                    expression = fixed
                for signed in table['signed']:
                    records.append((interval, position, width, expression.symbol1, expression.symbol2, signed))
        # No field or CFG changes until every retained table has been checked.
        for symbol in pending.values():
            module.symbols.add(symbol)
            if 'elfSymbolInfo' in module.aux_data:
                module.aux_data['elfSymbolInfo'].data[symbol] = (0, 'NOTYPE', 'LOCAL', 'DEFAULT', 1)
        for interval, position, expression in edits:
            interval.symbolic_expressions[position] = expression
        for dispatch, target in edges:
            module.ir.cfg.add(gtirb.Edge(dispatch, target, gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)))
        if records:
            add_narrow_table_audit(module, records)
            print('[teapot] repaired {} retained signed narrow fields; auditing {} fields at final link'.format(
                len(edits), len(records)), flush=True)

    def end_module(self, module, functions):
        if module.isa != gtirb.Module.ISA.ARM64:
            return
        # Failed proofs only exclude widening. Retry the read-only planning
        # phase so no edits/symbols from an excluded table can leak through.
        # Shared or unknown consumers are still checked before any resize.
        snapshots = self.islands.snapshot(module,self) if self.islands is not None else ()
        excluded = set(self.islands.waivers) if self.islands is not None else set()
        self._narrow_tables = {}
        while True:
            try:
                retained = self._widen(module, functions, excluded, snapshots)
                break
            except _LeaveNarrow as proof:
                assert proof.consumers - excluded
                excluded.update(proof.consumers)
                print('[teapot] leaving narrow jump table unchanged: ' + proof.reason, flush=True)

        if self.islands is None:
            self._repair_narrow_tables(module, retained)
        else:
            self.islands.prepare(module, snapshots, self)

    @staticmethod
    def _halfword_fragments(table, position, owner, encodings, alignments, types):
        interval = table['interval']
        middle = position + 1
        starts = list(interval.byte_blocks_at(interval.address + middle))
        if owner.offset + owner.size != middle and not starts:
            return None

        # A guarded recovery can find raw switch entries that DDisasm split
        # into adjacent string blocks. Discard only an anonymous formatting
        # boundary wholly inside the recovered bytes. A label, layout fact,
        # other interpretation, or field outside the table must survive.
        if len(starts) == 1:
            right, = starts
            if (isinstance(right, gtirb.DataBlock) and right.size
                    and owner.offset + owner.size == right.offset
                    and table['start'] <= owner.offset and right.offset + right.size <= table['end']
                    and gtirb.Section.Flag.Writable not in interval.section.flags
                    and not table['private_assumptions']
                    and all(encodings.get(b) in ('ascii', 'string') and b not in types
                            and alignments.get(b, 1) == 1 and not any(b.references)
                            for b in (owner, right))
                    and set(interval.byte_blocks_on(range(owner.address, right.address + right.size))) == {owner, right}
                    and all(p not in interval.symbolic_expressions
                            for p in range(owner.offset, right.offset + right.size))):
                return owner, right

        raise ValueError(f'A64_JUMP_TABLE_FIELD_BOUNDARY: field {interval.address + position:#x} '
                         f'contains block boundary {interval.address + middle:#x} '
                         f'in table {table["original_address"]:#x}')

    def _widen(self, module, functions, excluded, snapshots=()):
        tables = self._tables(module)
        decoder = GtirbInstructionDecoder(module.isa)
        arch = AArch64Architecture()

        @lru_cache(maxsize=1024)
        def decoded(block):
            # Rewriting may keep empty symbol markers; they have no lookup
            # instructions and Capstone 6 rejects an empty buffer.
            if block.size == 0:
                return ()
            return tuple(decoder.get_instructions(block))

        allowed_references = set()
        allowed_loads = set()
        pending_symbols = {}
        pending_returns = {}
        replacements = []
        table_roots = {}
        for block in module.code_blocks:
            instructions = decoded(block)
            for index, add in enumerate(instructions):
                if add.mnemonic != 'add':
                    continue
                add_word = int.from_bytes(add.bytes, 'little')
                loaded_register, code_register = (add_word >> 16) & 31, (add_word >> 5) & 31
                definitions = {}
                for pos in range(index - 1, max(-1, index - 13), -1):
                    candidate = instructions[pos]
                    for reg in candidate.regs_access()[1]:
                        number = aarch64_register_number(candidate.reg_name(reg))
                        if number in (loaded_register, code_register):
                            definitions.setdefault(number, (pos, candidate))
                    if len(definitions) == 2:
                        break
                if len(definitions) != 2:
                    continue
                load_index, load = definitions[loaded_register]
                base_index, base = definitions[code_register]
                if load.mnemonic not in ('ldrb', 'ldrh') or base.mnemonic != 'adr':
                    continue
                if any(i is not load and i is not base and
                       i.mnemonic not in ('nop', 'mov', 'movk', 'movn', 'movz', 'adrp', 'add')
                       for i in instructions[min(load_index, base_index):index]):
                    continue
                # Clang may schedule independent instructions before BR.
                # The same target definition must reach it on straight-line code.
                target_register = f'x{add_word & 31}'
                branch = None
                for candidate in instructions[index + 1:]:
                    if candidate.mnemonic == 'br':
                        branch = candidate
                        break
                    if (CONTROL_TRANSFERS.intersection(candidate.groups) or
                            candidate.mnemonic in AARCH64_PAC_BRANCHES or
                            any(r.name == target_register for r in arch.access_registers(arch.abi, candidate, 1))):
                        break
                if branch is None:
                    continue
                load_word, base_word, add_word, branch_word = [
                    int.from_bytes(i.bytes, 'little') for i in (load, base, add, branch)]
                if load.address in excluded:
                    continue
                try:
                    table_reg, loaded_reg, base_reg = (load_word >> 5) & 31, load_word & 31, base_word & 31
                    width = 1 if load.mnemonic == 'ldrb' else 2
                    extended = (add_word & 0xffe00000 == 0x8b200000 and
                                (add_word >> 10) & 7 == 2 and
                                (add_word >> 13) & 7 in ((0, 4) if width == 1 else (1, 5)))
                    # Clang uses zero-extended LDRB plus ADD Xm,LSL #2 instead
                    # of GCC's explicit UXTB/SXTB. Both need widening after growth.
                    shifted = (add_word & 0xffe0fc00 == 0x8b000800)
                    # Register-offset LDRB; 64-bit ADD; matching BR.
                    if (table_reg == 31 or base_reg == 31 or loaded_reg in (31, base_reg) or
                            load_word & 0xffe00c00 != (0x38600800 if width == 1 else 0x78600800) or
                            (width == 2 and not load_word & (1 << 12)) or
                            not (extended or shifted) or
                            (add_word >> 5) & 31 != base_reg or (add_word >> 16) & 31 != loaded_reg or
                            add_word & 31 == 31 or (branch_word >> 5) & 31 != add_word & 31):
                        raise ValueError('unsupported byte jump-table register/extension form at ' + hex(load.address))
                    if any(self._expression(i, block) is not None for i in (load, add, branch)):
                        raise ValueError('unexpected relocation on byte jump-table lookup')
                    base_expression = self._expression(base, block)
                    if (not isinstance(base_expression, gtirb.SymAddrConst) or base_expression.offset or
                            base_expression.attributes or
                            not isinstance(base_expression.symbol.referent, gtirb.CodeBlock) or
                            symbol_address(base_expression.symbol) is None):
                        raise ValueError('unproved code base for byte jump table at ' + hex(load.address))
                    signed = extended and bool((add_word >> 13) & 4)
                    # Record sign evidence even if the table base or its later
                    # lifetime is not strong enough to permit resizing. The
                    # expressions themselves identify the associated code base.
                    for candidate in tables.values():
                        if (candidate['width'] == width and
                                symbol_address(candidate['base']) == symbol_address(base_expression.symbol)):
                            key = (candidate['interval'], candidate['start'])
                            saved = self._narrow_tables.setdefault(key, dict(candidate, signed=set(), dispatches=set(),
                                                                           proven_dispatches=set()))
                            saved['signed'].add(signed)
                            saved['dispatches'].add(block)
                    reaching = self._reaching_address(module, block, load_index, table_reg, decoded, spills=allowed_loads)
                    if reaching is None:
                        raise ValueError('unproved table base for byte jump table at ' + hex(load.address))
                    address, references, roots = reaching
                    if (tables.get(address) is not None and tables[address]['width'] == width and
                            symbol_address(tables[address]['base']) == symbol_address(base_expression.symbol)):
                        self._narrow_tables[(tables[address]['interval'], tables[address]['start'])]['proven_dispatches'].add(block)
                    count = self._index_bound(block, load_index, load_word, decoded)
                    signed = extended and bool((add_word >> 13) & 4)
                    table = tables.get(address)
                    if table is not None and table['width'] != width:
                        raise ValueError('incompatible byte jump-table entry width')
                    if table is not None and symbol_address(table['base']) != symbol_address(base_expression.symbol):
                        raise ValueError('incompatible code bases for shared byte jump table')
                    if table is None or (count is not None and len(table['entries']) < count):
                        recovered = self._recover_table(module, block, address, base_expression.symbol,
                                                        count, signed, pending_symbols, width, pending_returns)
                        if table is not None:
                            recovered['consumers'] = table['consumers']
                            recovered['signed'] = table['signed']
                        table = tables[address] = recovered
                    # Size=32 bits and S=1 makes the index stride four bytes.
                    # Byte/halfword extension becomes word extension at scale #2.
                    new_load = (load_word & ~(3 << 30)) | (2 << 30) | (1 << 12)
                    new_add = ((add_word & ~(7 << 13)) | (((add_word >> 13) & 4 | 2) << 13)
                               if extended else (add_word & ~(63 << 10)) | (1 << 21) | (2 << 13) | (2 << 10))
                    for instruction, word in ((load, new_load), (add, new_add)):
                        position = block.offset + instruction.address - block.address
                        replacements.append((block.byte_interval, position, word.to_bytes(4, 'little')))
                    table['consumers'].append(load.address)
                    table['signed'].add(signed)
                    table.setdefault('dispatches', set()).add(block)
                    allowed_references.update(references)
                    allowed_loads.add((block, load_index, table_reg))
                    table_roots.setdefault(address, set()).update(roots)
                except ValueError as error:
                    if 'expression disagrees' in str(error) or 'incompatible code bases' in str(error):
                        raise
                    raise _LeaveNarrow([load.address], error) from error
        selected = [table for table in tables.values() if table['consumers']]
        retained = self._plan_narrow_audits(module, selected) if self.islands is None else None
        if not selected:
            module.aux_data.pop(POINTER_RETURNS, None)
            return retained
        for table in selected:
            address = table['interval'].address + table['start']
            try:
                table['original_address'] = address
                table['private_assumptions'] = self._validate_base_uses(
                    module, table_roots[address], allowed_loads, decoded)
            except ValueError as error:
                raise _LeaveNarrow(table['consumers'], error) from error
        selected.sort(key=lambda table: table['interval'].address + table['start'])
        for previous, table in zip(selected, selected[1:]):
            if previous['interval'].address + previous['end'] > table['interval'].address + table['start']:
                raise _LeaveNarrow(previous['consumers'] + table['consumers'], 'overlapping byte jump-table extents')
        # Never silently resize an array also accessed with an unrecognized
        # byte stride or via a separately stored pointer/interior address.
        for interval in module.byte_intervals:
            for position, expression in interval.symbolic_expressions.items():
                addresses = {self._address(expression)}
                addresses.update(symbol_address(symbol) for symbol in expression.symbols)
                for address in addresses - {None}:
                    for table in selected:
                        begin = table['interval'].address + table['start']
                        end = table['interval'].address + table['end']
                        if begin <= address < end and (interval, position) not in allowed_references:
                            raise _LeaveNarrow(table['consumers'], 'unrecognized reference to widened byte jump table at ' + hex(address))

        entries = []
        data_owners = set()
        fragment_joins = []
        repaired_edges = set()
        padding = []
        alignments = module.aux_data.get('alignment')
        alignments = alignments.data if alignments is not None else {}
        encodings = module.aux_data['encodings'].data if 'encodings' in module.aux_data else {}
        types = module.aux_data['types'].data if 'types' in module.aux_data else {}
        for table in selected:
            repaired_edges.update(table.get('recovered_edges', ()))
            interval = table['interval']
            for position, expression in table['entries']:
                owners = list(interval.byte_blocks_on(interval.address + position))
                if len(owners) != 1 or not isinstance(owners[0], gtirb.DataBlock):
                    raise _LeaveNarrow(table['consumers'], 'byte jump-table entry lacks unique data ownership')
                data_owners.add(owners[0])
                if table['width'] == 2:
                    fragments = self._halfword_fragments(table, position, owners[0], encodings, alignments, types)
                    if fragments is not None:
                        fragment_joins.append(fragments)
                        data_owners.update(fragments)
                difference = symbol_address(expression.symbol1) - symbol_address(expression.symbol2)
                if difference % 4 or not -(1 << 31) <= difference // 4 < (1 << 31):
                    raise ValueError('byte jump-table target is not a signed 32-bit instruction offset')
                value = difference // 4
                bits = table['width'] * 8
                if (int.from_bytes(interval.contents[position:position + table['width']], 'little') != value & ((1 << bits) - 1) or
                        any(not (-(1 << (bits - 1)) <= value < (1 << (bits - 1)) if signed else 0 <= value < (1 << bits))
                            for signed in table['signed'])):
                    repaired = self._signed_halfword_target(module, table, position, expression, pending_symbols)
                    if repaired is None:
                        raise ValueError('byte jump-table expression disagrees with its original lookup')
                    for dispatch in table['dispatches']:
                        repaired_edges.add((dispatch, repaired.symbol1.referent))
                    expression = repaired
                    value = (symbol_address(expression.symbol1) - symbol_address(expression.symbol2)) // 4
                entries.append((interval, position, expression, value, table['width']))

            # Scaled AArch64 LO12 loads require 2/4/8/16-byte alignment even
            # when the frontend did not annotate their data blocks. Keep the
            # suffix's original residue modulo 16, or a stronger explicit
            # interval/suffix alignment. Growing a narrow table without tail padding can
            # otherwise misalign every later constant in the same interval.
            requirements = [16, alignments.get(interval, 1)]
            requirements.extend(alignments.get(block, 1) for block in interval.blocks
                                if block.offset >= table['end'])
            if any(a < 1 or a & (a - 1) for a in requirements):
                raise _LeaveNarrow(table['consumers'], 'non-power-of-two data alignment at widened byte jump table')
            growth = (4 - table['width']) * len(table['entries'])
            pad = -growth % max(requirements)
            if pad:
                padding.append((interval, table['end'], pad))

        # An excluded lookup stays narrow. If its original island proof also
        # failed, prepare() would reject after all these edits. Report that
        # same refusal while the input is still intact.
        for lookup, original in sorted(snapshots, key=lambda row: row[0].load):
            if lookup.load in excluded and isinstance(original, str):
                raise ValueError(f'AArch64 narrow table refused at lookup {lookup.load:#x}: {original}')

        # Validate everything before changing any bytes. Code edits preserve
        # instruction count, register dependencies, CFG, and liveness offsets.
        for dispatch, target in repaired_edges:
            module.ir.cfg.add(gtirb.Edge(dispatch, target,
                gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)))
        if pending_returns or fragment_joins:
            with make_modify_cache(module, Function.build_functions(module)) as cache:
                # Work backwards so adjacent joins can share a fragment.
                for left, right in sorted(fragment_joins, key=lambda pair: pair[1].address, reverse=True):
                    boundary = right.address
                    join_blocks(cache, left, right)
                    print(f'[teapot] joined raw switch-table string fragments at {boundary:#x}', flush=True)
                for (owner, address), (anchor, dispatches) in pending_returns.items():
                    _, target, _ = split_block(cache, owner, address - owner.address)
                    pending_symbols[anchor].referent = target
                    for dispatch in dispatches:
                        module.ir.cfg.add(gtirb.Edge(dispatch, target,
                            gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)))
        for symbol in pending_symbols.values():
            module.symbols.add(symbol)
            if 'elfSymbolInfo' in module.aux_data:
                module.aux_data['elfSymbolInfo'].data[symbol] = (0, 'NOTYPE', 'LOCAL', 'DEFAULT', 1)
        if 'encodings' in module.aux_data:
            for owner in data_owners:
                module.aux_data['encodings'].data.pop(owner, None)
        for interval, position, content in replacements:
            interval.contents[position:position + 4] = content
        edits = entries + [(interval, position, None, pad, 0) for interval, position, pad in padding]
        for interval, position, expression, value, width in sorted(edits, key=lambda row: row[1], reverse=True):
            if expression is None:
                owned = any(b.offset < position < b.offset + b.size for b in interval.blocks)
                edit_byte_interval(interval, position, 0, bytes(value))
                if not owned:
                    gtirb.DataBlock(offset=position, size=value, byte_interval=interval)
                drop_pending_block_moves(interval)
                continue
            edit_byte_interval(interval, position, width, value.to_bytes(4, 'little', signed=True))
            drop_pending_block_moves(interval)
            interval.symbolic_expressions[position] = expression
            # edit_byte_interval can replace the AuxData's underlying map.
            module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(interval, position)] = 4
        for table in selected:
            if table['private_assumptions']:
                print('[teapot] WARNING: --assume-private-jump-tables widened table {:#x}: {}'.format(
                    table['original_address'], '; '.join(sorted(table['private_assumptions']))), flush=True)
        print('[teapot] widened {} AArch64 byte jump tables ({} entries)'.format(
            len(selected), len(entries)), flush=True)
        # These contracts describe the pre-normalization body. Do not emit
        # stale evidence after code/data mutation or normal/transient copying.
        module.aux_data.pop(POINTER_RETURNS, None)
        return retained
