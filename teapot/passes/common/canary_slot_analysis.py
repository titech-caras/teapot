from collections import deque

import gtirb
from capstone import CS_OP_REG
from capstone.x86 import X86_REG_FS

from teapot.arch.aarch64.operands import aarch64_base_register_writeback
from teapot.passes.common.return_slot_analysis import ReturnSlotSite, UnsupportedReturnSlot

STACK_GUARD_SYMBOL = "__stack_chk_guard"
_LOADS = {"x64": {"mov"}, "aarch64": {"ldr", "ldur"}, "riscv64": {"ld"}}
_STORES = {"x64": {"mov"}, "aarch64": {"str", "stur"}, "riscv64": {"sd"}}
# psABI callee-saved GPRs: GCC keeps __stack_chk_guard's address in one across calls.
_CALLEE_SAVED = {"x64": ("rbx", "rbp", "r12", "r13", "r14", "r15"),
                 "aarch64": tuple(f"x{n}" for n in range(19, 30)),
                 "riscv64": tuple(f"s{n}" for n in range(12))}

GUARD_ADDRESS, GUARD = "guard address", "guard"
POISONED = "poisoned"


class UnsupportedCanarySlot(UnsupportedReturnSlot):
    pass


class CanarySlotAnalysis:
    """Find the stack-protector canary store and the epilogue checks that reload it.

    Recognition is exact and needs no frame model, because each site names its
    slot in its own operand:
    - the guard value is x64 fs:[0x28], or on AArch64/RISC-V a load through the
      address taken from __stack_chk_guard's GOT slot (dynamic glibc; the
      static-binary forms without a GOT slot are not recognised);
    - the store writes a register holding the guard to an 8-byte sp/fp slot;
    - a check reads an sp/fp slot and combines it with the guard value
      (x64 sub/xor/cmp, AArch64 subs/cmp, RISC-V xor/bne).
    Register facts flow forward over the function's own edges (a must-analysis:
    a join keeps a fact all its reached predecessors agree on, and the union of
    the loads a reloaded value may come from); a call keeps only the psABI
    callee-saved registers' facts. RISC-V lifts split AUIPC pairs into blocks
    of their own, GCC merges epilogue tails and keeps the guard's address in a
    callee-saved register across calls.
    The slot is poisoned after the store, cleared right before each check
    reload and poisoned again right after it, since code can be scheduled
    after the reload (GCC RV64). Each path from a reload is then cleared before
    the first instruction that writes the slot's base register, a call or the
    exit, so the reload's own base and displacement still name the slot; a
    call without a fallthrough (__stack_chk_fail) needs no clear.
    A function is instrumented only if no path from its entry leaves it, by
    return or by a transfer out of its blocks, with the slot still poisoned,
    and every such clear runs only where the slot is poisoned again.
    The final clear reads the base after the code's own last read of it, where
    the lift's liveness can call it dead (x64 rbp before `pop rbp`, behind the
    callee-saved pops), so `live_bases` names, per (block, instruction index),
    the base each re-poisoned slot needs intact there: the pass keeps it live
    so that no later patch allocates it as a scratch register.
    """

    def __init__(self, arch, decoder):
        self.arch = arch
        self.abi = arch.abi
        self.decoder = decoder
        names = ("rsp", "rbp") if arch.name == "x64" else None
        self.frame_bases = ({self.abi.get_register(name) for name in names} if names else
                            set(arch.saved_return_registers()[:2]))
        self.callee_saved = {arch.register_from_name(self.abi, name) for name in _CALLEE_SAVED[arch.name]}

    def analyze(self, function):
        self.live_bases = {}
        blocks = set(function.get_all_blocks())
        entries = set(function.get_entry_blocks())
        instructions = {block: tuple(self.decoder.get_instructions(block)) for block in blocks}
        successors = {block: {edge.target for edge in block.outgoing_edges
                              if edge.target in blocks and self._intraprocedural(edge)} for block in blocks}
        # Fixed point first, then one recording scan with the final states.
        out, queue = {}, deque(entries)
        while queue:
            block = queue.popleft()
            state = self._scan(block, instructions, self._join(block, entries, out, instructions), None, None)
            if out.get(block) != state:
                out[block] = state
                queue.extend(successors[block])
        stores, checks = {}, {}
        for block in out:
            self._scan(block, instructions, self._join(block, entries, out, instructions), stores, checks)
        if not stores:
            return ()
        if len(entries) != 1:
            raise UnsupportedCanarySlot("multiple function entries")
        clears = self._prove_exits_unpoisoned(next(iter(entries)), blocks, instructions, stores, checks)
        # At one boundary the patches run in this order: a re-poison before the
        # next reload's clear, and before a clear placed right after its reload.
        sites = [ReturnSlotSite(block, index + 1, base, displacement, True)
                 for found in (stores, checks) for block, at in found.items()
                 for index, (base, displacement) in at.items()]
        sites += [ReturnSlotSite(block, index, base, displacement, False)
                  for block, at in checks.items() for index, (base, displacement) in at.items()]
        sites += [ReturnSlotSite(block, index, base, displacement, False)
                  for (block, index), (base, displacement) in clears.items()]
        return tuple(sites)

    def _join(self, block, entries, out, instructions):
        """Facts at the block's start. Only the function's own reached predecessors
        count: a checkpoint trampoline re-enters with the registers of its branch."""
        if block in entries:
            return {}
        states = [{register: fact for register, fact in out[edge.source].items() if register in self.callee_saved}
                  if instructions[edge.source] and self.abi.is_call_instruction(instructions[edge.source][-1])
                  else out[edge.source] for edge in block.incoming_edges
                  if edge.source in out and self._intraprocedural(edge)]
        if not states:
            return {}
        joined = dict(states[0])
        for state in states[1:]:
            for register, fact in list(joined.items()):
                other = state.get(register)
                if other == fact:
                    continue
                if isinstance(fact, tuple) and isinstance(other, tuple):
                    joined[register] = ("slot", fact[1] | other[1])
                else:
                    del joined[register]
        return joined

    @staticmethod
    def _intraprocedural(edge):
        """Not a call, nor a return (a recursive function's own return sites get Return edges)."""
        return edge.label is None or edge.label.type not in (gtirb.Edge.Type.Call, gtirb.Edge.Type.Return)

    def _scan(self, block, instructions, state, stores, checks):
        """The facts after the block; records stores and checks unless they are None."""
        recording = stores is not None
        loads, store_mnemonics = _LOADS[self.arch.name], _STORES[self.arch.name]
        for index, inst in enumerate(instructions[block]):
            mem = self.arch.memory_operand(inst)
            reads = self.arch.access_registers(self.abi, inst, 0)
            writes = self.arch.access_registers(self.abi, inst, 1)
            slot = self._frame_slot(inst, mem)
            guard_operand = self._guard_operand(inst, mem, state)
            value = self._value_register(inst, mem)
            mnemonic = inst.mnemonic.lower()
            defined = None
            if value is not None and mnemonic in loads and self.arch.mem_operand_is_read(inst, mem):
                defined = (GUARD if guard_operand else
                           ("slot", frozenset({(block, index, slot)})) if slot is not None else
                           GUARD_ADDRESS if self._guard_address_load(block, inst) else None)
            elif value is not None and mnemonic in store_mnemonics and self.arch.mem_operand_is_write(inst, mem):
                if recording and slot is not None and state.get(value) == GUARD:
                    stores.setdefault(block, {})[index] = slot
            elif mem is None or not self.arch.mem_operand_is_write(inst, mem):
                facts = [state.get(register) for register in reads]
                slot_reads = [site for fact in facts if isinstance(fact, tuple) for site in fact[1]]
                if slot is not None and self.arch.mem_operand_is_read(inst, mem):
                    slot_reads.append((block, index, slot))  # x64 cmp rax, [rsp+X]
                if recording and (guard_operand or GUARD in facts) and slot_reads:
                    for site_block, site, slot_read in slot_reads:
                        checks.setdefault(site_block, {})[site] = slot_read
            for register in writes:
                state.pop(register, None)
            if defined is not None:
                state[value] = defined
        return state

    def _value_register(self, inst, mem):
        """The one register operand of a plain two-operand load or store."""
        if mem is None or len(inst.operands) != 2:
            return None
        registers = [op for op in inst.operands if op.type == CS_OP_REG]
        if len(registers) != 1:
            return None
        return self.arch.register_from_name(self.abi, inst.reg_name(registers[0].reg))

    def _frame_slot(self, inst, mem):
        """(base, displacement) of an 8-byte, 8-aligned sp/fp slot, else None."""
        if mem is None or self.arch.mem_operand_size(inst, mem) != 8 or getattr(mem.mem, "index", 0):
            return None
        if self.arch.name == "x64" and mem.mem.segment:
            return None
        if self.arch.name == "aarch64" and aarch64_base_register_writeback(inst):
            return None
        if not mem.mem.base:
            return None
        base = self.arch.register_from_name(self.abi, inst.reg_name(mem.mem.base))
        if base not in self.frame_bases or mem.mem.disp % 8:
            return None
        return base, mem.mem.disp

    def _guard_operand(self, inst, mem, state):
        """Whether the memory operand reads the guard value itself."""
        if mem is None or self.arch.mem_operand_size(inst, mem) != 8 or getattr(mem.mem, "index", 0):
            return False
        if self.arch.name == "x64":
            return mem.mem.segment == X86_REG_FS and not mem.mem.base and mem.mem.disp == 0x28
        if not mem.mem.base or mem.mem.disp or (self.arch.name == "aarch64" and aarch64_base_register_writeback(inst)):
            return False
        return state.get(self.arch.register_from_name(self.abi, inst.reg_name(mem.mem.base))) == GUARD_ADDRESS

    def _guard_address_load(self, block, inst):
        """A load of __stack_chk_guard's address from its GOT slot (AArch64 :got_lo12:, RISC-V %pcrel_lo of a
        %got_pcrel_hi anchor). The slot may be named by the guard or by a .got data label holding it."""
        if self.arch.name == "x64":
            return False
        offset = block.offset + inst.address - block.address
        for position in range(offset, offset + inst.size):
            expression = block.byte_interval.symbolic_expressions.get(position)
            if isinstance(expression, gtirb.SymAddrConst) and self._names_guard_got(expression):
                return True
        return False

    @staticmethod
    def _names_guard_got(expression, depth=0):
        attributes = expression.attributes
        symbol = expression.symbol
        got = gtirb.SymbolicExpression.Attribute.GOT in attributes
        if got and symbol.name == STACK_GUARD_SYMBOL:
            return True
        referent = symbol.referent
        if depth or referent is None or referent.byte_interval is None:
            return False
        inner = referent.byte_interval.symbolic_expressions.get(referent.offset)
        if not isinstance(inner, gtirb.SymAddrConst):
            return False
        if isinstance(referent, gtirb.DataBlock):
            # A .got data label: its contents name the guard.
            return got and inner.symbol.name == STACK_GUARD_SYMBOL
        # A RISC-V %pcrel_lo names the AUIPC anchor that carries %got_pcrel_hi.
        return (gtirb.SymbolicExpression.Attribute.LO in attributes and
                CanarySlotAnalysis._names_guard_got(inner, depth + 1))

    def _prove_exits_unpoisoned(self, entry, blocks, instructions, stores, checks):
        successors, exits = {}, set()
        for block in blocks:
            following, to_callee = set(), False
            for edge in block.outgoing_edges:
                if edge.label is not None and edge.label.type == gtirb.Edge.Type.Call:
                    to_callee = True
                elif (edge.label is not None and edge.label.type == gtirb.Edge.Type.Return) or edge.target not in blocks:
                    exits.add(block)
                else:
                    following.add(edge.target)
            successors[block] = following
            # A call without a fallthrough does not return (as in ReturnSlotAnalysis).
            if not following and not to_callee:
                exits.add(block)
        # States: None (clear), POISONED (from the store), or the (base, displacement)
        # of a reload after which the slot is poisoned again and the base is unchanged.
        clears, states_in = {}, {entry: frozenset({None})}
        queue = deque([entry])
        while queue:
            block = queue.popleft()
            states, decoded = states_in[block], instructions[block]
            block_stores, block_checks = stores.get(block, {}), checks.get(block, {})
            for index, inst in enumerate(decoded):
                for state in states:
                    if isinstance(state, tuple):
                        self.live_bases.setdefault((block, index), set()).add(state[0])
                writes = self.arch.access_registers(self.abi, inst, 1)
                last = index == len(decoded) - 1
                call = self.abi.is_call_instruction(inst)
                if not (call and last and not successors[block] and block not in exits):  # not a no-return call
                    cleared = call or (last and block in exits and self.arch.is_control_transfer_instruction(inst))
                    states = self._clear(block, index, states, clears, lambda slot: cleared or slot[0] in writes)
                if index in block_checks:
                    if block_checks[index][0] in writes:
                        raise UnsupportedCanarySlot("a canary check reload writes its own base register")
                    states = frozenset({block_checks[index]})
                if index in block_stores:
                    states = frozenset({POISONED})
            if block in exits:
                if not decoded or not self.arch.is_control_transfer_instruction(decoded[-1]):
                    states = self._clear(block, len(decoded), states, clears, lambda slot: True)
                if states != {None}:
                    raise UnsupportedCanarySlot("a function exit can follow the canary store without a recognised check")
            for target in successors[block]:
                merged = states_in.get(target, frozenset()) | states
                if merged != states_in.get(target):
                    states_in[target] = merged
                    queue.append(target)
        return clears

    @staticmethod
    def _clear(block, index, states, clears, needed):
        """Clear before the instruction where a re-poisoned slot needs it. The clear names
        the slot by its reload's base, so every state that reaches it must be that one."""
        slots = {state for state in states if isinstance(state, tuple) and needed(state)}
        if not slots:
            return states
        if len(states) != 1:
            raise UnsupportedCanarySlot("a canary clear point is reachable with the slot not poisoned again")
        clears[block, index] = next(iter(slots))
        return frozenset({None})
