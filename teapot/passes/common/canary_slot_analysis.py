from collections import deque

import gtirb
from capstone import CS_OP_IMM, CS_OP_REG
from capstone.x86 import X86_REG_FS

from teapot.arch.aarch64.operands import aarch64_base_register_writeback
from teapot.passes.common.return_slot_analysis import ReturnSlotSite, UnsupportedReturnSlot
from teapot.passes.preprocessing.dift_ext_call_pass import external_callee_name

STACK_GUARD_SYMBOL = "__stack_chk_guard"
_LOADS = {"x64": {"mov"}, "aarch64": {"ldr", "ldur"}, "riscv64": {"ld"}}
_STORES = {"x64": {"mov"}, "aarch64": {"str", "stur"}, "riscv64": {"sd"}}
# psABI callee-saved GPRs: GCC keeps __stack_chk_guard's address in one across calls.
_CALLEE_SAVED = {"x64": ("rbx", "rbp", "r12", "r13", "r14", "r15"),
                 "aarch64": tuple(f"x{n}" for n in range(19, 30)),
                 "riscv64": tuple(f"s{n}" for n in range(12))}

GUARD_ADDRESS, GUARD = "guard address", "guard"
POISONED = "poisoned"
# Register facts besides GUARD_ADDRESS, GUARD and ("slot", reloads): ("frame", base, c) for a register
# holding sp/fp + c, computed from the base by constant arithmetic in this function; ("const", c).
# A state key ("spill", base, displacement) records an 8-byte frame slot holding GUARD_ADDRESS.
FRAME, CONST, SPILL = "frame", "const", "spill"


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
    Three compiler forms are tracked exactly as well:
    - register copies (`mov`, RISC-V `mv`) carry a register's fact, as GCC
      copies the guard's address before the epilogue load;
    - a frame slot beyond the load/store displacement range is reached through
      a register computed from sp/fp by constant arithmetic (AArch64
      `add xN, sp, #K, lsl #12`, RISC-V `lui`/`addi` + `add ..., sp`); such a
      register's access names the slot by sp/fp and the summed displacement,
      until that base is written. Accesses through sp/fp themselves keep their
      own name;
    - Clang RV64 spills the guard's address to an 8-byte frame slot and reloads
      it for the check: a reload of a slot that every path filled with the
      guard's address (and no store has overwritten since) holds that address.
      A call keeps these slot facts: a callee does not write its caller's
      spill slots.
    The slot is poisoned after the store, cleared right before each check
    reload and poisoned again right after it, since code can be scheduled
    after the reload (GCC RV64). Each path from a reload is then cleared before
    the first instruction that writes the slot's base register, a call or the
    exit, so the reload's own base and displacement still name the slot; a
    call without a fallthrough (__stack_chk_fail) needs no clear. Only
    _Unwind_Resume does: clean-up code calls it to go on with a C++ exception,
    and the program continues in a caller. ASan has cleared the stack when the
    exception was thrown, but the clean-up code has poisoned the slot again.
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
        self.stack_pointer = self.abi.get_register("rsp" if arch.name == "x64" else "sp")

    def analyze(self, function):
        self.live_bases = {}
        blocks = set(function.get_all_blocks())
        entries = set(function.get_entry_blocks())
        instructions = {block: tuple(self.decoder.get_instructions(block)) for block in blocks}
        # sp always, and fp where this function sets it from sp alone, stand for themselves in address
        # arithmetic and never carry arithmetic facts. GCC without a frame pointer uses s0 as an
        # ordinary register (RV64 `lui s0, 1; addi a4, s0, 1016`): there it is tracked as one. The
        # choice is per function, so the facts at a point never depend on which paths have joined.
        self.address_bases = {self.stack_pointer} | {
            register for register in self.frame_bases - {self.stack_pointer}
            if any(register in self.arch.access_registers(self.abi, inst, 1) and
                   self.arch.access_registers(self.abi, inst, 0) == {self.stack_pointer} and
                   inst.mnemonic.lower() in ("add", "addi", "sub", "mov")
                   for block in blocks for inst in instructions[block])}
        successors = {block: {edge.target for edge in block.outgoing_edges
                              if edge.target in blocks and self._intraprocedural(edge)} for block in blocks}
        # Fixed point first, then one recording scan with the final states. The facts only shrink
        # as predecessors join, apart from a frame store whose address is known on some paths only
        # (it then forgets a spill slot there): a bound on the visits refuses such a function.
        out, queue = {}, deque(entries)
        visits = 0
        while queue:
            visits += 1
            if visits > 64 * len(blocks) + 1024:
                raise UnsupportedCanarySlot("the register facts do not converge")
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
        states = [{register: fact for register, fact in out[edge.source].items()
                   if register in self.callee_saved or isinstance(register, tuple)}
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
                if _is_slot_fact(fact) and _is_slot_fact(other):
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
            slot = self._frame_slot(inst, mem, state)
            guard_operand = self._guard_operand(inst, mem, state)
            value = self._value_register(inst, mem)
            mnemonic = inst.mnemonic.lower()
            defined = None
            derived = self._derived(inst, state) if mem is None else None
            spilled = None
            if value is not None and mnemonic in loads and self.arch.mem_operand_is_read(inst, mem):
                defined = (GUARD if guard_operand else
                           GUARD_ADDRESS if slot is not None and state.get((SPILL, *slot)) == GUARD_ADDRESS else
                           ("slot", frozenset({(block, index, slot)})) if slot is not None else
                           GUARD_ADDRESS if self._guard_address_load(block, inst) else None)
            elif value is not None and mnemonic in store_mnemonics and self.arch.mem_operand_is_write(inst, mem):
                if recording and slot is not None and state.get(value) == GUARD:
                    stores.setdefault(block, {})[index] = slot
                if slot is not None and state.get(value) == GUARD_ADDRESS:
                    spilled = (SPILL, *slot)
            elif mem is None or not self.arch.mem_operand_is_write(inst, mem):
                facts = [state.get(register) for register in reads]
                slot_reads = [site for fact in facts if _is_slot_fact(fact) for site in fact[1]]
                if slot is not None and self.arch.mem_operand_is_read(inst, mem):
                    slot_reads.append((block, index, slot))  # x64 cmp rax, [rsp+X]
                if recording and (guard_operand or GUARD in facts) and slot_reads:
                    for site_block, site, slot_read in slot_reads:
                        checks.setdefault(site_block, {})[site] = slot_read
            if mem is not None and self.arch.mem_operand_is_write(inst, mem):
                self._forget_spills(inst, mem, state)
            for register in writes:
                state.pop(register, None)
            if writes:
                # A fact naming a written base (sp/fp + c, or a slot of that base) no longer holds.
                for key, fact in list(state.items()):
                    if ((isinstance(key, tuple) and key[1] in writes) or
                            (isinstance(fact, tuple) and fact[0] == FRAME and fact[1] in writes)):
                        del state[key]
            if defined is not None:
                state[value] = defined
            elif derived is not None and derived[1] is not None:
                state[derived[0]] = derived[1]
            if spilled is not None:
                state[spilled] = GUARD_ADDRESS
        return state

    def _register(self, inst, operand):
        return self.arch.register_from_name(self.abi, inst.reg_name(operand.reg))

    def _source_fact(self, register, state):
        """A source register's address fact: an address base stands for itself (base + 0)."""
        if register in self.address_bases:
            return (FRAME, register, 0)
        return state.get(register)

    @staticmethod
    def _add(fact, constant):
        if isinstance(fact, tuple) and fact[0] in (FRAME, CONST):
            return (*fact[:-1], fact[-1] + constant)
        return None

    @staticmethod
    def _sum(first, second):
        if not (isinstance(first, tuple) and isinstance(second, tuple)):
            return None
        if first[0] == CONST and second[0] in (FRAME, CONST):
            return (*second[:-1], second[-1] + first[1])
        if second[0] == CONST and first[0] == FRAME:
            return (FRAME, first[1], first[2] + second[1])
        return None

    def _derived(self, inst, state):
        """(destination, fact) for a register copy or constant address arithmetic, else None.
        A copy carries any fact; arithmetic yields frame and constant facts only."""
        operands = inst.operands
        mnemonic = inst.mnemonic.lower()
        if not operands or operands[0].type != CS_OP_REG:
            return None
        dst = self._register(inst, operands[0])
        if dst is None or dst in self.address_bases:
            return None
        registers = [op for op in operands[1:] if op.type == CS_OP_REG]
        immediates = [op.imm for op in operands[1:] if op.type == CS_OP_IMM]
        if self.arch.name == "riscv64":
            if mnemonic == "lui" and len(operands) == 2 and immediates:
                return dst, (CONST, _sext32(immediates[0] << 12))
            if mnemonic in ("addi", "addiw") and len(operands) == 3 and len(registers) == 1 and immediates:
                src = self._register(inst, registers[0])
                fact = (CONST, 0) if src is None else self._source_fact(src, state)
                if mnemonic == "addiw":
                    return dst, ((CONST, _sext32(fact[1] + immediates[0]))
                                 if isinstance(fact, tuple) and fact[0] == CONST else None)
                if immediates[0] == 0 and src is not None and fact is not None:
                    return dst, fact  # mv
                return dst, self._add(fact, immediates[0])
            if mnemonic == "add" and len(operands) == 3 and len(registers) == 2:
                first, second = (self._register(inst, op) for op in registers)
                return dst, self._sum(self._source_fact(first, state) if first is not None else (CONST, 0),
                                      self._source_fact(second, state) if second is not None else (CONST, 0))
            return dst, None
        if self.arch.name == "aarch64":
            word = int.from_bytes(inst.bytes, "little")
            if word & 0xff800000 in (0x91000000, 0xd1000000):  # ADD/SUB Xd|SP, Xn|SP, #imm{, lsl #12}
                src = self._register(inst, registers[0]) if registers else None
                if src is None:
                    return dst, None
                constant = ((word >> 10) & 0xfff) << (12 if word & (1 << 22) else 0)
                return dst, self._add(self._source_fact(src, state),
                                      -constant if word & 0x40000000 else constant)
            if word & 0xff800000 == 0xd2800000:  # MOVZ Xd, #imm16{, lsl #hw}
                return dst, (CONST, ((word >> 5) & 0xffff) << (16 * ((word >> 21) & 3)))
            if word & 0xffe0fc00 == 0x8b000000 and len(registers) == 2:  # ADD Xd, Xn, Xm
                first, second = (self._register(inst, op) for op in registers)
                if first is None or second is None:
                    return dst, None
                return dst, self._sum(self._source_fact(first, state), self._source_fact(second, state))
            if word & 0xffe0ffe0 == 0xaa0003e0 and len(registers) == 1:  # MOV Xd, Xm (ORR Xd, XZR, Xm)
                src = self._register(inst, registers[0])
                return dst, (state.get(src) if src is not None else None)
            return dst, None
        if (self.arch.name == "x64" and mnemonic == "mov" and len(operands) == 2 and len(registers) == 1 and
                inst.reg_name(operands[0].reg).startswith("r") and inst.reg_name(registers[0].reg).startswith("r")):
            src = self._register(inst, registers[0])
            return dst, (state.get(src) if src is not None else None)
        return dst, None

    def _forget_spills(self, inst, mem, state):
        """A store into the frame drops the spill facts of the slots it overlaps (of unknown size: of
        any slot within 32 bytes). Stores through other pointers do not reach spill slots."""
        address = self._frame_address(inst, mem, state)
        if address is None:
            return
        base, displacement = address
        size = self.arch.mem_operand_size(inst, mem) or 32
        low = displacement - (32 if size == 32 else 0)
        for key in [key for key in state if isinstance(key, tuple) and key[0] == SPILL and key[1] == base
                    and key[2] < displacement + size and low < key[2] + 8]:
            del state[key]

    def _value_register(self, inst, mem):
        """The one register operand of a plain two-operand load or store."""
        if mem is None or len(inst.operands) != 2:
            return None
        registers = [op for op in inst.operands if op.type == CS_OP_REG]
        if len(registers) != 1:
            return None
        return self.arch.register_from_name(self.abi, inst.reg_name(registers[0].reg))

    def _frame_address(self, inst, mem, state):
        """(base, displacement) of a memory operand addressed from sp/fp, directly or through a
        register holding sp/fp + c (then named by that base and c + displacement), else None."""
        if mem is None or getattr(mem.mem, "index", 0) or not mem.mem.base:
            return None
        if self.arch.name == "x64" and mem.mem.segment:
            return None
        if self.arch.name == "aarch64" and aarch64_base_register_writeback(inst):
            return None
        base = self.arch.register_from_name(self.abi, inst.reg_name(mem.mem.base))
        if base in self.frame_bases:
            return base, mem.mem.disp
        fact = state.get(base)
        if isinstance(fact, tuple) and fact[0] == FRAME:
            return fact[1], fact[2] + mem.mem.disp
        return None

    def _frame_slot(self, inst, mem, state):
        """(base, displacement) of an 8-byte, 8-aligned sp/fp slot, else None."""
        if mem is None or self.arch.mem_operand_size(inst, mem) != 8:
            return None
        address = self._frame_address(inst, mem, state)
        if address is None or address[1] % 8:
            return None
        return address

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
        if depth or not isinstance(referent, gtirb.ByteBlock) or referent.byte_interval is None:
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
        successors, exits, resumes = {}, set(), set()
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
            if not following and to_callee and external_callee_name(
                    block, block.section, self.decoder) == "_Unwind_Resume":
                resumes.add(block)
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
                # not a no-return call
                if not (call and last and not successors[block] and block not in exits) or block in resumes:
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


def _is_slot_fact(fact):
    return isinstance(fact, tuple) and fact[0] == "slot"


def _sext32(value):
    value &= 0xffffffff
    return value - (1 << 32) if value & 0x80000000 else value
