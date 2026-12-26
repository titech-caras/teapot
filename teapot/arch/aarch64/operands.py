from typing import Optional

import gtirb
from capstone import CS_AC_READ, CS_AC_WRITE, CS_OP_IMM, CS_OP_MEM, CS_OP_REG, CsInsn

from capstone.aarch64 import AARCH64_EXT_SXTW, AARCH64_EXT_UXTW, AARCH64_SFT_LSL

from teapot.utils.registers import get_register
from teapot.utils.symbol_references import reference_expression
from teapot.datacls.stack_access import StackAccess


# Assembler spellings of general-purpose registers. Capstone itself prints x29, x30, x16, x17 and sp,
# but register names also come from Teapot's own operand strings.
_AARCH64_REGISTER_ALIASES = {"fp": "x29", "lr": "x30", "ip0": "x16", "ip1": "x17", "wsp": "sp"}


def aarch64_register_alias(name: str) -> str:
    """The lowercase name with fp, lr, ip0, ip1 and wsp resolved; w registers stay w registers."""
    name = name.lower()
    return _AARCH64_REGISTER_ALIASES.get(name, name)


def aarch64_x_register_name(name: str) -> str:
    """The 64-bit name of a general-purpose register: aliases resolve, wN becomes xN and wzr xzr."""
    name = aarch64_register_alias(name)
    if name.startswith("w") and name[1:].isdigit():
        return "x" + name[1:]
    return "xzr" if name == "wzr" else name


def aarch64_register_number(name) -> Optional[int]:
    """0-30 for x0-x30, their w views and their aliases; None for sp, the zero register and anything else."""
    if name is None:
        return None
    name = aarch64_x_register_name(name)
    if name.startswith("x") and name[1:].isdigit() and int(name[1:]) <= 30:
        return int(name[1:])
    return None

def _vector_arrangement(vas):
    """(lanes, element bytes) of a vector arrangement, or None.

    Capstone 6 encodes it as ``(lane count << 8) | element bits``; a single indexed element such as
    ``v1.s[1]`` has no lane count and counts as one lane."""
    element_bits = vas & 0xff
    if element_bits not in (8, 16, 32, 64, 128):
        return None
    return (vas >> 8) or 1, element_bits // 8


_ATOMIC_FETCH_MNEMONIC_PREFIXES = (
    "ldadd", "ldclr", "ldeor", "ldset",
    "ldsmax", "ldsmin", "ldumax", "ldumin",
)
_ATOMIC_STORE_ALIAS_MNEMONIC_PREFIXES = (
    "stadd", "stclr", "steor", "stset",
    "stsmax", "stsmin", "stumax", "stumin",
)
_ATOMIC_RMW_MNEMONIC_PREFIXES = (
    *_ATOMIC_FETCH_MNEMONIC_PREFIXES,
    *_ATOMIC_STORE_ALIAS_MNEMONIC_PREFIXES,
    "swp", "cas",
)


def aarch64_is_simd_structure_mnemonic(mnemonic: str) -> bool:
    """``ld1`` to ``ld4``, ``ld1r`` to ``ld4r`` and ``st1`` to ``st4``."""
    return mnemonic.lower().startswith(("ld1", "ld2", "ld3", "ld4", "st1", "st2", "st3", "st4"))


def aarch64_base_register_writeback(inst) -> bool:
    """Whether a pre- or post-indexed access updates its memory operand's base register.

    Capstone 6 also sets ``writeback`` for tied operands (``movk``, ``fmla``, ``cas``, lane loads), so
    the flag alone is not enough: the access must be post-indexed, pre-indexed (``[...]!``) or followed
    by a register increment (``ld1 {v0.16b}, [x0], x2``)."""
    if not getattr(inst, "writeback", False):
        return False
    if getattr(inst, "post_index", False) or inst.op_str.rstrip().endswith("!"):
        return True
    operands = inst.operands
    memory = next((index for index, op in enumerate(operands) if op.type == CS_OP_MEM), None)
    return memory is not None and memory + 1 < len(operands)


def aarch64_is_literal_operand(operand) -> bool:
    """A PC-relative literal (``ldr x0, <label>``): Capstone reports a MEM operand with no base or
    index register and the target address as its displacement."""
    return operand.type == CS_OP_MEM and not operand.mem.base and not operand.mem.index


def aarch64_data_memory_operands(inst):
    """Memory operands that address data through registers, i.e. excluding literal pools."""
    return [op for op in inst.operands if op.type == CS_OP_MEM and not aarch64_is_literal_operand(op)]


def aarch64_access_displacement(inst, mem_operand) -> int:
    """Displacement of the address a memory operand accesses.

    A post-indexed access reads or writes the unmodified base; Capstone reports the increment as the
    MEM operand's displacement."""
    return 0 if getattr(inst, "post_index", False) else mem_operand.mem.disp


def aarch64_is_atomic_rmw_mnemonic(mnemonic: str) -> bool:
    """Return whether *mnemonic* performs an atomic read/modify/write."""
    return mnemonic.lower().startswith(_ATOMIC_RMW_MNEMONIC_PREFIXES)


def aarch64_atomic_written_operand_indices(mnemonic: str):
    """Return explicit register operands written by an atomic instruction."""
    mnemonic = mnemonic.lower()
    if mnemonic.startswith(_ATOMIC_FETCH_MNEMONIC_PREFIXES) or mnemonic.startswith("swp"):
        return (1,)
    if mnemonic.startswith("casp"):
        return (0, 1)
    if mnemonic.startswith("cas"):
        return (0,)
    return ()


def aarch64_atomic_read_operand_indices(mnemonic: str):
    """Return explicit register operands read by an atomic instruction."""
    mnemonic = mnemonic.lower()
    if mnemonic.startswith("casp"):
        return (0, 1, 2, 3)
    if mnemonic.startswith("cas"):
        return (0, 1)
    if aarch64_is_atomic_rmw_mnemonic(mnemonic):
        return (0,)
    return ()


class AArch64OperandMixin:
    @staticmethod
    def memory_operand(inst):
        # A literal load reads a constant from the code's literal pool; its address is fixed by the
        # layout, not computed from registers.
        return next(iter(aarch64_data_memory_operands(inst)), None)

    def saved_return_registers(self):
        return tuple(self.abi.get_register(name) for name in ("sp", "x29", "x30"))

    def stack_register_assignment(self, inst):
        operands = inst.operands
        mem = self.memory_operand(inst)
        if mem is not None and aarch64_base_register_writeback(inst):
            if operands[-1].type != CS_OP_MEM or mem.mem.index:
                # A register increment (`ld1 {v0.16b}, [x0], x2`).
                return None
            # The pre-index offset or the post-index increment.
            base = self.register_from_name(self.abi, inst.reg_name(mem.mem.base))
            return base, base, mem.mem.disp
        if len(operands) < 2 or any(op.type != CS_OP_REG for op in operands[:2]):
            return None
        if any(inst.reg_name(op.reg).startswith("w") for op in operands[:2]):
            return None
        dst, src = (self.register_from_name(self.abi, inst.reg_name(op.reg)) for op in operands[:2])
        if inst.mnemonic == "mov" and len(operands) == 2:
            return dst, src, 0
        if inst.mnemonic in {"add", "sub"} and len(operands) == 3 and operands[2].type == CS_OP_IMM:
            immediate = operands[2]
            if immediate.shift.type not in (0, AARCH64_SFT_LSL):
                return None
            delta = immediate.imm << immediate.shift.value
            return dst, src, delta if inst.mnemonic == "add" else -delta
        return None

    def stack_memory_access(self, inst):
        mem = self.memory_operand(inst)
        if mem is None:
            return None
        base = self.register_from_name(self.abi, inst.reg_name(mem.mem.base))
        displacement = None if mem.mem.index else aarch64_access_displacement(inst, mem)
        return_offset = None
        value_count = 2 if inst.mnemonic in {"ldp", "stp", "ldnp", "stnp"} else 1
        if inst.mnemonic in {"ldr", "str", "ldur", "stur", "ldp", "stp", "ldnp", "stnp"}:
            for index, operand in enumerate(inst.operands[:value_count]):
                if operand.type == CS_OP_REG and inst.reg_name(operand.reg) in {"lr", "x30"}:
                    return_offset = index * 8
        return StackAccess(base, displacement, self.mem_operand_size(inst, mem), return_offset)

    @staticmethod
    def aarch64_symbolic_disp(symexpr: Optional[gtirb.SymbolicExpression]) -> Optional[str]:
        # The operand's own symbols, by names the patch assembler resolves to
        # them alone (teapot/utils/symbol_references.py).
        symexpr = reference_expression(symexpr)
        if isinstance(symexpr, gtirb.SymAddrAddr):
            if symexpr.scale < 1:
                raise ValueError("AArch64 symbolic displacement scale must be positive")
            disp = f"({symexpr.symbol1.name}-{symexpr.symbol2.name})"
            if symexpr.scale != 1:
                disp = f"({disp}/{symexpr.scale})"
            if symexpr.offset:
                disp += f"{symexpr.offset:+d}"
            return disp
        if not isinstance(symexpr, gtirb.SymAddrConst):
            return None
        if gtirb.SymbolicExpression.Attribute.LO12 not in symexpr.attributes:
            return None
        if gtirb.SymbolicExpression.Attribute.TPREL in symexpr.attributes:
            # An Initial-Exec GOT slot (:gottprel_lo12:) has no ADD relocation.
            # Keep the encoded page offset; the slot's GOT page holds no tags.
            return None

        disp = f":lo12:{symexpr.symbol.name}"
        if symexpr.offset > 0:
            disp += f"+{symexpr.offset}"
        elif symexpr.offset < 0:
            disp += str(symexpr.offset)
        return disp

    @staticmethod
    def aarch64_reg_name(abi, name: str) -> str:
        name = aarch64_register_alias(name)
        if name in ("xzr", "wzr"):
            return "xzr"
        return get_register(abi, name).name

    @staticmethod
    def aarch64_structure_mem_operand_size(inst: CsInsn) -> int:
        mnemonic = inst.mnemonic.lower()
        if not aarch64_is_simd_structure_mnemonic(mnemonic):
            return 0

        replicate_load = mnemonic.startswith(("ld1r", "ld2r", "ld3r", "ld4r"))
        total_size = 0
        found_vector = False
        for operand in inst.operands:
            if operand.type != CS_OP_REG:
                continue
            # List members are q<n>/d<n> registers with Capstone's vector flag.
            if not getattr(operand, "is_vreg", False):
                continue

            arrangement = _vector_arrangement(getattr(operand, "vas", 0))
            if arrangement is None:
                return 0
            lanes, element_size = arrangement
            lane_access = getattr(operand, "vector_index", -1) >= 0
            total_size += element_size if replicate_load or lane_access else lanes * element_size
            found_vector = True

        return total_size if found_vector else 0

    @staticmethod
    def aarch64_mem_operand_size(inst: CsInsn) -> int:
        mnemonic = inst.mnemonic.lower()
        atomic_rmw = aarch64_is_atomic_rmw_mnemonic(mnemonic)
        if atomic_rmw and mnemonic.endswith("b"):
            return 1
        if atomic_rmw and mnemonic.endswith("h"):
            return 2
        if mnemonic.startswith((
                "ldrb", "strb", "ldurb", "sturb", "ldarb", "stlrb",
                "ldaxrb", "stlxrb", "ldxrb", "stxrb", "ldursb", "ldrsb",
                "stlurb", "ldapurb", "ldapursb", "stllrb", "ldlarb", "ldaprb")):
            return 1
        if mnemonic.startswith((
                "ldrh", "strh", "ldurh", "sturh", "ldarh", "stlrh",
                "ldaxrh", "stlxrh", "ldxrh", "stxrh", "ldursh", "ldrsh",
                "stlurh", "ldapurh", "ldapursh", "stllrh", "ldlarh", "ldaprh")):
            return 2
        if mnemonic.startswith(("ldrsw", "ldursw", "ldapursw")):
            return 4
        if mnemonic == "ldpsw":
            return 8

        structure_size = AArch64OperandMixin.aarch64_structure_mem_operand_size(inst)
        if structure_size:
            return structure_size

        reg_sizes = []
        # Exclusive stores put a status result before the transferred values.
        operands = inst.operands[1:] if mnemonic.startswith(
            ("stxr", "stlxr", "stxp", "stlxp")) else inst.operands
        for op in operands:
            if op.type != CS_OP_REG:
                continue
            name = inst.reg_name(op.reg).lower()
            if name == "wzr" or name.startswith(("w", "s")):
                reg_sizes.append(4)
            elif name in {"sp", "xzr"} or name.startswith(("x", "d")):
                reg_sizes.append(8)
            elif name.startswith("q"):
                reg_sizes.append(16)
            elif name.startswith("h"):
                reg_sizes.append(2)
            elif name.startswith("b"):
                reg_sizes.append(1)

        if mnemonic.startswith((
                "ldp", "stp", "ldnp", "stnp", "ldxp", "ldaxp",
                "stxp", "stlxp", "casp")) and len(reg_sizes) >= 2:
            return reg_sizes[0] + reg_sizes[1]
        if reg_sizes:
            return reg_sizes[0]
        return 8

    def mem_operand_address_snippet(self, abi, inst, addr_reg, tmp_reg, mem_operand,
                                    stack_adjustment: int = 0, **kwargs) -> str:
        unknown_kwargs = set(kwargs) - {"mem_symexpr", "saved_reg_offsets", "saved_reg_base", "sp_is_shadow_stack"}
        if unknown_kwargs:
            raise TypeError(f"Unexpected AArch64 memory operand arguments: {sorted(unknown_kwargs)}")

        base = mem_operand.mem.base
        index = mem_operand.mem.index
        disp = aarch64_access_displacement(inst, mem_operand)
        symbolic_disp = self.aarch64_symbolic_disp(kwargs.get("mem_symexpr"))
        asm = ""
        addr_reg = get_register(abi, addr_reg)
        tmp_reg = get_register(abi, tmp_reg)
        saved_reg_offsets = kwargs.get("saved_reg_offsets") or {}
        saved_reg_base = kwargs.get("saved_reg_base", "sp")
        sp_is_shadow_stack = kwargs.get("sp_is_shadow_stack", False)

        def original_reg_value(reg_id, destination_reg) -> str:
            destination_reg = get_register(abi, destination_reg)
            source_name = self.aarch64_reg_name(abi, inst.reg_name(reg_id))
            if source_name in saved_reg_offsets:
                offset = saved_reg_offsets[source_name]
                suffix = "" if offset == 0 else f", #{offset}"
                if saved_reg_base == "shadow_sp":
                    return (
                        f"mov {destination_reg}, sp\n"
                        f"{self.shadow_stack_adjust_reg('sub', destination_reg)}\n"
                        f"ldr {destination_reg}, [{destination_reg}{suffix}]\n"
                    )
                return f"ldr {destination_reg}, [{saved_reg_base}{suffix}]\n"
            return f"mov {destination_reg}, {source_name}\n"

        def load_original_reg(reg_id, destination_reg) -> str:
            raw_reg_name = inst.reg_name(reg_id)
            source_name = self.aarch64_reg_name(abi, raw_reg_name)
            destination_reg = get_register(abi, destination_reg)
            if source_name in saved_reg_offsets:
                offset = saved_reg_offsets[source_name]
                suffix = "" if offset == 0 else f", #{offset}"
                if saved_reg_base == "shadow_sp":
                    return (
                        f"mov {destination_reg}, sp\n"
                        f"{self.shadow_stack_adjust_reg('sub', destination_reg)}\n"
                        f"ldr {destination_reg}, [{destination_reg}{suffix}]\n"
                    )
                return f"ldr {destination_reg}, [{saved_reg_base}{suffix}]\n"
            if raw_reg_name.startswith("w"):
                return f"mov {destination_reg:32}, {raw_reg_name}\n"
            return f"mov {destination_reg}, {source_name}\n"

        def add_original_reg(reg_id) -> str:
            raw_reg_name = inst.reg_name(reg_id)
            asm = load_original_reg(reg_id, tmp_reg)

            extension = getattr(mem_operand, "ext", 0)
            if extension == AARCH64_EXT_UXTW:
                asm += f"mov {tmp_reg:32}, {tmp_reg:32}\n"
            elif extension == AARCH64_EXT_SXTW:
                asm += f"sxtw {tmp_reg}, {tmp_reg:32}\n"
            elif raw_reg_name.startswith("w"):
                asm += f"mov {tmp_reg:32}, {tmp_reg:32}\n"

            shift = getattr(mem_operand, "shift", None)
            if shift is not None and shift.type == AARCH64_SFT_LSL and shift.value:
                asm += f"lsl {tmp_reg}, {tmp_reg}, #{shift.value}\n"

            asm += f"add {addr_reg}, {addr_reg}, {tmp_reg}\n"
            return asm

        if base:
            base_name = inst.reg_name(base)
            asm += original_reg_value(base, addr_reg)
            if base_name in ("sp", "wsp") and sp_is_shadow_stack:
                asm += self.shadow_stack_adjust_reg("add", addr_reg) + "\n"
            if base_name in ("sp", "wsp") and stack_adjustment:
                asm += self.add_sub_constant_from_base("add", addr_reg, addr_reg, tmp_reg, stack_adjustment)
        else:
            asm += self.mov_u64(addr_reg, disp)
            disp = 0

        if index:
            asm += add_original_reg(index)
        if symbolic_disp is not None:
            asm += f"add {addr_reg}, {addr_reg}, {symbolic_disp}\n"
            disp = 0
        if disp > 0:
            asm += self.add_sub_constant_from_base("add", addr_reg, addr_reg, tmp_reg, disp)
        elif disp < 0:
            asm += self.add_sub_constant_from_base("sub", addr_reg, addr_reg, tmp_reg, -disp)
        return asm

    def operand_symbolic_expression(self, block: gtirb.CodeBlock, inst, operand,
                                    inst_offset: int = None):
        interval = block.byte_interval
        if interval is None:
            return None

        if inst_offset is None:
            symexpr_offset = inst.address - interval.address if interval.address else inst.address
        else:
            symexpr_offset = block.offset + inst_offset
        if operand.type == CS_OP_MEM:
            disp_offset = getattr(inst, "disp_offset", None)
            if disp_offset is not None:
                return interval.symbolic_expressions.get(symexpr_offset + disp_offset, None)
            return interval.symbolic_expressions.get(symexpr_offset, None)
        if operand.type == CS_OP_IMM:
            imm_offset = getattr(inst, "imm_offset", None)
            if imm_offset is not None:
                return interval.symbolic_expressions.get(symexpr_offset + imm_offset, None)
            return interval.symbolic_expressions.get(symexpr_offset, None)
        return None

    def mem_operand_address_register_names(self, inst, mem_operand):
        if mem_operand is None:
            return set()

        result = set()
        for reg_id in (mem_operand.mem.base, mem_operand.mem.index):
            if not reg_id:
                continue
            reg_name = aarch64_x_register_name(inst.reg_name(reg_id))
            if reg_name not in {"sp", "xzr"}:
                result.add(reg_name)
        return result

    def mem_operand_uses_dynamic_address(self, inst, mem_operand) -> bool:
        return bool(self.mem_operand_address_register_names(inst, mem_operand))

    @staticmethod
    def mem_operand_is_read(inst, operand) -> bool:
        mnemonic = inst.mnemonic.lower()
        if aarch64_is_atomic_rmw_mnemonic(mnemonic):
            return True
        if mnemonic.startswith("ld"):
            return True
        if mnemonic.startswith("st"):
            return False
        access = getattr(operand, "access", 0)
        if access & CS_AC_READ:
            return True
        if access:
            return False
        return mnemonic.startswith(("ldr", "ldp", "ldur", "ldar", "ldxr"))

    @staticmethod
    def mem_operand_is_write(inst, operand) -> bool:
        mnemonic = inst.mnemonic.lower()
        if aarch64_is_atomic_rmw_mnemonic(mnemonic):
            return True
        if mnemonic.startswith("st"):
            return True
        if mnemonic.startswith("ld"):
            return False
        access = getattr(operand, "access", 0)
        if access & CS_AC_WRITE:
            return True
        if access:
            return False
        return mnemonic.startswith(("str", "stp", "stur", "stlr", "stxr"))

    @classmethod
    def mem_operand_size(cls, inst, operand) -> int:
        if operand is None:
            return 0
        if inst.mnemonic.lower().startswith(("ldp", "stp")):
            return cls.aarch64_mem_operand_size(inst)
        size = getattr(operand, "size", 0)
        return size or cls.aarch64_mem_operand_size(inst)
