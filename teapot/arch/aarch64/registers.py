from typing import Set

from capstone import CS_OP_MEM, CS_OP_REG

from teapot.arch.aarch64.operands import (
    aarch64_atomic_read_operand_indices,
    aarch64_atomic_written_operand_indices,
    aarch64_base_register_writeback,
    aarch64_is_atomic_rmw_mnemonic,
    aarch64_is_simd_structure_mnemonic,
    aarch64_register_alias,
    aarch64_x_register_name,
)


class AArch64RegisterMixin:
    def zero_register_names(self) -> Set[str]:
        return {"xzr", "wzr"}

    def register_from_name(self, abi, name: str, flag_name=None):
        if name is not None:
            name = aarch64_register_alias(name)
        return super().register_from_name(abi, name, flag_name)

    def x_register_name(self, reg) -> str:
        return aarch64_x_register_name(getattr(reg, "name", str(reg)))

    def access_registers(self, abi, inst, acc_type: int) -> Set:
        # Capstone 6.0.0-Alpha11 reports a CAS's base register as written and leaves out the compare
        # register it loads (`cas x0, x1, [x2]` writes "x2"), so atomics use their architectural roles.
        if aarch64_is_atomic_rmw_mnemonic(inst.mnemonic):
            if acc_type == 0:
                return self._fallback_atomic_read_registers(abi, inst)
            if acc_type == 1:
                return self._fallback_atomic_written_registers(abi, inst)
        # It also lists the base of a one-lane load (`ld1 {v0.h}[3], [x1]`) as written. The data
        # of the SIMD structure forms go to vector registers; only a post-index updates the base.
        if (acc_type == 1 and aarch64_is_simd_structure_mnemonic(inst.mnemonic)
                and not aarch64_base_register_writeback(inst)):
            return set()
        return super().access_registers(abi, inst, acc_type)

    @staticmethod
    def is_stack_pointer_update(inst) -> bool:
        mnemonic = inst.mnemonic.lower()
        op_str = "".join(inst.op_str.lower().split())
        return mnemonic in {"add", "sub"} and op_str.startswith(("sp,sp,", "wsp,wsp,"))

    def _fallback_atomic_read_registers(self, abi, inst) -> Set:
        result = self._fallback_atomic_register_operands(
            abi, inst, aarch64_atomic_read_operand_indices(inst.mnemonic))
        for operand in inst.operands:
            if operand.type == CS_OP_MEM:
                result |= self.mem_operand_registers(abi, inst, operand)
        return result

    def _fallback_atomic_written_registers(self, abi, inst) -> Set:
        return self._fallback_atomic_register_operands(
            abi, inst, aarch64_atomic_written_operand_indices(inst.mnemonic))

    def _fallback_atomic_register_operands(self, abi, inst, operand_indices) -> Set:
        flag_register = abi.flag_register()
        flag_name = flag_register.name if flag_register is not None else None
        result = set()
        for operand_index in operand_indices:
            if operand_index >= len(inst.operands):
                continue
            operand = inst.operands[operand_index]
            if operand.type != CS_OP_REG:
                continue
            reg = self.register_from_name(abi, inst.reg_name(operand.reg), flag_name)
            if reg is not None:
                result.add(reg)
        return result

    @staticmethod
    def clear_register_snippet(reg) -> str:
        return f"mov {reg:32}, wzr\n"

    @staticmethod
    def w_reg(reg: str) -> str:
        reg = f"{reg}"
        if reg.startswith("x"):
            return "w" + reg[1:]
        return reg
