"""Store address checks use the same address tags and exemptions as loads."""
from teapot.configs.tags import TAG_SECRET, TAG_SECRET_INDIRECT
from teapot.passes.transient.gadget_policy.mem_operand.base import (
    MemOperandPolicyPatch, TransientMemOperandPoliciesPassBase,
)


def tagged_report(arch, kind, address, tag, temp, extra=None, *, mask=255):
    """Report without changing the checked value or its tag."""
    if arch.name == 'x64':
        return f'''test {tag:8l}, {mask}
            jz 1f
            {arch.report_gadget_snippet(kind, addr_reg=address, tag_reg=tag)}
        1: nop
        '''
    if arch.name == 'aarch64':
        return f'''mov {temp:32}, #{mask}
            and {temp:32}, {tag:32}, {temp:32}
            cbz {temp:32}, 1f
            {arch.report_gadget_snippet(kind, address, tag, extra, temp)}
        1: nop
        '''
    return f'''andi {temp}, {tag}, {mask}
        beqz {temp}, 1f
        {arch.report_gadget_snippet(kind, address, tag, temp, save_float_state=True)}
    1: nop
    '''


GUARD_SYMBOLS = ("__start_teapot_protected", "__stop_teapot_protected",
                 "__start_teapot_protected_bss", "__stop_teapot_protected_bss")


def _guard_snippet(arch, address, temp, extra, tag, size, *, gated):
    """Roll back when [address, address+size) intersects the runtime metadata.

    extra and temp are scratch; tag is only read (gated test).  The two
    protected sections are checked separately because their placement is the
    runtime's, not the rewrite's.
    """
    out = ""
    if gated:
        if arch.name == "x64":
            out += f"test {tag:8l}, 255\n jz 9f\n"
        elif arch.name == "aarch64":
            out += f"tst {tag:32}, #255\n b.eq 9f\n"
        else:
            out += f"andi {temp}, {tag}, 255\n beqz {temp}, 9f\n"
    if arch.name == "x64":
        out += f"lea {temp}, [{address} + {size - 1}]\n"
    elif arch.name == "aarch64":
        out += f"add {temp}, {address}, #{size - 1}\n"
    else:
        out += f"addi {temp}, {address}, {size - 1}\n"
    for start, end in (GUARD_SYMBOLS[0:2], GUARD_SYMBOLS[2:4]):
        if arch.name == "x64":
            out += f"""lea {extra}, [rip+{end}]
                cmp {address}, {extra}
                jae 1f
                lea {extra}, [rip+{start}]
                cmp {temp}, {extra}
                jb 1f
                jmp restore_checkpoint_SIGSEGV
            1:"""
        elif arch.name == "aarch64":
            out += (arch.load_address(extra, end) + f"cmp {address}, {extra}\n b.hs 1f\n" +
                    arch.load_address(extra, start) + f"cmp {temp}, {extra}\n b.lo 1f\n" +
                    "b restore_checkpoint_SIGSEGV\n1:")
        else:
            out += (arch.load_address(extra, end) + f"bgeu {address}, {extra}, 1f\n" +
                    arch.load_address(extra, start) + f"bltu {temp}, {extra}, 1f\n" +
                    "j restore_checkpoint_SIGSEGV\n1:")
    out += "9:\n"
    return out


class TransientStorePolicyPass(TransientMemOperandPoliciesPassBase):
    def __init__(self, *args, store_guard=False, store_guard_gated=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.store_guard = store_guard
        self.store_guard_gated = store_guard_gated

    def _build_policy_patch(self, inst, inst_idx, inst_offset, block, function=None):
        arch, abi = self.arch, self.reg_manager.abi
        if arch.instruction_must_rollback(inst) or arch.is_instrumentation_helper_instruction(
                inst, inst_idx, getattr(self, '_current_instructions', None)):
            return None
        mem = arch.memory_operand(inst)
        operand = None
        if arch.name == 'x64':
            if arch.rep_string_kind(inst) is not None:
                return None  # The bounded loop checks each executed store.
            implicit = arch.implicit_memory_write(inst)
            if implicit is not None:
                operand, _ = implicit
                registers = arch.registers_in_operand_string(abi, operand)
            elif mem is not None and arch.mem_operand_is_write(inst, mem):
                if not arch.mem_operand_uses_dynamic_address(mem):
                    return None
                operand = arch.mem_operand_to_str(block, inst, mem)
                registers = arch.mem_operand_registers(abi, inst, mem)
            else:
                return None
        else:
            if mem is None or not arch.mem_operand_is_write(inst, mem) or not arch.mem_operand_size(inst, mem):
                return None
            if arch.name == 'aarch64' and not arch.mem_operand_uses_dynamic_address(inst, mem):
                return None
            registers = arch.mem_operand_address_tag_registers(
                abi, inst, mem, block=block, inst_offset=inst_offset)
        if not registers:
            return None
        expression = arch.mem_operand_address_expression(block, inst, mem, inst_offset) if operand is None else None
        patch = self.build_store_patch(inst, mem, registers, operand=operand, expression=expression)
        return MemOperandPolicyPatch(patch, registers, registers, queues_tags=False)

    def build_store_patch(self, inst, mem, registers, *, operand=None, expression=None):
        arch = self.arch
        scratch = 4 if (arch.name == 'aarch64' or self.store_guard) else 3
        @arch.constraints(scratch_registers=scratch,
                          clobbers_flags=True, reads_registers={r.name for r in registers})
        def patch(ctx):
            tag, address, temp = ctx.scratch_registers[:3]
            extra = ctx.scratch_registers[3] if scratch > 3 else None
            asm = arch.clear_register_snippet(tag)
            for reg in sorted(registers, key=lambda r: r.name):
                asm += arch.dift_or_reg_tag_snippet(tag, temp, reg)
            if arch.name == 'x64':
                asm += arch.effective_address_snippet(address, operand, temp)
            else:
                asm += arch.mem_operand_address_snippet(
                    self.reg_manager.abi, inst, address, temp, mem, ctx.stack_adjustment,
                    mem_symexpr=expression)
            if self.store_guard:
                size = arch.mem_operand_size(inst, mem) or 1
                asm += _guard_snippet(arch, address, temp, extra, tag, size,
                                      gated=self.store_guard_gated)
            return asm + tagged_report(arch, 'KASPER_CACHE_STORE', address, tag, temp, extra,
                                       mask=TAG_SECRET | TAG_SECRET_INDIRECT)
        return patch
