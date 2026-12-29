import gtirb
from gtirb_rewriting import Pass, Patch
from teapot.parts import LANDING, SHARED_PREFIX
from teapot.utils.symbol_references import reference_name

INVERSE = {"beq": "bne", "bne": "beq", "blt": "bge", "bge": "blt", "bltu": "bgeu", "bgeu": "bltu"}


class RISCV64RelaxUnconditionalBranchesPass(Pass):
    """Relax internal branches/jumps and ABI transfers to external functions."""

    # JAL reaches just under +/-1 MiB. Relax at 768 KiB, then let the
    # architecture driver relayout and rescan until later growth reaches a
    # fixed point.
    JAL_RELAX_THRESHOLD = 3 * (1 << 18)

    def __init__(self, text_section, transient_section, text_transient_mapping,
                 landing_pad_targets, decoder, arch):
        self.text_section = text_section
        self.transient_section = transient_section
        self.text_transient_mapping = text_transient_mapping
        self.landing_pad_targets = landing_pad_targets
        self.decoder = decoder
        self.arch = arch
        self.relaxed = 0
        self.direct_landing_pads = 0

    def begin_module(self, module, functions, rewriting_ctx):
        self.relaxed = 0
        self.direct_landing_pads = 0
        original_by_transient = {
            transient.uuid: original_uuid
            for original_uuid, transient in self.text_transient_mapping.code_blocks_map.items()
        }
        symbol_names = {symbol.name for symbol in module.symbols}
        # A jump-only target may itself be relaxed before an incoming jump is
        # visited. Register every entry insertion before any replacement, so
        # offset-zero insertions precede the replaced instruction in a block.
        replacements = []

        sections = dict.fromkeys((self.text_section, self.transient_section))
        for block in [block for section in sections for block in section.code_blocks]:
            if block.size == 0 or block.address is None or block.byte_interval is None:
                continue
            instructions = list(self.decoder.get_instructions(block))
            if not instructions:
                continue
            instruction = instructions[-1]
            is_tail = self.arch.is_unconditional_jump(instruction)
            is_conditional = self.arch.is_branch_mnemonic(instruction.mnemonic)
            is_call = (instruction.mnemonic == "jal" and
                       instruction.reg_name(instruction.operands[0].reg) == "ra")
            if not (is_tail or is_call or is_conditional):
                continue

            byte_interval_offset = block.offset + instruction.address - block.address
            expression = block.byte_interval.symbolic_expressions.get(byte_interval_offset)
            if not isinstance(expression, gtirb.SymAddrConst):
                continue
            target = expression.symbol.referent
            if (isinstance(target, gtirb.ProxyBlock) and expression.offset == 0 and not is_call and
                    expression.symbol.name.startswith(SHARED_PREFIX)):
                # Into another part of the same program, which can be the cold half of a function: t1 may be live.
                # The part that owns the target has put a restore entry there (teapot/parts.py).
                if LANDING not in expression.symbol.name:
                    raise ValueError(f"jump at {instruction.address:#x} into another part, to a place without a "
                                     f"restore entry: {expression.symbol.name}")
                condition, skip = self._guard(instruction, is_conditional)

                @self.arch.constraints()
                def to_other_part(ctx, target_name=expression.symbol.name, guard=condition, end=skip,
                                  short=instruction.size == 2):
                    # Growth stays the same modulo four, as below.
                    padding = ".option push\n.option rvc\nc.nop\n.option pop\n" if short else ""
                    transfer = padding + self.arch.jump_symbol_with_first_spill_restore(target_name, "t0")
                    return f"{guard}\n{transfer}\n{end}:" if guard else transfer

                replacements.append((block, instruction.address - block.address, instruction.size,
                                     Patch.from_function(to_other_part)))
                self.relaxed += 1
                continue
            if isinstance(target, gtirb.ProxyBlock) and expression.offset == 0 and not is_conditional:
                # The final address is unknown in this module (including
                # selected components). Use the psABI long form: ra for a
                # call, or t1 for a tail. t1 is caller-saved and not an argument
                # register. Do not use this rule for an interior target/addend.
                name = reference_name(expression.symbol, expression.attributes)
                anchor = f".L__riscv64_mem_addr_{self.arch.next_label_number('pcrel')}__teapot__"
                # Preserve growth modulo four when replacing C.J, so interval
                # joins never need half a four-byte ABI padding NOP. Keep the
                # NOP before the transfer so calls still return past the pair.
                padding = ".option push\n.option rvc\nc.nop\n.option pop" if instruction.size == 2 else ""
                @self.arch.constraints()
                def long_external(ctx, target_name=name, call=is_call, hi_label=anchor, prefix=padding):
                    temporary, link = ("ra", "ra") if call else ("t1", "zero")
                    # Spell the pair explicitly: mcasm's CALL relocation does
                    # not give the printer the 8-byte symbolic size it expects.
                    return f"""
                    {prefix}
                    {hi_label}:
                        auipc {temporary}, %pcrel_hi({target_name})
                        jalr {link}, {temporary}, %pcrel_lo({hi_label})
                    """

                replacements.append((
                    block, instruction.address - block.address, instruction.size,
                    Patch.from_function(long_external)))
                self.relaxed += 1
                continue
            if not (is_tail or is_conditional):
                continue
            if (not isinstance(target, gtirb.CodeBlock) or target.address is None or
                    target.section not in sections):
                continue
            distance = target.address + expression.offset - instruction.address
            if abs(distance) < self.JAL_RELAX_THRESHOLD:
                continue
            if expression.offset != 0:
                raise ValueError(
                    f"cannot relax RV64 jump with nonzero target offset at {instruction.address:#x}")

            normal_text = target.section is not self.transient_section
            original_uuid = None if normal_text else original_by_transient.get(target.uuid)
            landing_uuid = original_uuid if original_uuid is not None else target.uuid
            landing_name = self.arch.landing_pad_entry_label(landing_uuid, normal_text=normal_text)
            landing_name_is_new = landing_name not in symbol_names
            if landing_name_is_new:
                gtirb.Symbol(name=landing_name, payload=target, module=module)
                symbol_names.add(landing_name)
            if original_uuid is not None:
                self.landing_pad_targets.add(original_uuid)
            elif landing_name_is_new:
                # Normal-text targets and new transient blocks use the same
                # conditional restore entry. Ordinary incoming paths see a
                # clear flag. Retain any canonical marker at the new entry,
                # ahead of the restore code and existing instrumentation.
                marker = target.byte_interval.contents[
                    target.offset:target.offset + len(self.arch.nop_bytes)] == self.arch.nop_bytes
                rewriting_ctx.insert_at(
                    target,
                    0,
                    Patch.from_function(
                        self.arch.restore_landing_entry_patch(
                            target.uuid, normal_text=normal_text, preserve_marker=marker)),
                )
                self.direct_landing_pads += 1

            condition, skip = self._guard(instruction, is_conditional)

            @self.arch.constraints()
            def long_jump(ctx, target_name=landing_name, guard=condition, end=skip):
                transfer = self.arch.jump_symbol_with_first_spill_restore(target_name, "t0")
                return f"{guard}\n{transfer}\n{end}:" if guard else transfer

            replacements.append((
                block,
                instruction.address - block.address,
                instruction.size,
                Patch.from_function(long_jump),
            ))
            self.relaxed += 1

        for block, offset, size, patch in replacements:
            rewriting_ctx.replace_at(block, offset, size, patch)

    def _guard(self, instruction, is_conditional):
        """What stands before a long transfer, and the label behind it.

        GNU as expands a distant conditional into inverse-branch + JAL. Beyond JAL reach that still overflows; branch
        over the register-preserving long transfer on the untaken path instead.
        """
        skip = f".L__rv64_relax_skip_{self.arch.next_label_number('pcrel')}__teapot__"
        return (self.arch.retarget_last_operand(INVERSE[instruction.mnemonic], instruction.op_str, skip)
                if is_conditional else ""), skip

    def end_module(self, module, functions):
        print(
            f"[teapot] RISCV64RelaxUnconditionalBranchesPass relaxed {self.relaxed} instructions "
            f"direct_landing_pads {self.direct_landing_pads}",
            flush=True,
        )
