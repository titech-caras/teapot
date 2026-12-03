"""Keep copied LO uses independent of an AUIPC executed before a checkpoint."""
import gtirb
from capstone import CS_OP_REG
from gtirb_rewriting import Pass, Patch
from gtirb_rewriting.assembly import Constraints


class RISCV64LocalPcrelPass(Pass):
    """Run on the fresh copy, before instrumentation can split input blocks.

    Entry to an input block executes its prefix. Only an earlier AUIPC in
    that same block is therefore guaranteed to belong to this copy. A base
    carried from a predecessor (including through a spill) can belong to
    either copy, whose AUIPC PCs need not have matching low twelve bits.
    """

    def __init__(self, section, decoder, arch):
        self.section, self.decoder, self.arch = section, decoder, arch
        self.rematerialized = self.local = 0

    def begin_module(self, module, functions, rewriting_ctx):
        attrs = gtirb.SymbolicExpression.Attribute
        sites = {}
        for block in sorted(self.section.code_blocks, key=lambda b: (b.offset, str(b.uuid))):
            for inst in self.decoder.get_instructions(block):
                offset = block.offset + inst.address - block.address
                low = block.byte_interval.symbolic_expressions.get(offset)
                if not (isinstance(low, gtirb.SymAddrConst) and
                        {attrs.PCREL, attrs.LO}.issubset(low.attributes)):
                    continue
                high = self.arch._paired_pcrel_hi_expression(low)
                if high is None:
                    raise ValueError("RV64 copied PC-relative LO has no valid HI anchor")
                anchor = low.symbol.referent
                high_offset = anchor.offset + (anchor.size if low.symbol.at_end else 0)
                high_word = int.from_bytes(
                    anchor.byte_interval.contents[high_offset:high_offset + 4], "little")
                if high_word & 127 != 0x17:
                    raise ValueError("RV64 copied PC-relative HI is not an AUIPC")
                memory = self.arch.memory_operand(inst)
                if memory is not None and (self.arch.is_load_mnemonic(inst.mnemonic) or
                                           self.arch.is_store_mnemonic(inst.mnemonic)):
                    source = self.arch.mem_operand_base_name(inst, memory)
                elif inst.mnemonic in {"addi", "addiw", "jalr"} and len(inst.operands) == 3:
                    source = inst.reg_name(inst.operands[1].reg)
                else:
                    raise ValueError(f"Unsupported RV64 PC-relative use: {inst.mnemonic} {inst.op_str}")
                high_register = self.arch.abi.get_register(f"x{(high_word >> 7) & 31}").name
                local = (anchor.byte_interval is block.byte_interval and
                         block.offset <= high_offset < offset and source == high_register)
                # A source-register change can be relocation-proven through a
                # spill. Localize it too: newly inserted live-address captures
                # must not inherit the original group's spill/reload proof.
                key = block.byte_interval, offset
                if key in sites:
                    old_block, old_inst, old_high, old_local = sites[key]
                    if bytes(old_inst.bytes) != bytes(inst.bytes) or old_high != high:
                        raise ValueError("Ambiguous overlapping RV64 PC-relative use")
                    local = local and old_local
                sites[key] = block, inst, high, local

        for (_, offset), (block, inst, high, local) in sites.items():
            if local:
                self.local += 1
                continue
            assembly = self._replacement(inst, high)
            rewriting_ctx.replace_at(
                block, offset - block.offset, inst.size,
                Patch.from_function(lambda _ctx, assembly=assembly: assembly, Constraints()))
            self.rematerialized += 1

    def _replacement(self, inst, high):
        if not inst.operands or inst.operands[0].type != CS_OP_REG:
            raise ValueError(f"Unsupported RV64 PC-relative use: {inst.mnemonic} {inst.op_str}")
        value = inst.reg_name(inst.operands[0].reg)
        mnemonic = inst.mnemonic
        if mnemonic in {"addi", "addiw"}:
            if value == "zero":
                return "nop"
            return self.arch._pcrel_address_snippet(value, high) + (
                f"addiw {value}, {value}, 0\n" if mnemonic == "addiw" else "")
        if mnemonic == "jalr":
            attrs = gtirb.SymbolicExpression.Attribute
            if high.attributes != {attrs.PCREL, attrs.HI}:
                raise ValueError("Unsupported RV64 PC-relative JALR target relocation")
            target = self.arch._symbolic_reference(high)
            if value == "zero":
                # No register may be borrowed across a tail transfer. This
                # known destination uses the existing preserving jump relaxer.
                return f"jal zero, {target}\n"
            # JALR overwrites rd anyway; using it as the new base preserves all
            # carried registers, including the original source of this jump.
            label = f".L__rv64_local_call_{self.arch.next_label_number('pcrel')}__teapot__"
            return f"{label}:\nauipc {value}, %pcrel_hi({target})\njalr {value}, {value}, %pcrel_lo({label})\n"

        load, store = self.arch.is_load_mnemonic(mnemonic), self.arch.is_store_mnemonic(mnemonic)
        if not (load or store):
            raise ValueError(f"Unsupported RV64 PC-relative use: {mnemonic} {inst.op_str}")
        destination = self.arch.register_from_name(self.arch.abi, value)
        reusable = (load and destination is not None and value not in {"sp", "gp", "tp"})
        # These early stack saves are application effects: later DIFT and
        # memlog instrument them. Do not borrow runtime global scratch here.
        scratch = value if reusable else ("t1" if value == "t0" else "t0")
        prologue, epilogue = "", ""
        if not reusable:
            prologue = f"addi sp, sp, -16\nsd {scratch}, 0(sp)\n"
            epilogue = f"ld {scratch}, 0(sp)\naddi sp, sp, 16\n"
            if value == "sp":
                other = "t1"
                prologue += f"sd {other}, 8(sp)\n"
                if store:
                    prologue += f"addi {other}, sp, 16\n"
                    value = other
                    epilogue = f"ld {other}, 8(sp)\n" + epilogue
                else:
                    prologue += f"mv {other}, sp\n"
                    epilogue = f"ld {scratch}, 0({other})\nld {other}, 8({other})\n"
        isa = ('.attribute arch,"rv64ifd"\n' if mnemonic in {"fld", "fsd"} else
               '.attribute arch,"rv64if"\n' if mnemonic in {"flw", "fsw"} else "")
        return (isa + prologue + self.arch._pcrel_address_snippet(scratch, high) +
                f"{mnemonic} {value}, 0({scratch})\n" + epilogue)

    def end_module(self, module, functions):
        print(f"[teapot] RV64 copied PC-relative uses: {self.rematerialized} rematerialized, "
              f"{self.local} same-block pairs retained", flush=True)
