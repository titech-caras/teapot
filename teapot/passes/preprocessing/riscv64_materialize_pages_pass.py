"""Give frontend-materialized RV64 AUIPC pages their exact relocated value."""
import gtirb
from gtirb_rewriting import Pass, Patch
from gtirb_rewriting.assembly import Constraints

MATERIALIZED = "materialized page"


class RISCV64MaterializePagesPass(Pass):
    """The frontend opt-in (--riscv-spill-materialize-sha256) gives each listed
    AUIPC %pcrel_hi(original page) and leaves every low half numeric. Append
    "addi rd,rd,%pcrel_lo" so rd holds that exact page in every copy, then drop
    the frontend's refusal rows for exactly these AUIPCs. An unmatched row is
    left for NormalizeRISCV64GPReferencesPass to refuse.
    """

    def __init__(self, decoder, arch):
        self.decoder, self.arch = decoder, arch
        self.materialized = 0

    def begin_module(self, module, functions, rewriting_ctx):
        pages = module.aux_data.get("riscvMaterializedPcrelPages")
        if pages is None or not pages.data:
            return
        unresolved = module.aux_data.get("riscvUnresolvedPcrelReferences")
        rows = {tuple(row) for row in (unresolved.data if unresolved is not None else ())}
        attrs = gtirb.SymbolicExpression.Attribute
        for high in sorted(pages.data):
            if (high, high, MATERIALIZED) not in rows:
                raise ValueError(f"RV64 materialized page {high:#x} lacks its frontend refusal row")
            blocks = list(module.code_blocks_on(high))
            if len(blocks) != 1:
                raise ValueError(f"RV64 materialized page {high:#x} is not in exactly one code block")
            block = blocks[0]
            offset = block.offset + high - block.address
            word = int.from_bytes(block.byte_interval.contents[offset:offset + 4], "little")
            expression = block.byte_interval.symbolic_expressions.get(offset)
            got = isinstance(expression, gtirb.SymAddrConst) and expression.attributes == {attrs.GOT}
            if (word & 127 != 0x17 or not isinstance(expression, gtirb.SymAddrConst)
                    or not (got or expression.attributes == {attrs.PCREL, attrs.HI})):
                raise ValueError(f"RV64 materialized page {high:#x} is not a %pcrel_hi AUIPC")
            page = (high + (word & 0xfffff000) - ((word & 0x80000000) << 1)) % (1 << 64)
            register = self.arch.abi.get_register(f"x{(word >> 7) & 31}").name
            assembly = self.arch._pcrel_address_snippet(register, expression)
            if got:
                # The expression names the GOT slot; restore the page's offset from it.
                delta = page - pages.data[high]
                if expression.offset or not -2048 <= delta < 2048:
                    raise ValueError(f"RV64 materialized GOT page {high:#x} is out of ADDI range")
                assembly += f"addi {register}, {register}, {delta}\n"
            else:
                referent = expression.symbol.referent
                if referent is None or referent.address + expression.offset != page:
                    raise ValueError(f"RV64 materialized page {high:#x} does not name its original page")
            rewriting_ctx.replace_at(
                block, high - block.address, 4,
                Patch.from_function(lambda _ctx, assembly=assembly: assembly, Constraints()))
            self.materialized += 1
        unresolved.data = [row for row in unresolved.data
                           if not (row[2] == MATERIALIZED and row[0] == row[1] and row[0] in pages.data)]

    def end_module(self, module, functions):
        if self.materialized:
            print(f"[teapot] RV64 materialized AUIPC pages: {self.materialized}", flush=True)
