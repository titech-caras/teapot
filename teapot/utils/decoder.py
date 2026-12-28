"""Instruction decoding shared by Teapot's rewrite passes and liveness masks."""
from typing import Dict, Iterator, List

import capstone
import gtirb
from capstone import CsInsn
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_rewriting.decoder import riscv64_decoder

from teapot.arch import module_isa_name


class CachedGtirbInstructionDecoder(GtirbInstructionDecoder):
    # Cleared at rewrite boundaries and after edits that invalidate decoding.
    cache: dict = {}

    def get_instructions(self, block: gtirb.CodeBlock) -> Iterator[CsInsn]:
        if block.uuid not in self.cache:
            self.cache[block.uuid] = self.decode(block)
        return iter(self.cache[block.uuid])

    def decode(self, block: gtirb.CodeBlock) -> List[CsInsn]:
        """The instructions without keeping them, for a single pass over much code: each takes about 2 KB."""
        isa_name = module_isa_name(block.module) if block.module is not None else ""
        if isa_name in ("RISCV32", "RISCV"):
            raise NotImplementedError("RV32 and generic RISC-V decoding are not supported")
        if block.size == 0:
            return []
        if isa_name == "RISCV64":
            return list(self._get_riscv64_decoder(block).disasm(block.contents, block.address or block.offset))
        return list(super().get_instructions(block))

    def _get_riscv64_decoder(self, block: gtirb.CodeBlock) -> capstone.Cs:
        if not hasattr(self, "_riscv64_decoders"):
            self._riscv64_decoders: Dict[int, capstone.Cs] = {}

        endian = (capstone.CS_MODE_BIG_ENDIAN if block.module and
                  block.module.byte_order == gtirb.Module.ByteOrder.Big else capstone.CS_MODE_LITTLE_ENDIAN)
        if endian not in self._riscv64_decoders:
            self._riscv64_decoders[endian] = riscv64_decoder(endian)
        return self._riscv64_decoders[endian]
