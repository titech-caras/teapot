import gtirb
from gtirb_functions import Function
from gtirb_rewriting import RewritingContext, Patch
from teapot.liveness import LiveRegisterManager
from teapot.liveness import NotEnoughFreeRegistersException
from gtirb_capstone.instructions import GtirbInstructionDecoder
from capstone import CsInsn
from typing import List, Optional, Set
from uuid import UUID

from teapot.arch.architecture import Architecture
from teapot.passes.mixins import VisitorPassMixin, RegInstAwarePassMixin
from teapot.utils.misc import conditional_branch_edge
from teapot.configs.blacklist import is_blacklisted_function
from teapot.utils.nested_policy import checkpoint_branch


class InsertCheckpointsPass(VisitorPassMixin, RegInstAwarePassMixin):
    reg_manager: LiveRegisterManager
    text_section: gtirb.Section

    def __init__(self, reg_manager: LiveRegisterManager, text_section: gtirb.Section,
                 decoder: GtirbInstructionDecoder, arch: Architecture,
                 eligible_block_uuids: Optional[Set[UUID]] = None,
                 checkpoint_spare_registers=None, df_blocks=(), force_df=False, vector_cases=None,
                 checkpoint_site_indices=None):
        RegInstAwarePassMixin.__init__(self, reg_manager, decoder)
        self.text_section = text_section
        self.arch = arch
        self.df_blocks = df_blocks
        self.force_df = force_df
        self.vector_cases = vector_cases or {}
        self.checkpoint_site_indices = checkpoint_site_indices or {}
        self.eligible_block_uuids = eligible_block_uuids
        self.checkpoint_spare_registers = (
            checkpoint_spare_registers if checkpoint_spare_registers is not None else {})

    def begin_module(self, module: gtirb.Module, functions, rewriting_ctx: RewritingContext) -> None:
        VisitorPassMixin.begin_module(self, module, functions, rewriting_ctx)
        self.visit_functions(functions, self.text_section)

    def visit_function(self, function: Function):
        if is_blacklisted_function(function, getattr(self, "ifunc_resolver_index", None)):
            return

        if self.reg_manager is not None:
            self.reg_manager.analyze(function)
        super().visit_function(function)

    def visit_code_block(self, block: gtirb.CodeBlock, function: Function = None):
        if self.eligible_block_uuids is not None and block.uuid not in self.eligible_block_uuids:
            return

        if conditional_branch_edge(block) is not None:
            instructions: List[CsInsn] = list(self.decoder.get_instructions(block))
            conditional_jump_offset = sum(i.size for i in instructions[:-1])
            if conditional_jump_offset > block.size:
                insts = ", ".join(
                    f"0x{inst.address:x}:{inst.mnemonic} {inst.op_str}({inst.size})"
                    for inst in instructions
                )
                fn_name = function.get_name() if function is not None else "<unknown>"
                raise ValueError(
                    f"checkpoint offset {conditional_jump_offset} exceeds block size {block.size} "
                    f"in {fn_name} block {block.uuid} at 0x{block.address:x}; instructions: {insts}"
                )

            hashed = {}
            if block.uuid in self.checkpoint_site_indices:
                hashed = dict(site_index=self.checkpoint_site_indices[block.uuid],
                              branch=checkpoint_branch(self.arch, instructions[-1]))
            if not self.arch.CHECKPOINT_FIXED_REGISTERS:
                options = ({'save_df': self.force_df or block.uuid in self.df_blocks,
                            'vector_case': self.vector_cases.get(block.uuid, 2)}
                           if self.arch.name == 'x64' else {})
                options.update(hashed)
                try:
                    self.insert_at(block, conditional_jump_offset, Patch.from_function(
                        self.allocate_registers(
                            function, block, len(instructions) - 1, False)(
                            self.arch.checkpoint_patch(block.uuid, **options))))
                except NotEnoughFreeRegistersException:
                    self.insert_at(block, conditional_jump_offset, Patch.from_function(
                        self.arch.checkpoint_patch(block.uuid, use_scratch_registers=False, **options)))
                return

            self.insert_at(block, conditional_jump_offset, Patch.from_function(
                self.arch.checkpoint_patch(
                    block.uuid, self.checkpoint_spare_registers.get(block.uuid, ()), **hashed)))
