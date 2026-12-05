"""Give a conditional branch that leaves .text a taken successor inside .text.

Clang folds a tail call into the conditional branch before it (a conditional
tail call): ``test dil, 0x10; je callee@PLT; ret``. The taken successor is
then a PLT stub or an external, outside the .text that becomes the speculative
copy. CreateTrampolinesPass needs both successors in the copy, so the branch
got no checkpoint at any depth, and the copy's restore-point pass treated the
block as an unconditional external transfer: it rolled back before the branch,
whichever way the branch went.

Before the copy is made, this pass rewrites the branch into the shape GCC
emits for the same source:

        jcc  .Ltaken
        jmp  .Ldone
    .Ltaken:
        jmp  callee@PLT
    .Ldone:
        nop

Both successors are now .text blocks, so the trampoline, the nested checkpoint
and the restore-point rules apply unchanged: the unconditional jump reaches a
linked provider through its entry pad, or rolls back as an external transfer,
on the taken path only. The jump keeps the branch's relocation: its symbol,
including a PLT alias with its forwarding, and its attributes.
"""
import gtirb
from gtirb_functions import Function
from gtirb_rewriting import Patch, RewritingContext

from teapot.configs.blacklist import ifunc_resolver_index, is_blacklisted_function
from teapot.configs.runtime import SYMBOL_SUFFIX
from teapot.passes.mixins.visitor_pass_mixin import VisitorPassMixin, block_order
from teapot.utils.misc import conditional_branch_edge, distinguish_edges
from teapot.utils.nested_policy import checkpoint_branch
from teapot.utils.symbol_references import AmbiguousReferenceError, reference_name

_PLT = gtirb.SymbolicExpression.Attribute.PLT


def _target_expression(block, decoder):
    """The final instruction and its one relocation, a plain or PLT reference to a symbol."""
    instruction = list(decoder.get_instructions(block))[-1]
    offset = block.offset + instruction.address - block.address
    expressions = [expression for position, expression in block.byte_interval.symbolic_expressions.items()
                   if offset <= position < offset + instruction.size]
    if (len(expressions) != 1 or not isinstance(expressions[0], gtirb.SymAddrConst) or
            expressions[0].offset != 0 or expressions[0].attributes - {_PLT}):
        return instruction, None
    return instruction, expressions[0]


def outside_conditional_branches(module, functions, text_section, decoder):
    """The blocks whose checkpoint is omitted only because the taken target is outside .text."""
    resolvers = ifunc_resolver_index(module)
    blocks = []
    for function in functions:
        if (next(iter(function.get_entry_blocks())).section is not text_section or
                is_blacklisted_function(function, resolvers)):
            continue
        for block in function.get_all_blocks():
            edge = conditional_branch_edge(block) if block.section is text_section else None
            if edge is None or (isinstance(edge.target, gtirb.CodeBlock) and edge.target.section is text_section):
                continue
            fallthrough = distinguish_edges(block.outgoing_edges)[1]
            if (len(fallthrough) != 1 or not isinstance(fallthrough[0].target, gtirb.CodeBlock) or
                    fallthrough[0].target.section is not text_section):
                continue
            if _target_expression(block, decoder)[1] is not None:
                blocks.append(block)
    return sorted(set(blocks), key=block_order)


class SplitOutsideConditionalBranchesPass(VisitorPassMixin):
    def __init__(self, text_section: gtirb.Section, decoder, arch):
        self.text_section = text_section
        self.decoder = decoder
        self.arch = arch
        self.split = 0

    def candidates(self, module: gtirb.Module, functions=None):
        if functions is None:
            functions = Function.build_functions(module)
        return outside_conditional_branches(module, functions, self.text_section, self.decoder)

    def begin_module(self, module: gtirb.Module, functions, rewriting_ctx: RewritingContext) -> None:
        super().begin_module(module, functions, rewriting_ctx)
        self.split = 0
        for block in self.candidates(module, functions):
            instruction, expression = _target_expression(block, self.decoder)
            try:
                target = reference_name(expression.symbol, expression.attributes)
            except AmbiguousReferenceError:
                continue  # Its checkpoint stays omitted, with CreateTrampolinesPass's warning.
            if _PLT in expression.attributes:
                target += "@PLT"
            taken = f".L__teapot_outside_taken_{instruction.address:x}{SYMBOL_SUFFIX}"
            done = f".L__teapot_outside_done_{instruction.address:x}{SYMBOL_SUFFIX}"

            @self.arch.constraints()
            def split_branch(ctx, mnemonic=checkpoint_branch(self.arch, instruction)[0],
                             target=target, taken=taken, done=done):
                return f"""
                    {mnemonic} {taken}
                    jmp {done}
                {taken}:
                    jmp {target}
                {done}:
                    nop
                """

            rewriting_ctx.replace_at(block, instruction.address - block.address, instruction.size,
                                     Patch.from_function(split_branch))
            self.split += 1

    def end_module(self, module: gtirb.Module, functions) -> None:
        print(f"[teapot] conditional branches leaving .text given a local successor: {self.split}", flush=True)
        super().end_module(module, functions)
