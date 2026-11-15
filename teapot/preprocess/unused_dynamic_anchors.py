"""Do not let layout materialize unused local anchors in loader-owned data."""
import gtirb
from gtirb_rewriting._modify.delete_symbols import delete_symbols, SymbolDeletionOptions


def remove_unused_dynamic_anchors(module):
    # DDisasm leaves .dynamic without blocks because the linker rebuilds it.
    # An unused integral page label can otherwise make layout create a block
    # there, causing the printer to emit an invalid ordinary .dynamic section.
    if module.isa != gtirb.Module.ISA.ARM64:
        return 0
    intervals = [bi for section in module.sections if section.name == '.dynamic'
                 for bi in section.byte_intervals if not bi.blocks and bi.address is not None]
    info = module.aux_data.get('elfSymbolInfo')
    if not intervals or info is None:
        return 0
    used = {symbol for bi in module.byte_intervals for expression in bi.symbolic_expressions.values()
            for symbol in expression.symbols}
    forwarding = module.aux_data.get('symbolForwarding')
    if forwarding:
        used.update(forwarding.data); used.update(forwarding.data.values())
    names = module.aux_data.get('functionNames')
    if names:
        used.update(names.data.values())
    cfi = module.aux_data.get('cfiDirectives')
    if cfi:
        used.update(directive[2] for directives in cfi.data.values() for directive in directives)
    candidates = {symbol: SymbolDeletionOptions(force=False) for symbol in module.symbols
                  if symbol.value is not None and symbol not in used and symbol.uuid not in used
                  and symbol.name == '.L_' + format(symbol.value, 'x')
                  and info.data.get(symbol, ())[:4] in ((0, 'NOTYPE', 'LOCAL', 'DEFAULT'),
                                                        (0, 'NONE', 'LOCAL', 'DEFAULT'))
                  and any(bi.address <= symbol.value < bi.address + bi.size for bi in intervals)}
    delete_symbols(module, candidates)
    return len(candidates)
