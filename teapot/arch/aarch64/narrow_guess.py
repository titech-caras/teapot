"""Opt-in hypothesis for a lifted scaled suffix beyond a proved narrow lookup.

The guard proves the consumer's extent, not the meaning of the following data.
Retaining those relocations is an explicit guess; no new consumer is invented.
"""
import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder
from teapot.utils.misc import symbol_address


def referenced_addresses(module):
    """Addresses named by lifted code/data relocations, including SAC addends.

    Read this before any table rewriting can replace the original expressions.
    A reference to the table start is normal; an interior address is ambiguous.
    """
    result = set()
    for interval in module.byte_intervals:
        for expression in interval.symbolic_expressions.values():
            for symbol in expression.symbols:
                address = symbol_address(symbol)
                if address is not None:
                    result.add(address + expression.offset if isinstance(expression, gtirb.SymAddrConst)
                               else address)
    return result


def trailing_fields(module, snapshots, widening, references=None):
    accepted = set()
    references = referenced_addresses(module) if references is None else references
    decoder = GtirbInstructionDecoder(module.isa)
    sizes = module.aux_data['symbolicExpressionSizes'].data
    info = module.aux_data.get('elfSymbolInfo')
    symbols = [(symbol_address(s), info.data.get(s) if info else None) for s in module.symbols]
    runs = widening._tables(module)
    for start, run in runs.items():
        interval, width = run['interval'], run['width']
        end = interval.address + run['end']
        consumers = [(lookup, table) for lookup, table in snapshots
                     if not isinstance(table, str) and table.owner.byte_interval is interval
                     and table.start <= start < table.start + len(table.targets) * width
                     and table.start + len(table.targets) * width <= end and table.width == width]
        if not consumers:
            continue
        counts = {table.start + len(table.targets) * width for _, table in consumers}
        if len(counts) != 1:
            continue
        boundary, = counts
        table_start = min(table.start for _, table in consumers)
        if any(table_start < address < end for address in references):
            continue
        suffix = [(pos, expr) for pos, expr in run['entries'] if interval.address + pos >= boundary]
        if not suffix or len(run['entries']) != (run['end'] - run['start']) // width:
            continue
        # A symbol can mark the end of this lifted suffix, but does not prove
        # that the suffix is unused. Its interpretation stays ambiguous.
        section = interval.section
        section_end = max((bi.address + bi.size for bi in section.byte_intervals
                           if bi.address is not None), default=None)
        named_end = any(at == end for at, row in symbols)
        other = runs.get(end)
        if not (end == section_end or named_end or
                (other and other['base'] is not run['base'])):
            continue
        # Never cut an ELF object short or treat an interior named datum as padding.
        if any(at is not None and ((boundary <= at < end) or
               (row and row[0] > 0 and at < end < at + row[0])) for at, row in symbols):
            continue
        if interval.address + len(interval.contents) < end:
            continue
        valid = True
        for lookup, _ in consumers:
            context = widening._function(module, lookup.dispatch)
            if context is None:
                valid = False
                break
            members, _ = context
            for pos, expression in suffix:
                raw = int.from_bytes(interval.contents[pos:pos + width], 'little', signed=lookup.signed)
                target = symbol_address(expression.symbol1)
                if (expression.symbol1.at_end or expression.symbol2.at_end or
                        symbol_address(expression.symbol2) != symbol_address(lookup.base) or
                        target != symbol_address(lookup.base) + 4 * raw):
                    valid = False
                    break
                owners = list(module.code_blocks_on(target))
                if len(owners) != 1 or owners[0] not in members:
                    valid = False
                    break
                owner, = owners
                if widening._function(module, owner) != context:
                    valid = False
                    break
                instructions = tuple(decoder.get_instructions(owner))
                if (sum(i.size for i in instructions) != owner.size or
                        not any(i.address == target and i.size == 4 for i in instructions)):
                    valid = False
                    break
                # All overlapping relocations must be the exact lifted fields.
                if any(p < pos + width and p + sizes.get(gtirb.Offset(interval, p), 0) > pos
                       and p != pos for p in interval.symbolic_expressions):
                    valid = False
                    break
            if not valid:
                break
        if valid:
            accepted.update(id(expr) for _, expr in suffix)
    return accepted

def guessed_lookup(module, lookup, widening, references=None):
    """Infer an unproved count up to a binary boundary, then validate every entry.

    A neighbouring object or table can name an interior entry: this remains a
    logged extent hypothesis, never a proof of the effective index range.
    """
    from dataclasses import replace
    if lookup.table is None or lookup.count is not None:
        return None
    owners = list(module.data_blocks_on(lookup.table))
    if len(owners) != 1:
        return None
    interval = owners[0].byte_interval
    start = lookup.table
    boundaries = {interval.address + len(interval.contents)}
    info = module.aux_data.get('elfSymbolInfo')
    sized = []
    for symbol in module.symbols:
        row = info.data.get(symbol) if info else None
        at = symbol_address(symbol)
        if at is not None and row and row[0] > 0 and row[1] in ('OBJECT', 'FUNC'):
            sized.append((at, at + row[0]))
            if start < at <= interval.address + len(interval.contents):
                boundaries.add(at)
            if at == start:
                boundaries.add(at + row[0])
    runs = widening._tables(module)
    end = min(at for at in boundaries if at > start)
    if any(a <= start < b and b != end for a, b in sized):
        return None
    if end > interval.address + len(interval.contents) or (end-start) % lookup.width:
        return None
    references = referenced_addresses(module) if references is None else references
    if any(start < address < end for address in references):
        return None
    # A lifted run crossing a symbol boundary is evidence of a continuation.
    # Another table run is never, by itself, a count boundary: it may be an
    # overlapping/shared suffix. Reject both overlap and a run at the boundary.
    for at, run in runs.items():
        if run['interval'] is not interval:
            continue
        run_end = interval.address + run['end']
        if at <= end < run_end and run['base'] is lookup.base:
            return None
        if start < at <= end and run['base'] is not lookup.base:
            return None
    context = widening._function(module, lookup.dispatch)
    if context is None:
        return None
    candidate = replace(lookup, count=(end-start)//lookup.width)
    from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
    try:
        table = NarrowTableIslands._original_table(module, candidate, widening)
    except ValueError:
        return None
    decoder = GtirbInstructionDecoder(module.isa)
    for target in table.targets:
        if (target not in context[0] or widening._function(module, target) != context or
                sum(i.size for i in decoder.get_instructions(target)) != target.size):
            return None
    return candidate, table
