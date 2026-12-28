"""Symbols of the input that lie behind the end of their section.

The linker puts a symbol, for example __TMC_END__ of .data, into the padding
behind its section. DDisasm gives it as a plain number, or, if the next section
starts in between, as a label in that section. A rewrite moves the sections:
the number stays, and the next layout makes the symbol a label at whatever is
at this address by then. So the section gets the bytes up to the symbol while
the addresses are still those of the input. The symbol then moves with its
section and keeps its distance to the bytes in front of it.
"""
from collections import defaultdict

import gtirb

SHN_LORESERVE, SHN_ABS = 0xff00, 0xfff1
# How far behind its section a symbol is still taken for one in the padding: the largest page size.
MAX_PADDING = 0x10000


def _address(symbol):
    if symbol.value is not None:
        return symbol.value
    block = symbol.referent
    if not isinstance(block, gtirb.ByteBlock) or block.address is None:
        return None
    return block.address + (block.size if symbol.at_end else 0)


def _last_intervals(module, info):
    """{section number of the ELF file: the last interval of the section}, by the symbols that are in a block."""
    sized, others = defaultdict(set), defaultdict(set)
    for symbol, attributes in info.items():
        if isinstance(symbol, gtirb.Symbol) and isinstance(symbol.referent, gtirb.ByteBlock) and not symbol.at_end:
            (sized if attributes[0] else others)[attributes[4]].add(symbol.referent.section)
    result = {}
    for number in {*sized, *others}:
        sections = sized.get(number) or others[number]  # an object with a size is in its section for certain
        if len(sections) == 1:
            intervals = [interval for interval in next(iter(sections)).byte_intervals if interval.address is not None]
            if intervals:
                result[number] = max(intervals, key=lambda interval: interval.address + interval.size)
    return result


def _append_padding(interval, size):
    block = gtirb.DataBlock(offset=interval.size, size=size)
    initialized = interval.initialized_size == interval.size
    interval.size += size
    if initialized:
        interval.initialized_size = interval.size
    block.byte_interval = interval
    return block


def keep_padding_before_symbols(module: gtirb.Module) -> int:
    """Give sections the padding that symbols of the input lie in; the number of symbols that got a place in it.

    Before anything moves: the addresses have to be those of the input. Absolute and thread-local symbols are
    numbers and stay so.
    """
    table = module.aux_data.get("elfSymbolInfo")
    if table is None:
        return 0
    info, last = table.data, None
    places, left = defaultdict(list), []
    for symbol, (_, kind, _, _, number) in list(info.items()):
        if not isinstance(symbol, gtirb.Symbol) or not 0 < number < SHN_LORESERVE or kind == "TLS":
            continue
        address = _address(symbol)
        if address is None:
            continue
        if last is None:
            last = _last_intervals(module, info)
        outside = symbol.value is not None and not any(
            True for near in (address, address - 1) for _ in module.byte_intervals_on(near))
        own = last.get(number)
        if own is None and outside:
            # The lift leaves out empty sections, such as .tm_clone_table with __TMC_END__. Take the one in front.
            own = max((interval for interval in module.byte_intervals
                       if interval.address is not None and interval.address + interval.size < address),
                      key=lambda interval: interval.address + interval.size, default=None)
        if own is not None and 0 < address - own.address - own.size <= MAX_PADDING:
            places[own, address].append(symbol)
        elif outside:
            left.append(symbol)
    if left:
        used = {symbol for interval in module.byte_intervals for expression in interval.symbolic_expressions.values()
                for symbol in expression.symbols}
        for symbol in sorted(left, key=lambda symbol: (symbol.value, symbol.name)):
            if symbol in used:
                raise ValueError(f"the program uses the symbol {symbol.name} at {symbol.value:#x}, which is neither in "
                                 "a section nor right behind one; its address in the rewritten program is unknown")
            info[symbol] = (*info[symbol][:4], SHN_ABS)  # no later layout makes it a label
    for (interval, address), symbols in sorted(places.items(), key=lambda place: place[0][1]):
        # With them, the labels that DDisasm made for the same address, which have no section number.
        symbols += [symbol for symbol in module.symbols
                    if symbol.value == address and info.get(symbol, (0, "", "LOCAL", "", 0))[2:5:2] == ("LOCAL", 0)]
        block = _append_padding(interval, address - interval.address - interval.size)
        for symbol in symbols:
            symbol.referent = block
            symbol.at_end = True
    return sum(map(len, places.values()))
