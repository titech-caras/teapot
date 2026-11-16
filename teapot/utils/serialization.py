"""Helpers for reducing post-rewrite GTIRB serialization overhead."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import os
import gzip
from pathlib import Path
import struct
from typing import Iterable, Union

import gtirb
from gtirb.ir import GTIRB_MAGIC_CHARS
from gtirb.version import PROTOBUF_VERSION

from teapot.utils.dependencies import require_inspected


@dataclass(frozen=True)
class CompactStats:
    cfg_edges_removed: int
    symbolic_sizes_before: int
    symbolic_sizes_after: int
    code_only_sizes_removed: int


def _merged_spans(
    blocks: Iterable[gtirb.ByteBlock],
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    spans = sorted(
        (block.offset, block.offset + block.size)
        for block in blocks
        if block.size > 0
    )
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return tuple(span[0] for span in merged), tuple(span[1] for span in merged)


def _contains(
    starts: tuple[int, ...], ends: tuple[int, ...], offset: int
) -> bool:
    index = bisect_right(starts, offset) - 1
    return index >= 0 and offset < ends[index]


def compact_for_pprinter(ir: gtirb.IR) -> CompactStats:
    """Drop analysis-only metadata after rewriting is complete.

    The pretty-printer does not consume CFG edges.  It needs explicit symbolic
    expression widths for data, but code expressions are decoded from their
    instructions.  Entries outside every block are retained conservatively,
    and data wins when code and data overlap.
    """

    cfg_edges_removed = len(ir.cfg)
    ir.cfg.clear()

    symbolic_sizes_before = 0
    symbolic_sizes_after = 0
    code_only_sizes_removed = 0

    for module in ir.modules:
        spans: dict[
            int,
            tuple[
                tuple[int, ...],
                tuple[int, ...],
                tuple[int, ...],
                tuple[int, ...],
            ],
        ] = {}
        for section in module.sections:
            for interval in section.byte_intervals:
                data_starts, data_ends = _merged_spans(
                    block
                    for block in interval.blocks
                    if isinstance(block, gtirb.DataBlock)
                )
                code_starts, code_ends = _merged_spans(
                    block
                    for block in interval.blocks
                    if isinstance(block, gtirb.CodeBlock)
                )
                spans[id(interval)] = (
                    data_starts,
                    data_ends,
                    code_starts,
                    code_ends,
                )

        aux = module.aux_data.get("symbolicExpressionSizes")
        if aux is None:
            continue
        sizes = aux.data
        symbolic_sizes_before += len(sizes)
        retained = {}
        for key, size in sizes.items():
            interval_spans = spans.get(id(key.element_id))
            if interval_spans is None:
                retained[key] = size
                continue
            data_starts, data_ends, code_starts, code_ends = interval_spans
            displacement = key.displacement
            in_data = _contains(data_starts, data_ends, displacement)
            in_code = _contains(code_starts, code_ends, displacement)
            if in_code and not in_data:
                code_only_sizes_removed += 1
            else:
                retained[key] = size
        # Rewriting wraps offset tables in OffsetMapping. MutableMapping.clear
        # removes one Offset at a time, which is prohibitively slow for large
        # transformed modules. The rewrite pipeline is finished at this point,
        # so replace the completed aux-data value atomically instead.
        aux.data = retained
        symbolic_sizes_after += len(retained)

    return CompactStats(
        cfg_edges_removed=cfg_edges_removed,
        symbolic_sizes_before=symbolic_sizes_before,
        symbolic_sizes_after=symbolic_sizes_after,
        code_only_sizes_removed=code_only_sizes_removed,
    )


def _symbol_order(symbol: gtirb.Symbol):
    referent = symbol.referent
    if isinstance(referent, gtirb.ByteBlock):
        address = referent.address
        if address is not None and symbol.at_end:
            address += referent.size
    else:
        address = symbol.value
    return (symbol.name, address is None, address or 0, symbol.at_end, type(referent).__name__,
            symbol.uuid.bytes)


def _serialized_block_order(block):
    kind = block.WhichOneof("value")
    payload = getattr(block, kind)
    return (block.offset, kind, payload.size, payload.uuid)


def save_protobuf_ordered(ir: gtirb.IR, path: Union[str, "os.PathLike[str]"]) -> None:
    """IR.save_protobuf, with sections, intervals, blocks and symbols ordered.

    gtirb writes a module's symbols in the order of a set hashed by identity,
    which changes from process to process. The printer prints the labels of
    one block in that order (C1/C2 constructors, .localalias), so it changed
    the assembly. Order by name, then position; only the order differs from
    IR.save_protobuf, whose private message builder and header this repeats
    (checked: teapot/utils/dependencies.py).

    Sections are also an identity-hashed set. Their serialized insertion order
    affects the C++ loader's allocation order and the printer's referent-index
    enumeration after relayout, even with name-sorted symbols. Keep that input
    order fixed too; this does not change section addresses, contents or UUIDs.
    Teapot-generated sections have unique names. Position and UUID break ties
    for same-named input sections, whose input UUIDs are preserved.
    """
    require_inspected("gtirb")
    message = ir._to_protobuf()
    keys = {symbol.uuid.bytes: _symbol_order(symbol) for module in ir.modules for symbol in module.symbols}
    section_keys = {section.uuid.bytes: (
        section.name, section.address is None, section.address or 0, section.uuid.bytes)
        for module in ir.modules for section in module.sections}
    for module in message.modules:
        module.sections.sort(key=lambda section: section_keys[section.uuid])
        module.symbols.sort(key=lambda symbol: keys[symbol.uuid])
        # These nested collections are also identity-hashed sets. Their load
        # order determines C++ block allocation order, hence the referent-index
        # order used to print aliases after relayout. Sort the existing message
        # in place; leave the graph, payloads and all layout addresses unchanged.
        for section in module.sections:
            section.byte_intervals.sort(key=lambda interval: (
                not interval.has_address, interval.address, interval.size,
                interval.uuid))
            for interval in section.byte_intervals:
                interval.blocks.sort(key=_serialized_block_order)
    with open(path, "wb") as stream:
        stream.write(GTIRB_MAGIC_CHARS + b"\0\0" + PROTOBUF_VERSION.to_bytes(1, byteorder="little"))
        stream.write(message.SerializeToString())


def save_pprinter_input(ir: gtirb.IR, path: Union[str, "os.PathLike[str]"],
                        *, max_estimated_bytes: int = 1 << 30) -> tuple[Path, Path | None]:
    """Terminal export, using the pinned printer's sidecar for large expressions.

    Ordinary IRs use exactly the existing serializer. For large IRs, stream the
    expression maps separately rather than constructing a protobuf message over
    its signed 32-bit size limit. The printer restores these exact expressions
    before layout. On this path the Python maps are consumed to avoid retaining
    them alongside the printer's restored maps. Blocks, symbols, interval bytes,
    addresses and aux data stay unchanged; subsequent rewriting is not allowed.
    The partial protobuf has a distinct name and must be used with its sidecar.
    """
    require_inspected("gtirb")
    path = Path(path)
    intervals = [bi for m in ir.modules for s in m.sections for bi in s.byte_intervals]
    # Conservative preflight; avoid a giant temporary protobuf merely to measure
    # it. The estimate also includes small per-block and per-expression records.
    estimated = sum(len(bi.contents) + 64 * len(bi.blocks) +
                    128 * len(bi.symbolic_expressions) for bi in intervals)
    if estimated < max_estimated_bytes:
        save_protobuf_ordered(ir, path)
        return path, None
    groups = [bi for bi in intervals if bi.symbolic_expressions]
    if not groups:
        raise ValueError("oversized printer IR without expressions to externalize")
    sidecar = path.with_suffix(".symbolic-expressions.gz")
    compact = path.with_suffix(".print.gtirb")
    count = sum(len(bi.symbolic_expressions) for bi in groups)
    print(f"[teapot] printer sidecar: {count} expressions; "
          f"{sum(len(bi.contents) for bi in intervals)} interval bytes; "
          f"largest interval {max(len(bi.contents) for bi in intervals)} bytes", flush=True)
    with sidecar.open("wb") as raw, gzip.GzipFile(
            fileobj=raw, mode="wb", filename="", mtime=0, compresslevel=1) as stream:
        stream.write(b"GTIRBSE1" + struct.pack("<QQ", len(groups), count))
        for bi in groups:
            stream.write(bi.uuid.bytes + struct.pack("<Q", len(bi.symbolic_expressions)))
            # Never sort/copy a potentially hundred-million-entry dictionary.
            # The C++ reader restores entries by offset, independently of order.
            for offset, expr in bi.symbolic_expressions.items():
                attrs = sorted(a.value if hasattr(a, "value") else a for a in expr.attributes)
                if isinstance(expr, gtirb.SymAddrConst):
                    kind, payload = 0, expr.symbol.uuid.bytes
                elif isinstance(expr, gtirb.SymAddrAddr):
                    kind = 1
                    payload = struct.pack("<q", expr.scale) + expr.symbol1.uuid.bytes + expr.symbol2.uuid.bytes
                else:
                    raise TypeError("unsupported sidecar symbolic expression")
                # Widths remain in symbolicExpressionSizes in the compact IR.
                stream.write(struct.pack("<QBBHQq", offset, kind, 0, len(attrs), 0, expr.offset))
                stream.write(payload)
                stream.write(struct.pack("<" + "H" * len(attrs), *attrs))
            bi.symbolic_expressions = {}
    save_protobuf_ordered(ir, compact)
    return compact, sidecar
