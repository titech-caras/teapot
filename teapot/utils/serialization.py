"""Helpers for reducing post-rewrite GTIRB serialization overhead."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import json
import os
import gzip
from pathlib import Path
import struct
from typing import Iterable, Union

import gtirb
from google.protobuf.message import DecodeError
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
            section.section_flags.sort()  # these two are sets of enum members, which hash by their names
            section.byte_intervals.sort(key=lambda interval: (
                not interval.has_address, interval.address, interval.size,
                interval.uuid))
            for interval in section.byte_intervals:
                interval.blocks.sort(key=_serialized_block_order)
                for expression in interval.symbolic_expressions.values():
                    if len(expression.attribute_flags) > 1:
                        expression.attribute_flags.sort()
    with open(path, "wb") as stream:
        stream.write(GTIRB_MAGIC_CHARS + b"\0\0" + PROTOBUF_VERSION.to_bytes(1, byteorder="little"))
        stream.write(message.SerializeToString(deterministic=True))  # maps in the order of their keys


def _log_printer_structure(module: gtirb.Module) -> None:
    block_count = sum(len(interval.blocks) for interval in module.byte_intervals)
    code_count = sum(1 for _ in module.code_blocks)
    data_count = block_count - code_count
    symbol_count = len(module.symbols)
    proxy_count = len(module.proxies)

    # A symbol with a referent carries two UUIDs plus field framing. Most
    # framed block records use 28–29 bytes. The name,
    # offset and size encodings vary, so these figures are diagnostic only.
    estimated = {
        "symbols": 40 * symbol_count + sum(len(s.name.encode("utf-8")) for s in module.symbols),
        "code_blocks": 29 * code_count,
        "data_blocks": 28 * data_count,
        "proxies": 21 * proxy_count,
    }
    record = {
        "module": module.name,
        "symbols": symbol_count,
        "code_blocks": code_count,
        "data_blocks": data_count,
        "proxies": proxy_count,
        "estimated_wire_bytes": estimated,
        "estimated_structure_bytes": sum(estimated.values()),
    }
    print("[teapot] printer structure " + json.dumps(record), flush=True)


def save_pprinter_input(ir: gtirb.IR, path: Union[str, "os.PathLike[str]"],
                        *, max_estimated_bytes: int = 1 << 30,
                        max_protobuf_bytes: int | None = None,
                        stream_symbols: bool = False) -> tuple[Path, Path | None]:
    """Terminal export, using the pinned printer's sidecar for large expressions.

    Ordinary IRs use exactly the existing serializer. For large IRs, stream the
    expression maps separately rather than constructing a protobuf message over
    its signed 32-bit size limit. The printer restores these exact expressions
    before layout. If the residual Module is also oversized, interval contents
    and opaque AuxData travel in a second streaming payload, restored by the
    Teapot-owned loader bridge before the unchanged printer reads expressions.
    If even that Module is oversized, its symbols follow in the payload too
    (stream_symbols forces this, for tests).
    Python expression maps are consumed; contents and AuxData are retained for
    RV post-print processing. Blocks, symbols, UUIDs and addresses are unchanged.
    The partial protobuf requires its sidecars; subsequent rewriting is forbidden.
    """
    require_inspected("gtirb")
    path = Path(path)
    for module in ir.modules:
        _log_printer_structure(module)
    intervals = [bi for m in ir.modules for s in m.sections for bi in s.byte_intervals]
    # Conservative preflight; avoid a giant temporary protobuf merely to measure
    # it. The estimate also includes small per-block and per-expression records.
    estimated = sum(len(bi.contents) + 64 * len(bi.blocks) +
                    128 * len(bi.symbolic_expressions) for bi in intervals)
    if estimated < max_estimated_bytes:
        try:
            save_protobuf_ordered(ir, path)
            return path, None
        except DecodeError:
            # A large auxiliary table can evade the cheap structural estimate.
            pass
    groups = [bi for bi in intervals if bi.symbolic_expressions]
    sidecar = path.with_suffix(".symbolic-expressions.gz")
    compact = path.with_suffix(".print.gtirb")
    count = sum(len(bi.symbolic_expressions) for bi in groups)
    print(f"[teapot] printer sidecar: {count} expressions; "
          f"{sum(len(bi.contents) for bi in intervals)} interval bytes; "
          f"largest interval {max((len(bi.contents) for bi in intervals), default=0)} bytes", flush=True)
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
    residual = sum(len(bi.contents) + 64 * len(bi.blocks) for bi in intervals)
    # Try the historical export first for every ordinarily serializable Module.
    # Allocation changes in the bridge may reorder co-located labels, so using
    # an estimate alone here would weaken under-limit byte identity.
    if max_protobuf_bytes is None or residual < max_protobuf_bytes:
        try:
            save_protobuf_ordered(ir, compact)
            return compact, sidecar
        except DecodeError:
            # Module aggregates (not just individual intervals) have a 2GiB cap.
            pass
    contents, auxiliary = _save_printer_payload(ir, compact.with_suffix('.payload'), intervals)
    detached = []
    try:
        if not stream_symbols:
            try:
                save_protobuf_ordered(ir, compact)
                return compact, sidecar
            except DecodeError:
                pass
        # Symbols are the largest structural field left (gem5 GCC x64 lift:
        # 41.5 of 86 MB). Blocks, proxies and sections stay in protobuf.
        detached = _append_printer_symbols(ir, compact.with_suffix('.payload'))
        save_protobuf_ordered(ir, compact)
    finally:
        # The component emitter still consumes RV fault-scope metadata/bytes.
        for module, symbols in detached:module.symbols.update(symbols)
        for bi, data in contents:bi.contents=data
        for container, data in auxiliary:container.aux_data=data
    return compact, sidecar


def _append_printer_symbols(ir, path):
    """Append each Module's symbols to the payload as framed protobuf Symbols.

    Written in save_protobuf_ordered's order. The loader bridge adds them in
    file order, which is the insertion order the native loader would use.
    Symbols are detached from their Modules; the caller re-adds them.
    """
    detached = []
    with path.open('ab') as stream:
        stream.write(b'GTIRBSY1' + struct.pack('<Q', len(ir.modules)))
        for module in ir.modules:
            symbols = sorted(module.symbols, key=_symbol_order)
            stream.write(module.uuid.bytes + struct.pack('<Q', len(symbols)))
            for symbol in symbols:
                data = symbol._to_protobuf().SerializeToString()
                stream.write(struct.pack('<Q', len(data)) + data)
            for symbol in symbols:
                module.symbols.discard(symbol)
            detached.append((module, symbols))
    return detached


def _save_printer_payload(ir, path, intervals):
    """Stream bytes and all AuxData outside protobuf; terminal export only.

    Restored by the Teapot-owned loader before the unchanged printer restores
    expressions. UUIDs, block extents, encoded AuxData and initialized bytes are
    exact. No large AuxData protobuf is created, even for one table above2GiB.
    """
    containers = [ir, *ir.modules]
    contents = [(bi,bi.contents) for bi in intervals]
    auxiliary = [(container,container.aux_data) for container in containers]
    def number(stream, value): stream.write(struct.pack('<Q', value))
    def text(stream, value):
        encoded=value.encode('utf-8');number(stream,len(encoded));stream.write(encoded)
    with path.open('wb') as stream:
        stream.write(b'GTIRBPL1');number(stream,len(intervals))
        for bi in intervals:
            stream.write(bi.uuid.bytes);number(stream,len(bi.contents))
            stream.write(bi.contents);bi.contents=bytearray()
        number(stream,len(containers))
        for container in containers:
            stream.write(container.uuid.bytes);number(stream,len(container.aux_data))
            for name,aux in container.aux_data.items():
                text(stream,name);text(stream,aux.type_name);length_at=stream.tell();number(stream,0);start=stream.tell()
                lazy=aux._lazy_container
                if lazy is not None and lazy.type_name==aux.type_name:
                    stream.write(lazy.get_raw_data())
                else:
                    gtirb.AuxData.serializer.encode(stream,aux.data,aux.type_name)
                end=stream.tell();stream.seek(length_at);number(stream,end-start);stream.seek(end)
            container.aux_data={}
    return contents, auxiliary
