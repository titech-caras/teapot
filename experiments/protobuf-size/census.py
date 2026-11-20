"""Measure the encoded sizes of GTIRB fields on an in-memory copy of a lift."""
import hashlib
import json
import sys
from pathlib import Path

from gtirb.proto import IR_pb2


def length_field(tag, size):
    """Total bytes of one length-delimited field, including key and length."""
    return ((tag << 3 | 2).bit_length() + 6) // 7 + max(1, (size.bit_length() + 6) // 7) + size


def summarize(path):
    ir = IR_pb2.IR()
    with path.open('rb') as stream:
        header = stream.read(8)
        assert header == b'GTIRB\0\0\x04'
        data = stream.read()
    digest = hashlib.sha256(header)
    digest.update(data)
    ir.ParseFromString(data)
    del data
    assert len(ir.modules) == 1
    module = ir.modules[0]
    for container in (ir, module):
        container.ClearField('aux_data')
    original_edges = len(ir.cfg.edges)
    ir.cfg.ClearField('edges')
    sections = []
    for section in module.sections:
        row = dict(name=section.name, intervals=len(section.byte_intervals),
                   code=0, data=0, code_bytes=0, data_bytes=0, contents=0,
                   interval_bytes=0, expressions=0)
        for interval in section.byte_intervals:
            row['contents'] += len(interval.contents)
            row['expressions'] += len(interval.symbolic_expressions)
            interval.ClearField('contents')
            interval.ClearField('symbolic_expressions')
            for block in interval.blocks:
                which = block.WhichOneof('value')
                row[which] += 1
                row[which + '_bytes'] += length_field(2, block.ByteSize())
            row['interval_bytes'] += length_field(5, interval.ByteSize())
        row['section_bytes'] = length_field(12, section.ByteSize())
        row['section_overhead'] = row['section_bytes'] - row['interval_bytes']
        row['interval_overhead'] = row['interval_bytes'] - row['code_bytes'] - row['data_bytes']
        sections.append(row)
    symbols = sum(length_field(9, s.ByteSize()) for s in module.symbols)
    proxies = sum(length_field(16, b.ByteSize()) for b in module.proxies)
    residual = module.ByteSize()
    sections.sort(key=lambda s: -s['section_bytes'])
    section_bytes = sum(s['section_bytes'] for s in sections)
    code = sum(s['code'] for s in sections)
    # Python GTIRB regenerates CFG vertices from all code blocks and proxies.
    vertices = code + len(module.proxies)
    return dict(name=module.name, sha256=digest.hexdigest(), sections=sections,
                file_bytes=path.stat().st_size, residual_module=residual,
                symbols=len(module.symbols), symbol_bytes=symbols,
                proxies=len(module.proxies), proxy_bytes=proxies,
                module_other=residual-symbols-proxies-section_bytes,
                original_cfg_edges=original_edges, encoded_cfg_vertices=len(ir.cfg.vertices),
                residual_cfg_vertices=vertices, residual_cfg_bytes=length_field(7, 18*vertices),
                counts={k:sum(s[k] for s in sections) for k in sections[0] if k!='name'})


if __name__ == '__main__':
    result = summarize(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result, indent=2) + '\n')
