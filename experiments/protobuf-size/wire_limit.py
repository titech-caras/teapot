"""Probe protobuf's Module copy boundary with one archival lift and synthetic labels."""
import json
import resource
import sys
from pathlib import Path

from google.protobuf import __version__ as protobuf_version
from google.protobuf.internal import api_implementation
from google.protobuf.message import DecodeError
from gtirb.proto import IR_pb2

path, target, output = sys.argv[1:4]
target = int(target)
ir = IR_pb2.IR()
with open(path, 'rb') as stream:
    assert stream.read(8) == b'GTIRB\0\0\x04'
    ir.ParseFromString(stream.read())
module = ir.modules[0]
module.ClearField('aux_data')
for section in module.sections:
    for interval in section.byte_intervals:
        interval.ClearField('contents')
        interval.ClearField('symbolic_expressions')
original_size = module.ByteSize()
# Fixed-width identifiers and names make the wire cost of every synthetic
# absolute symbol identical. Use long ASCII labels to bound the object count.
prefix = 'size_test_' + 's' * 8192
before = len(module.symbols)
def add_symbol(index):
    record = module.symbols.add()
    record.uuid = b'wiretest' + index.to_bytes(8, 'big')
    record.name = prefix + format(index, '016x')
    record.value = 0
add_symbol(0)
unit = module.ByteSize() - original_size
count = (target - original_size + unit - 1) // unit
assert count >= 1
for i in range(1,count):
    add_symbol(i)
# ByteSize may itself be limited in some protobuf backends. Derive the exact
# sum from one measured field and verify it on a serializable control.
wire_bytes = original_size + count * unit
result = dict(input=module.name, original_size=original_size, original_symbols=before,
              synthetic_symbols=count, symbol_wire_bytes=unit, module_wire_bytes=wire_bytes,
              protobuf=protobuf_version, implementation=api_implementation.Type())
other = IR_pb2.IR()
try:
    other.modules.extend(m for m in (module,))
    result['copy'] = 'success'
    assert other.modules[0].ByteSize() == wire_bytes
except DecodeError as error:
    result['copy'] = type(error).__name__
    result['message'] = str(error)
if len(sys.argv) > 4 and sys.argv[4] == 'readback' and result['copy'] == 'success':
    from google.protobuf.message import EncodeError
    try:
        wire = other.SerializeToString()
        result['encoded_ir_bytes'] = len(wire)
        del other, module, ir
        decoded = IR_pb2.IR()
        decoded.ParseFromString(wire)
        result['readback'] = 'success'
        result['decoded_module_bytes'] = decoded.modules[0].ByteSize()
    except (EncodeError, DecodeError, ValueError, OverflowError) as error:
        result['readback'] = type(error).__name__
        result['readback_message'] = str(error)
result['peak_rss_kib'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
Path(output).write_text(json.dumps(result, indent=2)+'\n')
print(json.dumps(result), flush=True)
