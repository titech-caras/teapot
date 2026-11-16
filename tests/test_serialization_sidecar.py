"""Large final printer inputs preserve expressions without oversized protobufs."""
import gzip
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import uuid

import gtirb
from gtirb.proto.IR_pb2 import IR as IRMessage
from google.protobuf.message import DecodeError

from teapot.utils.serialization import save_pprinter_input, save_protobuf_ordered


def fixture():
    m = gtirb.Module(name='large-expression-test', isa=gtirb.Module.ISA.X64,
                     file_format=gtirb.Module.FileFormat.ELF,
                     byte_order=gtirb.Module.ByteOrder.Little)
    ir = gtirb.IR(modules=[m])
    s = gtirb.Section(name='.text', module=m, flags={gtirb.Section.Flag.Readable,
        gtirb.Section.Flag.Executable, gtirb.Section.Flag.Loaded,
        gtirb.Section.Flag.Initialized})
    bi = gtirb.ByteInterval(address=0x1000, contents=bytes(32), section=s)
    block = gtirb.CodeBlock(offset=0, size=16, byte_interval=bi)
    data = gtirb.DataBlock(offset=16, size=16, byte_interval=bi)
    a = gtirb.Symbol(name='a', payload=block, module=m)
    b = gtirb.Symbol(name='b', payload=data, module=m)
    bi.symbolic_expressions[1] = gtirb.SymAddrConst(-8, a,
        {gtirb.SymbolicExpression.Attribute.PCREL})
    bi.symbolic_expressions[16] = gtirb.SymAddrAddr(4, -12, b, a,
        {gtirb.SymbolicExpression.Attribute.GOT})
    m.aux_data['symbolicExpressionSizes'] = gtirb.AuxData(
        {gtirb.Offset(bi, 16): 4}, 'mapping<Offset,uint64_t>')
    return ir


def restore(ir, sidecar):
    def read(fmt, stream):
        return struct.unpack(fmt, stream.read(struct.calcsize(fmt)))
    with gzip.open(sidecar, 'rb') as f:
        assert f.read(8) == b'GTIRBSE1'
        groups, total = read('<QQ', f)
        count = 0
        for _ in range(groups):
            bi = ir.get_by_uuid(uuid.UUID(bytes=f.read(16)))
            records, = read('<Q', f)
            for _ in range(records):
                offset, kind, has_size, nattrs, size, addend = read('<QBBHQq', f)
                assert not has_size and size == 0
                scale = read('<q', f)[0] if kind else None
                syms = [ir.get_by_uuid(uuid.UUID(bytes=f.read(16)))
                        for _ in range(2 if kind else 1)]
                attrs = {gtirb.SymbolicExpression.Attribute(v)
                         for v in read('<' + 'H' * nattrs, f)}
                bi.symbolic_expressions[offset] = (gtirb.SymAddrAddr(scale, addend, *syms, attrs)
                    if kind else gtirb.SymAddrConst(addend, syms[0], attrs))
                count += 1
        assert count == total and f.read() == b''


class SidecarSerializationTests(unittest.TestCase):
    def test_normal_input_is_byte_identical_and_not_mutated(self):
        ir = fixture()
        before = ir._to_protobuf()
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d)/'old.gtirb', Path(d)/'new.gtirb'
            save_protobuf_ordered(ir, a)
            result, sidecar = save_pprinter_input(ir, b)
            self.assertEqual((result, sidecar), (b, None))
            self.assertEqual(a.read_bytes(), b.read_bytes())
            self.assertEqual(before, ir._to_protobuf())

    def test_sidecar_restores_exact_expressions_bytes_auxdata_and_uuids(self):
        ir = fixture()
        with tempfile.TemporaryDirectory() as d:
            original = Path(d)/'instrumented.gtirb'
            expected = Path(d)/'expected.gtirb'
            save_protobuf_ordered(ir, expected)
            compact, sidecar = save_pprinter_input(ir, original, max_estimated_bytes=0)
            self.assertFalse(original.exists())  # Partial IR cannot masquerade as a complete cache IR.
            self.assertEqual(compact.name, 'instrumented.print.gtirb')
            self.assertFalse(any(bi.symbolic_expressions for m in ir.modules
                                 for s in m.sections for bi in s.byte_intervals))
            loaded = gtirb.IR.load_protobuf(compact)
            restore(loaded, sidecar)
            restored = Path(d)/'restored.gtirb'
            save_protobuf_ordered(loaded, restored)
            messages = []
            for path in (expected, restored):
                message = IRMessage()
                message.ParseFromString(path.read_bytes()[8:])
                # GTIRB block sets do not promise an insertion order after load.
                for module in message.modules:
                    for section in module.sections:
                        section.section_flags.sort()
                        for interval in section.byte_intervals:
                            interval.blocks.sort(key=lambda b: (b.offset, b.code.uuid, b.data.uuid))
                messages.append(message)
            self.assertEqual(*messages)

    def test_does_not_build_the_oversized_protobuf(self):
        ir = fixture()
        original = ir._to_protobuf
        def bounded():
            if any(bi.symbolic_expressions for m in ir.modules for s in m.sections
                   for bi in s.byte_intervals):
                raise DecodeError('oversized ByteInterval')
            return original()
        with tempfile.TemporaryDirectory() as d, patch.object(ir, '_to_protobuf', bounded):
            with self.assertRaises(DecodeError):
                save_protobuf_ordered(ir, Path(d)/'old.gtirb')
            compact, sidecar = save_pprinter_input(ir, Path(d)/'new.gtirb', max_estimated_bytes=0)
            self.assertTrue(compact.exists() and sidecar.exists())

    def test_sidecar_encoding_is_deterministic(self):
        ir = fixture()
        with tempfile.TemporaryDirectory() as d:
            values = []
            for i in range(2):
                # Reload the same UUID-bearing input for both terminal exports.
                path = Path(d)/'input.gtirb'
                if not path.exists():ir.save_protobuf(path)
                loaded = gtirb.IR.load_protobuf(path)
                _, sidecar = save_pprinter_input(loaded, Path(d)/f'{i}.gtirb', max_estimated_bytes=0)
                values.append(sidecar.read_bytes())
            self.assertEqual(*values)

if __name__ == '__main__':
    unittest.main()
