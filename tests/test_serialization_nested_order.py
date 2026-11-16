"""Nested set insertion order must not change the printer's alias order."""
import copy
import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gtirb.proto.IR_pb2 import IR as IRMessage

from teapot.utils.serialization import save_protobuf_ordered
from test_serialization_section_order import fixture


def permute_blocks(message, seed):
    for module in message.modules:
        for section in module.sections:
            for interval in section.byte_intervals:
                order = list(range(len(interval.blocks)))
                random.Random(seed).shuffle(order)
                ranks = {
                    getattr(block, block.WhichOneof("value")).uuid: rank
                    for block, rank in zip(interval.blocks, order)
                }
                interval.blocks.sort(key=lambda block: ranks[
                    getattr(block, block.WhichOneof("value")).uuid])


class NestedSerializationOrderTests(unittest.TestCase):
    def test_export_order_is_independent_of_block_set_iteration(self):
        ir = fixture()
        expected = ir._to_protobuf()
        payloads = {
            getattr(block, block.WhichOneof("value")).uuid: copy.deepcopy(block)
            for module in expected.modules
            for section in module.sections
            for interval in section.byte_intervals
            for block in interval.blocks
        }
        orders = []
        with tempfile.TemporaryDirectory() as directory:
            for seed in range(4):
                message = ir._to_protobuf()
                permute_blocks(message, seed)
                path = Path(directory) / f"{seed}.gtirb"
                with patch.object(ir, "_to_protobuf", return_value=message):
                    save_protobuf_ordered(ir, path)
                actual = IRMessage()
                actual.ParseFromString(path.read_bytes()[8:])
                blocks = [block for module in actual.modules
                          for section in module.sections
                          for interval in section.byte_intervals
                          for block in interval.blocks]
                identities = [getattr(block, block.WhichOneof("value")).uuid
                              for block in blocks]
                self.assertEqual(dict(zip(identities, blocks)), payloads)
                orders.append(identities)
        for order in orders[1:]:
            self.assertEqual(orders[0], order,
                             "export depends on identity-hashed block set order")
        self.assertEqual(ir._to_protobuf(), expected)

    @unittest.skipUnless(shutil.which("gtirb-pprinter"), "gtirb-pprinter required")
    def test_permuted_block_insertion_has_identical_printer_output(self):
        ir = fixture()
        outputs = []
        with tempfile.TemporaryDirectory() as directory:
            for seed in range(4):
                message = ir._to_protobuf()
                permute_blocks(message, seed)
                path = Path(directory) / f"{seed}.gtirb"
                listing = Path(directory) / f"{seed}.S"
                with patch.object(ir, "_to_protobuf", return_value=message):
                    save_protobuf_ordered(ir, path)
                result = subprocess.run(
                    ["gtirb-pprinter", "--ir", str(path), "--asm", str(listing), "--layout"],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append(listing.read_bytes())
            # Compare literal assembly, without normalizing alias declarations.
            for output in outputs[1:]:
                self.assertEqual(outputs[0], output)


if __name__ == "__main__":
    unittest.main()
