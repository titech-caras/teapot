"""The same input gives the same output, byte for byte.

gtirb hashes a node by its address in memory and gives a new node a random
UUID. A set of nodes then has another order in every run, and with it the
order in which a rewrite splits, creates, numbers and names things. So here a
node hashes by its UUID, and the UUIDs of new nodes follow from the input.

The hash of gtirb.node.Node and the uuid4 that gtirb.node calls are private
parts of gtirb; requirements.txt names the exact version.

The hash has to be set before the first node is in a set or a dictionary:
teapot/__init__.py imports this module, so import teapot before you make nodes.
"""
import random
from uuid import UUID

import gtirb
import gtirb.node


def _hash(node):
    return node.uuid.int


gtirb.node.Node.__hash__ = _hash


def load_ir(path) -> gtirb.IR:
    """gtirb.IR.load_protobuf for a rewrite: the UUIDs of all nodes created after it follow from this file."""
    ir = gtirb.IR.load_protobuf(path)
    stream = random.Random(ir.uuid.int)
    gtirb.node.uuid4 = lambda: UUID(int=stream.getrandbits(128), version=4)
    return ir
