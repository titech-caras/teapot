import unittest
import uuid
from unittest import mock

import gtirb

from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.passes.common.aarch64_relax_conditional_branches_pass import (
    AArch64RelaxConditionalBranchesPass,
    _Replacement,
)


def build_layout_growth_case():
    module = gtirb.Module(
        name="aarch64-layout-growth",
        isa=gtirb.Module.ISA.ARM64,
        file_format=gtirb.Module.FileFormat.ELF,
        byte_order=gtirb.Module.ByteOrder.Little,
    )
    section = gtirb.Section(
        name=".text",
        flags={gtirb.Section.Flag.Executable, gtirb.Section.Flag.Readable},
        module=module,
    )
    # The internal BL is initially in range.  Three external BL veneers grow
    # by eight bytes each during iteration one, moving the internal target past
    # the deliberately small test range.  A fixed-point driver must discover
    # and relax that internal call during iteration two.
    interval = gtirb.ByteInterval(
        address=0x400000,
        contents=(0x94000000).to_bytes(4, "little") * 4
        + (0xD65F03C0).to_bytes(4, "little"),
        section=section,
    )
    blocks = [
        gtirb.CodeBlock(size=4, offset=offset, byte_interval=interval)
        for offset in range(0, 20, 4)
    ]
    target_symbol = gtirb.Symbol(
        name="internal_target", payload=blocks[-1], module=module
    )
    interval.symbolic_expressions[0] = gtirb.SymAddrConst(
        0, target_symbol, set()
    )
    for index, offset in enumerate((4, 8, 12)):
        proxy = gtirb.ProxyBlock(module=module)
        symbol = gtirb.Symbol(
            name=f"external_{index}", payload=proxy, module=module
        )
        interval.symbolic_expressions[offset] = gtirb.SymAddrConst(
            0, symbol, {gtirb.SymbolicExpression.Attribute.PLT}
        )
    module.aux_data["symbolicExpressionSizes"] = gtirb.AuxData(
        type_name="mapping<Offset,uint64_t>",
        data={gtirb.Offset(interval, offset): 4 for offset in (0, 4, 8, 12)},
    )
    module.aux_data["functionEntries"] = gtirb.AuxData(
        type_name="mapping<UUID,set<UUID>>",
        data={uuid.uuid4(): {blocks[-1]}},
    )
    return module, interval, blocks


def build_skip_case():
    """b.eq target with no fallthrough edge, so relaxing it creates a skip label."""
    module = gtirb.Module(
        name="aarch64-skip-label",
        isa=gtirb.Module.ISA.ARM64,
        file_format=gtirb.Module.FileFormat.ELF,
        byte_order=gtirb.Module.ByteOrder.Little,
    )
    section = gtirb.Section(
        name=".text",
        flags={gtirb.Section.Flag.Executable, gtirb.Section.Flag.Readable},
        module=module,
    )
    # b.eq +64; 15 nops; target: ret
    words = [0x54000200] + [0xD503201F] * 15 + [0xD65F03C0]
    interval = gtirb.ByteInterval(
        address=0x400000,
        contents=b"".join(word.to_bytes(4, "little") for word in words),
        section=section,
    )
    branch = gtirb.CodeBlock(size=4, offset=0, byte_interval=interval)
    gtirb.CodeBlock(size=60, offset=4, byte_interval=interval)
    target = gtirb.CodeBlock(size=4, offset=64, byte_interval=interval)
    symbol = gtirb.Symbol(name="target", payload=target, module=module)
    interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, symbol, set())
    module.aux_data["symbolicExpressionSizes"] = gtirb.AuxData(
        type_name="mapping<Offset,uint64_t>",
        data={gtirb.Offset(interval, 0): 4},
    )
    module.aux_data["functionEntries"] = gtirb.AuxData(
        type_name="mapping<UUID,set<UUID>>",
        data={uuid.uuid4(): {branch}},
    )
    return module


class AArch64RelaxFixedPointTests(unittest.TestCase):
    def test_external_call_growth_keeps_cfi_after_the_complete_call(self):
        module, interval, blocks = build_layout_growth_case()
        start = ('.cfi_startproc', [], module.uuid)
        state = ('.cfi_def_cfa_offset', [32], module.uuid)
        end = ('.cfi_endproc', [], module.uuid)
        module.aux_data['cfiDirectives'] = gtirb.AuxData({
            gtirb.Offset(blocks[1], 0): [start],
            gtirb.Offset(blocks[1], 4): [state],
            gtirb.Offset(blocks[3], 4): [end],
        }, 'mapping<Offset,sequence<tuple<string,sequence<int64_t>,UUID>>>')
        AArch64Architecture().relax_conditional_branches(module, direct_pads={})
        self.assertEqual(blocks[1].size, 12)
        self.assertEqual(blocks[3].size, 12)
        self.assertEqual(module.aux_data['cfiDirectives'].data, {
            gtirb.Offset(blocks[1], 0): [start],
            gtirb.Offset(blocks[1], 12): [state],
            gtirb.Offset(blocks[3], 12): [end],
        })

    def test_skip_labels_are_named_by_address_not_at_random(self):
        names = []
        for _ in range(2):
            module = build_skip_case()
            with mock.patch.object(
                AArch64RelaxConditionalBranchesPass,
                "CONDITIONAL_BRANCH_SAFETY_MARGIN",
                1048576 - 32,
            ):
                AArch64Architecture().relax_conditional_branches(module, direct_pads={})
            names.append(sorted(symbol.name for symbol in module.symbols
                                if symbol.name.startswith(".L__aarch64_long_branch_skip")))
        self.assertEqual(names[0], [".L__aarch64_long_branch_skip_400008__teapot__"])
        self.assertEqual(names[0], names[1])

    def test_auxdata_remapping_does_not_depend_on_insertion_order(self):
        module, interval, _ = build_layout_growth_case()
        other = gtirb.ByteInterval(contents=b'1234')
        original = [(gtirb.Offset(interval, 20), 8), (gtirb.Offset(interval, 0), 4),
                    (gtirb.Offset(other, 4), 2), (gtirb.Offset(interval, 8), 8),
                    (gtirb.Offset(interval, 12), 4)]
        replacements = [_Replacement(0, b'0' * 8), _Replacement(12, b'0' * 12)]
        visitor = AArch64RelaxConditionalBranchesPass(None, direct_pads={})
        visitor.module = module
        expected = {gtirb.Offset(interval, 32): 8, gtirb.Offset(interval, 12): 8,
                    gtirb.Offset(other, 4): 2, gtirb.Offset(interval, 0): 4,
                    gtirb.Offset(interval, 4): 4, gtirb.Offset(interval, 16): 4}
        for items in (original, list(reversed(original))):
            module.aux_data['symbolicExpressionSizes'].data = dict(items)
            visitor._rewrite_symbolic_expression_sizes(interval, replacements, [0, 4, 16])
            self.assertEqual(module.aux_data['symbolicExpressionSizes'].data, expected)

    def test_layout_growth_is_relaxed_to_fixed_point(self):
        module, interval, blocks = build_layout_growth_case()
        test_margin = 134217728 - 32
        with mock.patch.object(
            AArch64RelaxConditionalBranchesPass,
            "DIRECT_BRANCH_SAFETY_MARGIN",
            test_margin,
        ):
            AArch64Architecture().relax_conditional_branches(module, direct_pads={})

        self.assertEqual(blocks[-1].offset, 88)
        self.assertEqual(
            interval.contents[36:40],
            bytes.fromhex("00025fd6"),  # trusted RET x16, after saving IP0 and setting LR
        )

    def test_relaxed_branch_keeps_the_exact_direct_entry_after_restoring_ip(self):
        # bl body; b body; pad: nop; body: ret. Direct transfers name the label
        # after the pad; relaxed into BLR/BR, they are indirect and must land
        # on the pad itself.
        module = gtirb.Module(
            name="aarch64-direct-label",
            isa=gtirb.Module.ISA.ARM64,
            file_format=gtirb.Module.FileFormat.ELF,
            byte_order=gtirb.Module.ByteOrder.Little,
        )
        section = gtirb.Section(
            name=".text",
            flags={gtirb.Section.Flag.Executable, gtirb.Section.Flag.Readable},
            module=module,
        )
        interval = gtirb.ByteInterval(
            address=0x400000,
            contents=b"".join(word.to_bytes(4, "little") for word in (
                0x94000000, 0x14000000, 0xD503201F, 0xD65F03C0)),
            section=section,
        )
        blocks = [gtirb.CodeBlock(size=4, offset=offset, byte_interval=interval)
                  for offset in range(0, 16, 4)]
        pad = gtirb.Symbol(name="f", payload=blocks[2], module=module)
        label = gtirb.Symbol(name=".L__teapot_direct_entry__f__teapot___1",
                             payload=blocks[3], module=module)
        for offset in (0, 4):
            interval.symbolic_expressions[offset] = gtirb.SymAddrConst(0, label, set())
        module.aux_data["symbolicExpressionSizes"] = gtirb.AuxData(
            type_name="mapping<Offset,uint64_t>",
            data={gtirb.Offset(interval, offset): 4 for offset in (0, 4)},
        )
        module.aux_data["functionEntries"] = gtirb.AuxData(
            type_name="mapping<UUID,set<UUID>>",
            data={uuid.uuid4(): {blocks[2]}},
        )
        arch = AArch64Architecture()
        with mock.patch.object(
            AArch64RelaxConditionalBranchesPass,
            "DIRECT_BRANCH_SAFETY_MARGIN",
            134217728 - 4,
        ):
            arch.relax_conditional_branches(module, direct_pads={label: pad})

        # Both trusted continuations share a private restore, then enter the
        # original direct label. The public pad is still intact at its symbol.
        self.assertEqual(interval.contents[blocks[2].offset:blocks[2].offset + 4],
                         (0xD503201F).to_bytes(4, 'little'))
        landing = interval.symbolic_expressions[24].symbol.referent
        self.assertIs(interval.symbolic_expressions[blocks[1].offset + 24].symbol.referent, landing)
        self.assertEqual(landing.offset + landing.size, label.referent.offset)
        self.assertNotIn(pad, {e.symbol for e in interval.symbolic_expressions.values()})


if __name__ == "__main__":
    unittest.main()
