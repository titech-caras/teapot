from pathlib import Path
import re
import unittest

from teapot.configs.slots import AARCH64_SHADOW_STACK_LAYOUT, _check_aarch64_shadow_stack_layout


ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "libcheckpoint/include/aarch64_shadow_stack.h"


class AArch64ShadowStackConfigTests(unittest.TestCase):
    @unittest.skipUnless(HEADER.is_file(), "requires the libcheckpoint checkout")
    def test_table_matches_the_runtime_header(self):
        definitions = dict(re.findall(r"^#define AARCH64_SHADOW_STACK_([A-Z_]+) ([0-9]+)$",
                                      HEADER.read_text(), re.MULTILINE))
        self.assertEqual({name.lower(): int(value) for name, value in definitions.items()},
                         AARCH64_SHADOW_STACK_LAYOUT)

    def test_unencodable_or_unaligned_size_is_rejected(self):
        for size in (0, 4097, 16777216):
            with self.subTest(size=size):
                with self.assertRaisesRegex(ValueError, "shadow stack size"):
                    _check_aarch64_shadow_stack_layout(dict(AARCH64_SHADOW_STACK_LAYOUT, size=size))
        for name, offset in (("control_offset", 512), ("report_offset", 420)):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, name):
                    _check_aarch64_shadow_stack_layout(dict(AARCH64_SHADOW_STACK_LAYOUT, **{name: offset}))


if __name__ == "__main__":
    unittest.main()
