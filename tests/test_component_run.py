"""A component step that fails says what its tool said."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

from teapot.components.common import run

TOOL = "import sys; sys.stderr.buffer.write(open(sys.argv[1], 'rb').read()); sys.exit(7)"


class RunTests(unittest.TestCase):
    def test_the_error_has_the_messages_of_the_tool(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, said, shown in (("short", b"raw.S:9: Error: unrecognized opcode\xff\n", ["raw.S:9: Error: unrecognized opcode"]),
                                      ("long", b"first line\n" + b"x\n" * 5000 + b"last line\n", ["first line", "last line"]),
                                      ("silent", b"", ["It said nothing"])):
                with self.subTest(name):
                    (root / "said").write_bytes(said)
                    with self.assertRaises(RuntimeError) as caught:
                        run(root, name, [sys.executable, "-c", TOOL, root / "said"])
                    message = str(caught.exception)
                    for text in ("status 7", str(root / name), *shown):
                        self.assertIn(text, message)
                    self.assertLess(len(message), 3000)
                    self.assertEqual((root / name / "stderr").read_bytes(), said)
                    self.assertEqual(json.loads((root / name / "result.json").read_text())["status"], 7)


if __name__ == "__main__":
    unittest.main()
