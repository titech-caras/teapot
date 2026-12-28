"""The options that teapot.cmdline and the component driver share, and the refusal of options that are gone."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

from teapot import cli_options, cmdline
from teapot.pipeline import InstrumentationOptions
from runtime_contract_support import fixture_contract_path

DRIVER = Path(__file__).resolve().parents[1] / "experiments/reusable_libraries/rewrite_components.py"


def load_driver():
    spec = importlib.util.spec_from_file_location("options_driver", DRIVER)
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    return driver


def message(program, *arguments):
    """What the program writes to stderr before it ends because of its command line."""
    err = io.StringIO()
    with patch("sys.argv", ["program", *map(str, arguments)]), redirect_stderr(err), redirect_stdout(io.StringIO()):
        try:
            program.main()
        except SystemExit as exited:
            return err.getvalue() + (exited.code if isinstance(exited.code, str) else "")
    raise AssertionError("accepted")


class OptionTests(unittest.TestCase):
    def test_an_option_that_is_gone_names_the_new_way(self):
        for program in (cmdline, load_driver()):
            usage = message(program)
            for option, instead in cli_options.REPLACED.items():
                for spelling in (option, option + "=value"):
                    with self.subTest(program=program.__name__, spelling=spelling):
                        self.assertIn(f"{option} is gone: {instead}", message(program, spelling))
                self.assertNotRegex(usage, rf"{option}(?![a-z-])")

    def test_disable_names_exactly_the_parts_that_can_be_left_out(self):
        options = InstrumentationOptions()
        for name, field in cli_options.PARTS.items():
            with self.subTest(name=name):
                self.assertIs(getattr(options, field), True)
        self.assertEqual(len(set(cli_options.PARTS.values())), len(cli_options.PARTS))
        self.assertEqual(cli_options.part_list("dift,asan"), ["dift", "asan"])
        contract = fixture_contract_path("x64")
        for text in ("everything", "dift,", ""):
            with self.subTest(text=text):
                self.assertIn("is none of dift, lazy-dift, asan",
                              message(cmdline, "in", "out", "--runtime-contract", contract, "--disable", text))

    def test_a_refusal_is_a_message(self):
        with patch.object(cmdline, "rewrite", side_effect=ValueError("the program cannot be rewritten")):
            text = message(cmdline, "in", "out", "--runtime-contract", "contract.json")
        self.assertRegex(text, r"^teapot: the program cannot be rewritten\n\(")


if __name__ == "__main__":
    unittest.main()
