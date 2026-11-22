"""The RISC-V frontend's --allow-ambiguous-data-pointers warnings: admitted and recorded only with the opt-in.

Fixtures are the unmodified stderr of two DDisasm bf40eee3 lifts from the 2026-11-22 library rewrites: RV GCC
pcre2test (grouped ambiguous pointers plus one outside-section base guess) and RV Clang libcjson (seven legacy
relocation overrides).
"""
from pathlib import Path
import unittest

import gtirb

from tools.sharedlib import convert as converter

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
PCRE2TEST = (FIXTURES / 'rv_frontend_override_pcre2test_gcc.stderr').read_text()
LIBCJSON = (FIXTURES / 'rv_frontend_override_libcjson_clang.stderr').read_text()
LEGACY = ('WARNING: Allowing unproved RISC-V legacy relocation at HI 0x12d14 -> LO 0x12d18 with '
          '--allow-ambiguous-data-pointers; escape(s): 0x12d20 (raw HI passed as call argument) 0x12d24 '
          '(unsymbolized raw HI explicit use). Relayout may change an escaping raw upper value.')
OUTSIDE = next(line for line in PCRE2TEST.splitlines() if 'outside-section' in line)
UNRESOLVED = ('WARNING: unresolved RISC-V AUIPC pair at 0x4b1e -> 0x4b82 (multiple reaching definitions). '
              'Retained numeric operands may not survive relayout.')


def item(role='executable', machine='EM_RISCV'):
    return dict(path='/input/' + ('pcre2test' if role == 'executable' else 'libcjson.so.1'), sha256='a' * 64,
                machine=machine, role=role, entry=0 if role == 'selected' else 0x10000, symbols=[],
                application_fdes=[], soname=None)


def validate(text, policy, source=None):
    module = gtirb.Module(name='fixture', isa=gtirb.Module.ISA.RISCV64)
    return converter.validate_frontend_diagnostics(module, source or item(), text, policy)


class RiscvOverrideWarningTests(unittest.TestCase):
    def test_lifts_are_refused_without_the_override(self):
        for text in (PCRE2TEST, LIBCJSON, LEGACY + '\n', OUTSIDE + '\n'):
            with self.subTest(text=text[:80]), self.assertRaises(converter.Unsupported):
                validate(text, False, item('selected'))

    def test_outside_guess_is_recorded_with_its_assumption_inputs(self):
        records = validate(PCRE2TEST, True)
        self.assertEqual([row['category'] for row in records],
                         ['ambiguous-data-pointers', 'riscv-outside-section-data-base-guess'])
        guess = records[1]
        self.assertEqual((guess['high'], guess['low'], guess['original_target']), (0x139fe, 0x13a02, 0x2f390))
        self.assertEqual((guess['section'], guess['interval'], guess['addend']), ('.bss', [0x2e388, 0x2ec50], 0x1008))
        self.assertEqual(guess['emitted_base'], '.L_riscv_outside_guess_.bss_0')
        self.assertEqual(len(guess['waived_proof_sites']), 28)
        self.assertEqual(guess['waived_proof_sites'][0], {'address': 0x1382a, 'reason': 'pointer passed to call'})
        self.assertEqual((guess['evidence'], guess['diagnostic']), ('unproven heuristic', OUTSIDE))

    def test_every_legacy_override_is_recorded(self):
        records = validate(LIBCJSON, True, item('selected'))
        self.assertEqual([row['category'] for row in records], ['riscv-legacy-relocation-override'] * 7)
        # One upper with two lowers stays two records.
        self.assertLessEqual({(0x1d7e, 0x1d82), (0x1d7e, 0x1eb2)}, {(row['high'], row['low']) for row in records})
        row, = validate(LEGACY + '\n', True)
        self.assertEqual((row['high'], row['low'], row['evidence'], row['diagnostic']),
                         (0x12d14, 0x12d18, 'unproven heuristic', LEGACY))
        self.assertEqual(row['escapes'], [{'address': 0x12d20, 'reason': 'raw HI passed as call argument'},
                                          {'address': 0x12d24, 'reason': 'unsymbolized raw HI explicit use'}])

    def test_only_the_exact_riscv_warnings_are_admitted(self):
        for text in (LEGACY, OUTSIDE):
            with self.subTest(text=text[:60]), self.assertRaises(converter.Unsupported):
                validate(text + '\n', True, item(machine='EM_X86_64'))
        bad = [UNRESOLVED,
               LEGACY.replace(' Relayout may', ' Relayout might'),
               LEGACY.replace('escape(s): 0x12d20 (raw HI passed as call argument) 0x12d24 (unsymbolized raw HI '
                              'explicit use)', 'escape(s):'),
               LEGACY + ' trailing',
               LEGACY.replace('--allow-ambiguous-data-pointers', '--other-option'),
               OUTSIDE.replace('Waived proof sites:', 'Proof sites:'),
               OUTSIDE.replace('crash.', 'crash. harmless'),
               OUTSIDE + ' trailing']
        for text in bad:
            with self.subTest(text=text[:100]), self.assertRaises(converter.Unsupported):
                validate(text + '\n', True)


if __name__ == '__main__':
    unittest.main()
