import argparse
import unittest
from teapot.components.frontend import frontend_argv

class RelocationCompleteFrontendTests(unittest.TestCase):
    def test_assertion_is_explicit_and_independent_of_guess_override(self):
        for complete in (False, True):
            for guess in (False, True):
                request=argparse.Namespace(ddisasm='ddisasm',jobs=2,
                    allow_ambiguous_data_pointers=guess,relocation_complete_data=complete,
                    riscv_materialize_pages=False)
                command=frontend_argv(request,{'path':'input','machine':'EM_RISCV'},'output.gtirb')
                self.assertEqual('--relocation-complete-data' in command,complete)
                self.assertEqual('--allow-ambiguous-data-pointers' in command,guess)

    def test_page_option_is_for_riscv_only(self):
        for machine, wanted, given in (('EM_RISCV', True, True), ('EM_RISCV', False, False), ('EM_X86_64', True, False)):
            with self.subTest(machine=machine, wanted=wanted):
                request = argparse.Namespace(ddisasm='ddisasm', jobs=2, allow_ambiguous_data_pointers=False,
                                             relocation_complete_data=False, riscv_materialize_pages=wanted)
                command = frontend_argv(request, {'path': 'input', 'machine': machine}, 'output.gtirb')
                self.assertEqual('--riscv-materialize-pages' in command, given)
