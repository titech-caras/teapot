import argparse
import unittest
from tools.sharedlib.convert import frontend_argv

class RelocationCompleteFrontendTests(unittest.TestCase):
    def test_assertion_is_explicit_and_independent_of_guess_override(self):
        for complete in (False, True):
            for guess in (False, True):
                request=argparse.Namespace(ddisasm='ddisasm',jobs=2,
                    allow_ambiguous_data_pointers=guess,relocation_complete_data=complete)
                command=frontend_argv(request,{'path':'input'},'output.gtirb')
                self.assertEqual('--relocation-complete-data' in command,complete)
                self.assertEqual('--allow-ambiguous-data-pointers' in command,guess)
