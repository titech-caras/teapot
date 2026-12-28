"""An entry of the component cache belongs to the file's name, not to its folder."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from teapot.components import common, rewrite
from frontend_diagnostic_support import component_frontend_fields
from test_sharedlib_ambiguity_policy import args, item


class ComponentFrontendPoliciesTests(unittest.TestCase):

    def test_component_basename_separates_entries_but_parent_directory_does_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, source = Path(temporary), item('selected')
            source['path'] = '/input/libtest.so.1.2'
            request = args(False, root)
            context = {'allow_ambiguous_data_pointers': False, 'bindings': [],
                       'selected_libraries': [], 'runtime_contract': {'coverage': False}}
            built = []
            def build(req, src, key_data, key, selected, priority, directory):
                built.append(src['path'])
                result = {'component_id': key, 'coverage': False,
                          **component_frontend_fields(directory, src, False)}
                common.dump(directory / 'key.json', key_data)
                common.dump(directory / 'component.json', result)
                return result
            with patch.object(rewrite, 'build_component', side_effect=build), \
                    patch.object(rewrite, 'validate_object'):
                cold = rewrite.cached_component(request, source, context, frozenset(), 0)
                moved = rewrite.cached_component(request,
                    dict(source, path='/elsewhere/libtest.so.1.2'), context, frozenset(), 0)
                renamed = rewrite.cached_component(request,
                    dict(source, path='/input/libtest.so.1'), context, frozenset(), 0)
                warm = rewrite.cached_component(request,
                    dict(source, path='/input/libtest.so.1'), context, frozenset(), 0)
            self.assertFalse(cold['cache_hit'])
            self.assertTrue(moved['cache_hit'])
            self.assertFalse(renamed['cache_hit'])
            self.assertTrue(warm['cache_hit'])
            self.assertNotEqual(cold['component_id'], renamed['component_id'])
            self.assertEqual(built, ['/input/libtest.so.1.2', '/input/libtest.so.1'])


if __name__ == '__main__':
    unittest.main()
