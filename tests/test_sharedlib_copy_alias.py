"""GNU ld and LLD can name the same libc COPY destination differently."""
import copy
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
from teapot.components import closure, common, elf_symbols, inspection, validate_linked

class CopyAliasTest(unittest.TestCase):
    def test_environ_copy_alias_survives_link_and_loader(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'main.c'
            source.write_text('''#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
extern char **environ;
int main(void) {
 return !environ || !getenv("COPY_ALIAS_PROBE") ||
        strcmp(getenv("COPY_ALIAS_PROBE"), "present");
}
''')
            for linker in ('bfd', 'lld'):
                subprocess.run(['gcc', '-B/usr/lib/llvm-18/bin/', '-fuse-ld='+linker,
                                '-no-pie', '-Wl,--emit-relocs', str(source), '-ldl',
                                '-o', str(root/linker)], check=True, capture_output=True)
            original = inspection.inspect(root/'bfd', 'executable')
            libc = inspection.inspect(Path('/usr/lib/x86_64-linux-gnu/libc.so.6'), 'external')
            loader = inspection.inspect(Path('/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'), 'external')
            closure.validate_closure(original, [], [libc, loader])
            self.assertEqual([c['symbol']['name'] for c in original['copy_relocations']], ['__environ'])
            final = inspection.inspect(root/'lld', 'executable')
            self.assertEqual([c['symbol']['name'] for c in final['copy_relocations']], ['environ'])
            with (root/'lld').open('rb') as f:
                elf = ELFFile(f)
                providers = [libc, loader]
                validate_linked.validate_linked_copies(elf, original, providers)
                for change in ('no-provider-alias', 'missing-original-name'):
                    bad, bad_providers = copy.deepcopy(original), providers
                    if change == 'no-provider-alias':
                        bad_providers = []
                    else:
                        bad['copy_relocations'][0]['symbol']['name'] = 'absent_alias'
                    with self.assertRaisesRegex(common.Unsupported, 'final loader COPY lost'):
                        validate_linked.validate_linked_copies(elf, bad, bad_providers)
                records, definitions, requirements = elf_symbols.dynamic_symbol_records(elf)
                for record in records:
                    if record['name'] == '__environ':
                        record['address'] += 8
                with patch.object(validate_linked, 'dynamic_symbol_records',
                                  return_value=(records, definitions, requirements)):
                    with self.assertRaisesRegex(common.Unsupported, 'final loader COPY lost'):
                        validate_linked.validate_linked_copies(elf, original, providers)
            import os
            for linker in ('bfd', 'lld'):
                subprocess.run([str(root/linker)], env=dict(os.environ, COPY_ALIAS_PROBE='present'), check=True)

if __name__ == '__main__': unittest.main()
