"""The final component layout keeps a large closure's internal branches in range.

All components are individually small, but the combined rewritten text and
transient copies exceed the +/-128 MiB AArch64 direct-branch range.  Placing
every component's text first and every transient copy second forces LLD
veneers, and those veneers load the destination into x16 before entering code
that Teapot must let observe its incoming x16.  Grouping each component's
three executable input sections keeps every intra-component transfer bounded
by that component's own span.
"""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from experiments.reusable_libraries.rewrite_components import component_layout
from teapot.arch.aarch64.transfer_audit import audit_transfers

ASSEMBLER = shutil.which('aarch64-linux-gnu-as')
LINKER = shutil.which('ld.lld')

# Two 68 MiB components: together 136 MiB, each below the 128 MiB branch range.
PAD = 0x4400000


def component_source(index):
    key = f'{index:064x}'
    source = f'''
.section .teapot_component_text,"ax",@progbits
.balign 16
.global entry{index}
entry{index}:
    bl target{index}
    ret
.section .teapot_trampolines,"ax",@progbits
.balign 16
.global trampoline{index}
trampoline{index}:
    b target{index}
.section .teapot_transient,"ax",@progbits
.balign 16
.space {PAD}, 0
target{index}:
    ret
.section .teapot_component_guards.{key},"aw",@progbits
.global __guard_start__teapot___{key}
__guard_start__teapot___{key}:
    .long 0
'''
    if index == 0:
        source += '.section .init_array,"aw",@init_array\n.quad entry0\n'
    return source


@unittest.skipUnless(ASSEMBLER and LINKER, 'A64 assembler and LLD required')
class AArch64ComponentLayoutTests(unittest.TestCase):
    def command(self, argv):
        result = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def fixture(self, root):
        components, objects = [], []
        for index in range(2):
            cache = root / f'cache-{index}'
            cache.mkdir()
            source = cache / 'component.S'
            source.write_text(component_source(index))
            obj = cache / 'component.o'
            self.command([ASSEMBLER, source, '-o', obj])
            linked_obj = root / f'component-{index:03d}.o'
            shutil.copyfile(obj, linked_obj)
            objects.append(linked_obj)
            components.append(dict(component_id=f'{index:064x}', cache_path=str(cache),
                                   guard_count=0, isa='ARM64'))
        return components, objects

    def link(self, root, name, components, objects):
        layout = root / (name + '.ld')
        layout.write_text(component_layout(components))
        binary = root / (name + '-linked')
        self.command([LINKER, '--threads=1', '--emit-relocs', '-e', 'entry0',
                      '-T', layout, *objects, '-o', binary])
        return binary

    def test_small_arm64_layout_is_unchanged(self):
        """A closure below the branch range keeps the original layout bytes."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components, _ = self.fixture(root)
            for index, component in enumerate(components):
                source = Path(component['cache_path']) / 'small.S'
                source.write_text(component_source(index).replace(f'.space {PAD}, 0', '.space 16, 0'))
                self.command([ASSEMBLER, source, '-o', Path(component['cache_path']) / 'component.o'])
            before = component_layout([dict(component, isa='X64') for component in components])
            self.assertEqual(component_layout(components), before)

    def test_grouped_layout_removes_final_link_veneers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components, objects = self.fixture(root)
            # The pre-fix layout is still the fallback for other architectures.
            old_components = [dict(component) for component in components]
            for component in old_components:
                component['isa'] = 'X64'
            before = self.link(root, 'before', old_components, objects)
            with before.open('rb') as stream:
                with self.assertRaisesRegex(ValueError, 'without an IP restore'):
                    audit_transfers(ELFFile(stream))
            with before.open('rb') as stream:
                symbols = [symbol.name for symbol in
                           ELFFile(stream).get_section_by_name('.symtab').iter_symbols()]
            self.assertTrue(any('__AArch64AbsLongThunk' in name for name in symbols),
                            'the old layout must reproduce a real linker veneer')
            after = self.link(root, 'after', components, objects)
            with after.open('rb') as stream:
                elf = ELFFile(stream)
                report = audit_transfers(elf)
                symbols = [symbol.name for symbol in elf.get_section_by_name('.symtab').iter_symbols()]
                sections = [section.name for section in elf.iter_sections()
                            if section.name.startswith('.teapot_component_')
                            and section.name[-3:].isdigit()]
            self.assertEqual(report['internal_veneers'], 0)
            self.assertGreater(report['internal_branches'], 0)
            self.assertFalse(any('__AArch64AbsLongThunk' in name for name in symbols))
            # The executable component is last, next to .text and .init.
            self.assertEqual(sections[-1], '.teapot_component_000')
            self.assertEqual(len(sections), 2)


if __name__ == '__main__':
    unittest.main()
