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


def component_source(index, padding=PAD):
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
.space {padding}, 0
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

    def fixture(self, root, sources):
        components, objects = [], []
        for index, assembly in enumerate(sources):
            cache = root / f'cache-{index}'
            cache.mkdir()
            source = cache / 'component.S'
            source.write_text(assembly)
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
            components, _ = self.fixture(root, [component_source(i, padding=16) for i in range(2)])
            before = component_layout([dict(component, isa='X64') for component in components])
            self.assertEqual(component_layout(components), before)

    def test_grouped_layout_removes_final_link_veneers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components, objects = self.fixture(root, [component_source(i) for i in range(2)])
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
            self.assertEqual(sections[0], '.teapot_component_000')
            self.assertEqual(len(sections), 2)

    def test_native_and_init_calls_reach_driver_across_large_library(self):
        # The executable's startup sections and a separate native object's
        # .text all branch to an instrumented executable entry.
        driver = component_source(0, padding=16) + '''
.section .init,"ax",@progbits
.global _init
_init:
    stp x29, x30, [sp, #-16]!
    bl entry0
    ldp x29, x30, [sp], #16
    ret
.section .fini,"ax",@progbits
.global _fini
_fini:
    b entry0
'''
        library = component_source(1, padding=16) + '''
.section .teapot_transient,"ax",@progbits
.space 0x8001000
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components, objects = self.fixture(root, [driver, library])
            source = root / 'native.S'
            source.write_text('.text\n.global native\nnative:\n  b entry0\n')
            native = root / 'native.o'
            self.command([ASSEMBLER, source, '-o', native])
            binary = self.link(root, 'cross-object', components, [*objects, native])
            with binary.open('rb') as stream:
                elf = ELFFile(stream)
                # Two branches per component, plus .text, .init and .fini.
                self.assertEqual(audit_transfers(elf)['internal_branches'], 7)
                symbols = elf.get_section_by_name('.symtab')
                for name in ('init', 'fini'):
                    entry, = symbols.get_symbol_by_name('_' + name)
                    self.assertEqual(elf.get_section(entry['st_shndx']).name, '.' + name)

    def test_selected_initializers_reach_their_own_component(self):
        sources = [component_source(0, padding=16)]
        initializers = []
        # Two 68 MiB libraries separate ordinary .text from the third library.
        # Each preserved DT_INIT has a CALL26 against its own text section.
        for i in range(1, 4):
            namespace = f'__teapot_lifecycle_{i:064x}'
            initializers.append(namespace + '_DT_INIT')
            sources.append(component_source(i) + f'''
.section .text.{namespace}.init,"ax",@progbits
{namespace}_DT_INIT:
    stp x29, x30, [sp, #-16]!
    bl .teapot_component_text
    ldp x29, x30, [sp], #16
    ret
.section .init_array.{200 + i:05d},"aw",@init_array
.quad {namespace}_DT_INIT
''')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components, objects = self.fixture(root, sources)
            binary = self.link(root, 'selected-init', components, objects)
            with binary.open('rb') as stream:
                elf = ELFFile(stream)
                report = audit_transfers(elf)
                self.assertEqual(report['internal_branches'], 2 * len(components) + len(initializers))
                self.assertEqual(report['register_neutral_island_paths'], 0)
                symbols = elf.get_section_by_name('.symtab')
                expected = b''.join(symbols.get_symbol_by_name(name)[0]['st_value'].to_bytes(8, 'little')
                                    for name in [*initializers, 'entry0'])
                self.assertEqual(elf.get_section_by_name('.init_array').data(), expected)


if __name__ == '__main__':
    unittest.main()
