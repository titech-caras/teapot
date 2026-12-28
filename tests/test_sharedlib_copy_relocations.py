"""Only loader-initialized copies of retained external data are admissible."""
import copy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

from teapot.components import convert as converter


class ExternalCopyRelocationTests(unittest.TestCase):

    def inputs(self, machine):
        symbol = dict(name='stdin', type='STT_OBJECT', binding='STB_GLOBAL',
                      visibility='STV_DEFAULT', section=4, address=0x5000, size=8,
                      version='GLIBC_TEST', version_library='libc.so.6', version_default=True)
        common = dict(machine=machine, elf_flags=0, versions=[], version_definitions=[])
        executable = dict(common, path='/main', role='executable', soname=None,
                          needed=['libselected.so', 'libc.so.6'], symbols=[symbol],
                          copy_relocations=[dict(address=0x5000, symbol=symbol)])
        selected = dict(common, path='/libselected.so', role='selected', soname='libselected.so',
                        needed=[], symbols=[])
        external = dict(common, path='/libc.so.6', role='external', soname='libc.so.6',
                        needed=[], symbols=[dict(symbol, address=0x6000, version_library=None)])
        return executable, selected, external

    def test_external_copy_resolves_on_all_three_isas_without_relaxing_other_duplicates(self):
        for machine in converter.ARCHITECTURES:
            with self.subTest(machine=machine):
                executable, selected, external = self.inputs(machine)
                self.assertEqual(converter.validate_closure(executable, [selected], [external]),
                                 ['libselected.so'])
                self.assertEqual(executable['copy_relocations'][0]['provider'], 'libc.so.6')
                ordinary = dict(executable['symbols'][0], name='ordinary', version=None)
                executable['symbols'].append(ordinary)
                external['symbols'].append(dict(ordinary, address=0x7000))
                converter.validate_closure(executable, [selected], [external])
                self.assertEqual(executable['external_interposition_exports'], ['ordinary'])
                selected['symbols'].append(ordinary)
                with self.assertRaisesRegex(converter.Unsupported, 'AMBIGUOUS_GLOBAL_BINDING'):
                    converter.validate_closure(executable, [selected], [external])

    def test_unique_copy_provider_requires_the_same_external_object(self):
        for binding in ('STB_GNU_UNIQUE', 'STB_LOOS'):
            executable, selected, external = self.inputs('EM_X86_64')
            external['symbols'][0]['binding'] = binding
            converter.validate_closure(executable, [selected], [external])
            for change in (dict(size=16), dict(version='OTHER'), dict(type='STT_FUNC')):
                other = copy.deepcopy(external)
                other['symbols'][0].update(change)
                with self.assertRaisesRegex(converter.Unsupported, 'COPY provider'):
                    converter.validate_closure(executable, [selected], [other])
            # A selected provider is merged (test_sharedlib_merged_copy), except
            # under DT_SYMBOLIC, where the library bound a second object.
            with self.assertRaisesRegex(converter.Unsupported, 'COPY provider'):
                converter.validate_closure(
                    executable, [selected, dict(external, role='selected', symbolic_lookup=True)], [])

    def test_copy_requires_external_forwarding_not_a_plain_bss_definition(self):
        for machine, isa in (('EM_X86_64', 'X64'), ('EM_AARCH64', 'ARM64'), ('EM_RISCV', 'RISCV64')):
            with self.subTest(machine=machine):
                executable, _, _ = self.inputs(machine)
                module = gtirb.Module(name='main', isa=getattr(gtirb.Module.ISA, isa),
                                      file_format=gtirb.Module.FileFormat.ELF)
                gtirb.IR(modules=[module])
                section = gtirb.Section(name='.bss', module=module)
                interval = gtirb.ByteInterval(address=0x5000, size=8, section=section)
                data = gtirb.DataBlock(size=8, byte_interval=interval)
                source = gtirb.Symbol(name='stdin_copy', payload=data, module=module)
                target = gtirb.Symbol(name='stdin', payload=gtirb.ProxyBlock(module=module), module=module)
                module.aux_data['elfSymbolInfo'] = gtirb.AuxData(
                    {source: (8, 'OBJECT', 'GLOBAL', 'DEFAULT', 4)},
                    'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
                with self.assertRaisesRegex(converter.Unsupported, 'missing external COPY forwarding'):
                    converter.validate_copy_forwarding(module, executable)
                module.aux_data['symbolForwarding'] = gtirb.AuxData({source: target}, 'mapping<UUID,UUID>')
                converter.validate_copy_forwarding(module, executable)
                target.referent = data
                with self.assertRaisesRegex(converter.Unsupported, 'missing external COPY forwarding'):
                    converter.validate_copy_forwarding(module, executable)

    def test_weak_copy_requires_an_external_libstdcpp_provider(self):
        executable, selected, external = self.inputs('EM_X86_64')
        symbol = executable['symbols'][0]
        symbol['binding'] = external['symbols'][0]['binding'] = 'STB_WEAK'
        with self.assertRaisesRegex(converter.Unsupported, 'COPY provider'):
            converter.validate_closure(executable, [selected], [external])
        external['soname'] = 'libstdc++.so.6'
        executable['needed'] = ['libselected.so', external['soname']]
        symbol['version_library'] = external['soname']
        converter.validate_closure(executable, [selected], [external])
        self.assertEqual(executable['copy_relocations'][0]['provider'], external['soname'])
        with self.assertRaisesRegex(converter.Unsupported, 'COPY provider'):
            converter.validate_closure(executable, [selected, dict(external, role='selected')], [])

    def test_nonpic_cpp_objects_and_executable_weak_definitions(self):
        source = Path(__file__).parent / 'fixtures/component_exception_copy.cpp'
        for triple in ('x86_64-linux-gnu', 'aarch64-linux-gnu', 'riscv64-linux-gnu'):
            for compiler in ('gcc', 'clang'):
                cc = 'g++' if triple.startswith('x86_64') else triple + '-g++'
                if not shutil.which(cc) or (compiler == 'clang' and not shutil.which('clang++')):
                    continue
                command = [cc] if compiler == 'gcc' else ['clang++', '--target=' + triple]
                with self.subTest(triple=triple, compiler=compiler), tempfile.TemporaryDirectory() as temporary:
                    binary = Path(temporary) / 'input'
                    subprocess.run([*command, '-O2', '-g', '-no-pie', '-Wl,--emit-relocs',
                                    str(source), '-o', str(binary)], check=True, capture_output=True)
                    item = converter.inspect(binary, 'executable')
                    if triple.startswith('x86_64') and compiler == 'gcc':
                        weak_copies = {c['symbol']['name'] for c in item['copy_relocations']
                                       if c['symbol']['binding'] == 'STB_WEAK'}
                        self.assertTrue({'_ZTISt13runtime_error', '_ZTVSt13runtime_error'} <= weak_copies)
                    weak = Path(temporary) / 'weak.cpp'
                    weak.write_text('__attribute__((weak)) int ordinary = 1;\n'
                                    'int main() { return ordinary; }\n')
                    for role, flags in (('executable', ['-no-pie']), ('selected', ['-shared', '-fPIC'])):
                        subprocess.run([*command, *flags, str(weak), '-o', str(binary)],
                                       check=True, capture_output=True)
                        if role == 'executable':
                            item = converter.inspect(binary, role)
                            ordinary = next(s for s in item['static_symbols'] if s['name'] == 'ordinary')
                            self.assertEqual(ordinary['binding'], 'STB_WEAK')
                        else:
                            with self.assertRaisesRegex(converter.Unsupported, 'WEAK_BINDING.*ordinary'):
                                converter.inspect(binary, role)


if __name__ == '__main__':
    unittest.main()
