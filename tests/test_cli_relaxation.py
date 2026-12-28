"""The Arm-specific CLI switch must not break x86 rel8-only branches."""
from pathlib import Path
from contextlib import redirect_stdout
import io
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import gtirb

from teapot import cmdline
from teapot.arch import get_arch
from teapot.arch.x64.architecture import X64Architecture
from teapot.pipeline import TeapotPipeline
from runtime_contract_support import fixture_contract_path


class RelaxationOptionTests(unittest.TestCase):
    def relaxes(self, ir):
        """Whether a rewrite of ir with --disable aarch64-relax still relaxes conditional branches."""
        with patch('sys.argv', ['teapot', 'input', 'output', '--disable', 'aarch64-relax',
                                '--runtime-contract', str(fixture_contract_path('x64'))]), \
                patch.object(gtirb.IR, 'load_protobuf', return_value=ir), \
                patch.object(cmdline, 'save_protobuf_ordered'), \
                patch.object(TeapotPipeline, 'run', autospec=True) as run:
            cmdline.main()
        pipeline = run.call_args.args[0]
        self.assertFalse(pipeline.options.enable_conditional_branch_relax)
        pipeline.arch = get_arch(ir.modules[0])
        return pipeline.relaxes_conditional_branches()

    def test_arm_only_cli_switch(self):
        for isa in (gtirb.Module.ISA.ARM64, gtirb.Module.ISA.X64):
            with self.subTest(isa=isa):
                ir = gtirb.IR(modules=[gtirb.Module(name='probe', isa=isa)])
                self.assertEqual(self.relaxes(ir), isa != gtirb.Module.ISA.ARM64)

    def test_a64_adaptive_cli_prints_required_linker_fragment(self):
        for mode in ('software', 'aarch64-bti-pac'):
            ir = gtirb.IR(modules=[gtirb.Module(name='probe', isa=gtirb.Module.ISA.ARM64)])
            output = io.StringIO()
            with self.subTest(mode=mode), patch('sys.argv', [
                    'teapot', 'input', 'output', '--adaptive-fault-precheck',
                    '--target-identification', mode,
                    '--runtime-contract', str(fixture_contract_path('aarch64'))]), \
                    patch.object(gtirb.IR, 'load_protobuf', return_value=ir), \
                    patch.object(cmdline, 'save_protobuf_ordered'), \
                    patch.object(cmdline, 'TeapotPipeline'), redirect_stdout(output):
                cmdline.main()
            if mode == 'software':
                self.assertIn('-Wl,-T,/path/to/teapot/scripts/AArch64AdaptiveFault.ld', output.getvalue())
                self.assertIn('omitting the script leaves the end symbol undefined', output.getvalue())
            else:
                self.assertNotIn('AArch64AdaptiveFault.ld', output.getvalue())

    @unittest.skipUnless(shutil.which('gtirb-pprinter') and shutil.which('gcc'),
                         'printer/compiler unavailable')
    def test_x64_long_jrcxz_still_assembles_with_arm_switch(self):
        self.check_long_count_branch(b'\xe3\x00')

    @unittest.skipUnless(shutil.which('gtirb-pprinter') and shutil.which('gcc'),
                         'printer/compiler unavailable')
    def test_x64_loop_family_relaxes_without_changing_the_condition(self):
        for opcode in (0xe0, 0xe1, 0xe2):
            with self.subTest(opcode=hex(opcode)):
                self.check_long_count_branch(bytes([opcode, 0]))

    def check_long_count_branch(self, encoding):
        module = gtirb.Module(name='jrcxz', isa=gtirb.Module.ISA.X64,
                             file_format=gtirb.Module.FileFormat.ELF,
                             byte_order=gtirb.Module.ByteOrder.Little)
        ir = gtirb.IR(modules=[module])
        section = gtirb.Section(name='.text', module=module,
            flags={gtirb.Section.Flag.Readable, gtirb.Section.Flag.Executable})
        interval = gtirb.ByteInterval(address=0x1000, section=section,
                                      contents=encoding + b'\x90' * 300 + b'\xc3')
        branch = gtirb.CodeBlock(size=2, byte_interval=interval)
        fallthrough = gtirb.CodeBlock(size=300, offset=2, byte_interval=interval)
        target = gtirb.CodeBlock(size=1, offset=302, byte_interval=interval)
        symbol = gtirb.Symbol(name='far_target', payload=target, module=module)
        interval.symbolic_expressions[1] = gtirb.SymAddrConst(0, symbol)
        module.aux_data['symbolicExpressionSizes'] = gtirb.AuxData(
            {gtirb.Offset(interval, 1): 1}, 'mapping<Offset,uint64_t>')
        for name, schema in (('functionEntries', 'mapping<UUID,set<UUID>>'),
                             ('functionBlocks', 'mapping<UUID,set<UUID>>'),
                             ('functionNames', 'mapping<UUID,UUID>'),
                             ('elfSymbolInfo', 'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')):
            module.aux_data[name] = gtirb.AuxData({}, schema)
        module.aux_data['sectionProperties'] = gtirb.AuxData(
            {section: (1, 6)}, 'mapping<UUID,tuple<uint64_t,uint64_t>>')
        ir.cfg.update({gtirb.Edge(branch, target, gtirb.Edge.Label(
            type=gtirb.Edge.Type.Branch, conditional=True, direct=True)),
            gtirb.Edge(branch, fallthrough, gtirb.Edge.Label(type=gtirb.Edge.Type.Fallthrough))})
        self.assertTrue(self.relaxes(gtirb.IR(modules=[gtirb.Module(name='probe', isa=module.isa)])))
        X64Architecture().relax_conditional_branches(module, direct_pads={})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ir.save_protobuf(root / 'output.gtirb')
            printed = subprocess.run(['gtirb-pprinter', '--ir', str(root / 'output.gtirb'),
                                      '--asm', str(root / 'output.S'), '--syntax', 'intel'],
                                     capture_output=True)
            self.assertEqual(printed.returncode, 0, printed.stderr.decode())
            result = subprocess.run(['gcc', '-c', str(root / 'output.S'),
                                     '-o', str(root / 'output.o')], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
