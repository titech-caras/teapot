import unittest
from unittest.mock import patch

from teapot.passes.text.dift import base
from llvm_support import optimized

IR = 'define i64 @func(i64 %x) { %y = add i64 %x, 1\n ret i64 %y }'


class LLVMCompileCacheTests(unittest.TestCase):
    def setUp(self):
        base._LLVM_ASSEMBLY_CACHE.clear()

    def tearDown(self):
        base._LLVM_ASSEMBLY_CACHE.clear()

    def compiler(self, triple='x86_64-unknown-linux-gnu', features=''):
        obj = object.__new__(base.TextDiftLLVMBase)
        obj.TARGET_FEATURES = features
        obj._init_llvm_target(triple)
        return obj

    def test_exact_reuse_across_instances_and_pipeline_changes(self):
        first, second = self.compiler(), self.compiler()
        with patch.object(base, 'compile_assembly', wraps=base.compile_assembly) as parse:
            expected = first._compile_llvm_assembly(IR)
            self.assertEqual(first._compile_llvm_assembly(IR), expected)
            self.assertEqual(parse.call_count, 1)
        with patch.object(base, 'compile_assembly', wraps=base.compile_assembly) as parse:
            self.assertEqual(second._compile_llvm_assembly(IR), expected)
            self.assertEqual(parse.call_count, 0)
            second._compile_llvm_assembly(IR + '\n')
            second.pipeline_options.speed_level = 1
            second._compile_llvm_assembly(IR)
            self.assertEqual(parse.call_count, 2)

    def test_targets_features_and_uncached_output(self):
        for triple, features in [('x86_64-unknown-linux-gnu', ''),
                                 ('x86_64-unknown-linux-gnu', '-sse,-sse2'),
                                 ('aarch64-unknown-linux-gnu', '+neon'),
                                 ('riscv64-unknown-linux-gnu', '+m,+a,+f,+d')]:
            obj = self.compiler(triple, features)
            module = optimized(obj, IR)
            expected = obj.target_machine.emit_assembly(module)
            module.close()
            with patch.object(base, 'compile_assembly', wraps=base.compile_assembly) as parse:
                self.assertEqual(obj._compile_llvm_assembly(IR), expected)
                self.assertEqual(parse.call_count, 1)
        self.assertEqual(len(base._LLVM_ASSEMBLY_CACHE), 4)

    def test_eviction_recompiles_without_changing_assembly(self):
        obj = self.compiler()
        with patch.object(base, '_LLVM_ASSEMBLY_CACHE_LIMIT', 1):
            expected = obj._compile_llvm_assembly(IR)
            obj._compile_llvm_assembly(IR + '\n')
            with patch.object(base, 'compile_assembly', wraps=base.compile_assembly) as parse:
                self.assertEqual(obj._compile_llvm_assembly(IR), expected)
                self.assertEqual(parse.call_count, 1)
            self.assertEqual(len(base._LLVM_ASSEMBLY_CACHE), 1)


if __name__ == '__main__':
    unittest.main()
