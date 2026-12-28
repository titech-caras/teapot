import unittest
from unittest.mock import patch

from teapot.passes.text.dift import llvm_compile_worker as worker
from teapot.passes.text.dift.base import TextDiftLLVMBase
from llvm_support import optimized

IR = 'define i64 @func(i64 %x) { %y = add i64 %x, 1\n ret i64 %y }'


class LLVMWorkerTests(unittest.TestCase):
    def test_recycling_preserves_assembly_and_reports_invalid_ir(self):
        obj = object.__new__(TextDiftLLVMBase)
        obj._init_llvm_target('x86_64-unknown-linux-gnu')
        pipeline = tuple((name, getattr(obj.pipeline_options, name))
                         for name, prop in vars(type(obj.pipeline_options)).items()
                         if isinstance(prop, property))
        with optimized(obj, IR) as module:
            expected = obj.target_machine.emit_assembly(module)
        service = worker._CompilerWorker()
        try:
            with patch.object(worker, '_MAX_COMPILATIONS', 2):
                self.assertEqual(service.compile(IR, obj._llvm_target_key, pipeline), expected)
                first_pid = service.process.pid
                self.assertEqual(service.compile(IR, obj._llvm_target_key, pipeline), expected)
                self.assertEqual(service.process.pid, first_pid)
                self.assertEqual(service.compile(IR, obj._llvm_target_key, pipeline), expected)
                self.assertNotEqual(service.process.pid, first_pid)
                with self.assertRaisesRegex(RuntimeError, 'LLVM compiler worker'):
                    service.compile('invalid IR', obj._llvm_target_key, pipeline)
        finally:
            service.close()
        self.assertIsNone(service.process)


if __name__ == '__main__':
    unittest.main()
