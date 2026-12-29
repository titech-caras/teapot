import io
import os
import re
from types import SimpleNamespace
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

    def test_a_forked_process_has_its_own_worker(self):
        # Several processes that continue after a fork, as the parts of a program do, must never see an answer to
        # another one. The parent's worker runs before the fork and is still usable after it.
        obj = object.__new__(TextDiftLLVMBase)
        obj._init_llvm_target('x86_64-unknown-linux-gnu')
        pipeline = tuple((name, getattr(obj.pipeline_options, name))
                         for name, prop in vars(type(obj.pipeline_options)).items() if isinstance(prop, property))

        def constant(number):
            code = worker.compile_assembly(IR.replace('i64 %x, 1', f'i64 %x, {number}'), obj._llvm_target_key, pipeline)
            return [int(value) for value in re.findall(r'(\d{4,})\(%rdi\)', code)]

        self.assertEqual(constant(1000), [1000])
        pid, children = worker._WORKER.process.pid, []
        for child in range(4):
            process = os.fork()
            if not process:
                code = 1
                try:
                    code = int(any(constant(number) != [number]
                                   for number in range(2000 + child * 1000, 2100 + child * 1000))
                               or worker._WORKER.process.pid == pid)
                finally:
                    os._exit(code)
            children.append(process)
        self.assertEqual([os.waitstatus_to_exitcode(os.waitpid(process, 0)[1]) for process in children], [0] * 4)
        self.assertEqual(constant(9000), [9000])
        self.assertEqual(worker._WORKER.process.pid, pid)

    def test_an_answer_to_another_request_is_refused(self):
        service = worker._CompilerWorker()
        service.process = SimpleNamespace(
            stdin=io.StringIO(), stdout=io.StringIO('{"request": "1-1", "assembly": "ret"}\n'))
        with self.assertRaisesRegex(RuntimeError, 'answered 1-1 instead of'):
            service.compile(IR, (), ())


if __name__ == '__main__':
    unittest.main()
