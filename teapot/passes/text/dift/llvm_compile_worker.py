"""Synchronous recyclable LLVM compiler; no native modules cross the pipe.

llvmlite's per-module pass-builder path retains native memory even after its
Python owners close. Exit after bounded work to release that memory. Parent
memoization and all replay selection remain unchanged; there is no parallelism.
A forked process (teapot/parts.py) gets a worker of its own: with a shared one, it
could read the answer to a request of another process. The answers carry the
number of their request, so that this cannot go unnoticed.
"""
import atexit
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys

_MAX_COMPILATIONS = 2000


class _CompilerWorker:
    def __init__(self):
        self.process = None
        self.compilations = 0
        self.requests = itertools.count(1)

    def forget(self):
        """In a forked process: leave the worker to the parent, whose pipes these are."""
        process, self.process = self.process, None
        if process is not None:
            process.stdin.close()  # nothing is buffered between two requests
            process.stdout.close()
            process.returncode = 0  # not a child of this process: nothing to wait for
            self.requests = itertools.count(1)

    def close(self):
        if self.process is not None:
            self.process.stdin.close()
            self.process.wait()
            self.process.stdout.close()
            self.process = None

    def compile(self, ir, target, pipeline):
        if self.process is not None and self.compilations >= _MAX_COMPILATIONS:
            self.close()
        if self.process is None:
            self.process = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve())],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                encoding='utf-8', bufsize=1)
            self.compilations = 0
        request = f'{os.getpid()}-{next(self.requests)}'
        self.process.stdin.write(json.dumps([request, ir, target, pipeline]) + '\n')
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            code = self.process.wait()
            self.close()
            raise RuntimeError(f'LLVM compiler worker exited without a result: {code}')
        response = json.loads(line)
        self.compilations += 1
        if response['request'] != request:
            raise RuntimeError(f"LLVM compiler worker answered {response['request']} instead of {request}")
        if 'error' in response:
            raise RuntimeError('LLVM compiler worker: ' + response['error'])
        return response['assembly']


_WORKER = _CompilerWorker()
atexit.register(_WORKER.close)
os.register_at_fork(after_in_child=_WORKER.forget)


def compile_assembly(ir, target, pipeline):
    return _WORKER.compile(ir, target, pipeline)


def _serve():
    import llvmlite.binding as llvm
    llvm.initialize_all_targets()
    llvm.initialize_all_asmprinters()
    settings = {}
    for line in sys.stdin:
        request = None
        try:
            request, ir, target, pipeline = json.loads(line)
            key = (tuple(target), tuple(tuple(pair) for pair in pipeline))
            if key not in settings:
                triple, layout, cpu, features, opt, reloc, codemodel, printmc, jit, abi = target
                machine = llvm.Target.from_triple(triple).create_target_machine(
                    cpu, features, opt, reloc, codemodel, printmc, jit, abi)
                if str(machine.target_data) != layout:
                    raise ValueError('worker target data layout differs')
                options = dict(pipeline)
                tuning = llvm.create_pipeline_tuning_options(speed_level=options['speed_level'])
                for name, value in pipeline:
                    setattr(tuning, name, value)
                settings[key] = machine, tuning
            machine, tuning = settings[key]
            with llvm.parse_assembly(ir) as module:
                module.data_layout = str(machine.target_data)
                module.verify()
                # llvmlite installs per-run instrumentation callbacks on the builder. Reusing it for
                # independent modules retains callbacks to dead analysis managers and crashes on the next one.
                with llvm.create_pass_builder(machine, tuning) as builder:
                    with builder.getModulePassManager() as manager:
                        manager.run(module, builder)
                assembly = machine.emit_assembly(module)
            response = {'request': request, 'assembly': assembly}
        except Exception as error:
            response = {'request': request, 'error': str(error)}
        sys.stdout.write(json.dumps(response) + '\n')
        sys.stdout.flush()


if __name__ == '__main__':
    _serve()
