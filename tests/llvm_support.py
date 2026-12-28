"""LLVM's optimizer without the compiler process, for tests that look at the optimized IR or need an object file."""
import llvmlite.binding as llvm


def optimized(dift, ir):
    """The module that the DIFT pass's compiler makes of this IR (llvm_compile_worker.py), before code generation."""
    module = llvm.parse_assembly(ir)
    module.data_layout = str(dift.target_machine.target_data)
    module.verify()
    with llvm.create_pass_builder(dift.target_machine, dift.pipeline_options) as builder:
        with builder.getModulePassManager() as manager:
            manager.run(module, builder)
    return module
