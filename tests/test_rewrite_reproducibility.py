"""The same input IR must not pick different code because Python hashes differ."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import gtirb
from teapot.liveness import LiveRegisterManager
from gtirb_rewriting import Assembler, PassManager

from teapot.arch import AArch64Architecture, RISCV64Architecture, X64Architecture
from teapot.passes.transient.lazy_dift import AArch64TransientDiftLLVMPass
from teapot.passes.transient.lazy_dift import RISCV64TransientDiftLLVMPass
from teapot.passes.transient.lazy_dift import X64TransientDiftLLVMPass
from teapot.passes.text.dift.aarch64 import AArch64TextDiftPropagationLLVMPass
from teapot.passes.text.dift.riscv64 import RISCV64TextDiftPropagationLLVMPass
from teapot.passes.text.dift.x64 import X64TextDiftPropagationLLVMPass
from teapot.pipeline import TeapotPipeline
from teapot.runtime_contract import capability_bits
from test_live_register_preservation import make_module
from runtime_contract_support import fixture_contract, fixture_contract_path, fixture_layout
from test_runtime_contract import edited_contract


VARIANTS = (
    (X64Architecture, gtirb.Module.ISA.X64,
     ".intel_syntax noprefix\nmov rax,[rdi+rcx*8]\nimul rax,rsi\nadd rax,rdx\n"
     "xchg rax,rbx\nmov [rdi+8],rax\nret",
     X64TransientDiftLLVMPass, X64TextDiftPropagationLLVMPass),
    (AArch64Architecture, gtirb.Module.ISA.ARM64,
     "add x0,x1,x2\neor x3,x4,x5\nldp x6,x7,[x8]\nstp x6,x7,[x9]\nldr x10,[x8,x9]\nret",
     AArch64TransientDiftLLVMPass, AArch64TextDiftPropagationLLVMPass),
    (RISCV64Architecture, gtirb.Module.ISA.ValidButUnsupported,
     ".option norvc\nadd a0,a1,a2\nxor a3,a4,a5\nld t0,8(a0)\nsd a3,8(a1)\nret",
     RISCV64TransientDiftLLVMPass, RISCV64TextDiftPropagationLLVMPass),
)


def rewritten_code(path, variant, mode):
    arch = VARIANTS[variant][0]()
    from gtirb_rewriting.abi import _ABIS
    abi = arch.register_abi(_ABIS)
    ir = gtirb.IR.load_protobuf(path)
    module = ir.modules[0]
    section = next(s for s in module.sections if s.name == ".text")
    manager = LiveRegisterManager(module, abi)
    if mode == 2:
        # The input stands in for the runtime symbols the single passes refer to.
        # The pipeline imports them itself and refuses a program that uses
        # their names (teapot/preprocess/runtime_names.py).
        for symbol in [symbol for symbol in module.symbols if isinstance(symbol.referent, gtirb.ProxyBlock)]:
            module.proxies.discard(symbol.referent)
            module.symbols.discard(symbol)
        TeapotPipeline(ir, runtime_contract=fixture_contract(arch.name)).run()
    else:
        passes = PassManager()
        passes.add(VARIANTS[variant][3 + mode](manager, section, manager.decoder, arch,
                                               dift_layout=fixture_layout(arch.name)))
        passes.run(ir)

    intervals = sorted(module.byte_intervals, key=lambda bi: (bi.section.name, bi.address or 0))
    interval_keys = {}
    counts = {}
    for interval in intervals:
        name = interval.section.name
        interval_keys[interval] = (name, counts.get(name, 0))
        counts[name] = counts.get(name, 0) + 1

    def symbol_key(symbol):
        referent = symbol.referent
        if isinstance(referent, gtirb.ByteBlock):
            # Assembly-local labels get fresh UUIDs. Compare their actual
            # targets, never discard register choices, bytes or relocations.
            return (*interval_keys[referent.byte_interval],
                    referent.offset + (referent.size if symbol.at_end else 0))
        return (symbol.name, symbol.value)

    result = []
    for interval in intervals:
        expressions = []
        for offset, expr in sorted(interval.symbolic_expressions.items()):
            if isinstance(expr, gtirb.SymAddrConst):
                value = (symbol_key(expr.symbol), expr.offset)
            else:
                value = (symbol_key(expr.symbol1), symbol_key(expr.symbol2), expr.scale, expr.offset)
            expressions.append((offset, sorted(a.name for a in expr.attributes), value))
        # Fresh section UUIDs can change temporary whole-module placement.
        # Preserve every byte and relocation target within its own interval.
        result.append((interval_keys[interval], bytes(interval.contents).hex(), expressions))
    return result


class RewriteReproducibilityTests(unittest.TestCase):
    def test_dift_rewrites_match_across_process_hash_seeds(self):
        for variant, (arch_type, isa, assembly, _, _) in enumerate(VARIANTS):
            arch = arch_type()
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                ir, module, block, abi, registers = make_module(arch, isa, b"")
                assembler = Assembler(module)
                assembler.assemble(assembly)
                code = assembler.finalize().text_section.data
                block.byte_interval.contents = code
                block.byte_interval.size = block.size = len(code)
                for name in ("scratchpad", "dift_reg_tags", "dift_reg_queued_tags", "dift_reg_queue_pending", "old_rsp", "memory_history_top",
                             "memory_history", "teapot_shadow_registry", "teapot_shadow_registry_count",
                             "teapot_shadow_mapping_ready"):
                    gtirb.Symbol(name=name, payload=gtirb.ProxyBlock(module=module), module=module)
                manager = LiveRegisterManager(module, abi)
                for index, inst in enumerate(manager.decoder.get_instructions(block)):
                    # Exercise both dead-register allocation and all-live spills.
                    module.aux_data["liveRegisterSets"].data[gtirb.Offset(block, inst.address-block.address)] = \
                        (1 << len(registers)) - 1 if index % 2 else 0
                input_path = root / "input.gtirb"
                ir.save_protobuf(input_path)
                for mode in (0, 1, 2):
                    with self.subTest(arch=arch.name, mode=("transient", "text", "full")[mode]):
                        outputs = []
                        for seed in (1, 2, 42):
                            output = root / f"{mode}-{seed}.json"
                            process = subprocess.run(
                                [sys.executable, "-B", __file__, "--rewrite", str(input_path),
                                 str(variant), str(mode), str(output)],
                                env={**os.environ, "PYTHONHASHSEED": str(seed)},
                                capture_output=True, text=True, timeout=60)
                            self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
                            outputs.append(json.loads(output.read_text()))
                        self.assertEqual(outputs[0], outputs[1])
                        self.assertEqual(outputs[0], outputs[2])

    def test_the_command_line_writes_the_same_bytes_in_every_process(self):
        # Heap addresses and string hashes differ between processes. Allocating
        # nodes before the rewrite moves the heap on purpose, so that the test
        # does not depend on ASLR. The rewritten file and the assembly must not
        # change: section order and alignment, coverage indices, trampolines,
        # the names of copies, labels and fault windows, and alias labels.
        for name, (compiler, manifest, options, printed) in LIFTED_CASES.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                if not all(shutil.which(tool) for tool in (compiler, "ddisasm", "gtirb-pprinter")):
                    self.skipTest(f"{compiler}, ddisasm and gtirb-pprinter are required")
                root = Path(directory)
                contract = (edited_contract(directory, manifest, with_prechecks)
                            if "--adaptive-fault-precheck" in options else fixture_contract_path(manifest))

                def run(*command, seed=0):
                    result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=300,
                                            env={**os.environ, "PYTHONHASHSEED": str(seed)})
                    self.assertEqual(result.returncode, 0, f"{command}\n{result.stdout}\n{result.stderr}")

                (root / "probe.c").write_text(LIFTED_PROBE)
                run(compiler, "-O1", "-fno-pie", "-no-pie", "-fno-stack-protector", "probe.c", "-o", "probe")
                run("ddisasm", "probe", "--ir", "lift.gtirb", "-j", "1")
                files = []
                for nodes, seed in ((0, 1), (3001, 42)):
                    run(sys.executable, "-B", "-c", HEAP_SHIFTED_REWRITE, str(nodes), "lift.gtirb", f"{seed}.gtirb",
                        "--runtime-contract", str(contract), *options, seed=seed)
                    run("gtirb-pprinter", "--ir", f"{seed}.gtirb", "--asm", f"{seed}.S",
                        "--policy", "complete", "--shared", "no")
                    files.append(((root / f"{seed}.S").read_text(), (root / f"{seed}.gtirb").read_bytes()))
                for text in ("step_alias", ".teapot_trampolines", *printed):
                    self.assertIn(text, files[0][0])
                self.assertEqual(files[0][0], files[1][0])
                self.assertTrue(files[0][1] == files[1][1], "the rewritten files differ")


def with_prechecks(contract):
    contract["abi"].update(fault_training=1, fault_publishing=1)
    contract["capabilities"].update(fault_training=True, fault_publishing=True)
    contract["capability_bits"] |= capability_bits({"fault_training", "fault_publishing"})


# The runtime for a fuzzer makes the rewrite number coverage guards.
LIFTED_CASES = {
    "x64": ("gcc", "x64-coverage", (), (".L__x64_jcxz_taken", "guard_list_top")),
    "aarch64": ("aarch64-linux-gnu-gcc", "aarch64", (), ()),
    "riscv64": ("riscv64-linux-gnu-gcc", "riscv64", (), ("gtirb_pcrel",)),
    "prechecks": ("gcc", "x64", ("--adaptive-fault-precheck",), ("__teapot_fault_bb_",)),
    "bti": ("aarch64-linux-gnu-gcc", "aarch64-bti", ("--target-identification=aarch64-bti-pac",), ("__TMC_END__",)),
}

LIFTED_PROBE = r"""
int counter, first = 3;

__attribute__((noinline)) int step(int value) {
    if (value & 1)
        counter += value;
    else
        counter -= value;
    for (int i = 0; i < value; i++)
        if (i % 3 == 0)
            counter ^= i;
    return counter;
}

int step_alias(int) __attribute__((alias("step")));

#ifdef __x86_64__
/* Teapot's last round relaxes this rel8-only branch. */
__attribute__((noinline)) long count_zero(long count) {
    long result = 1;
    __asm__ volatile("mov %1, %%rcx\n\tjrcxz 1f\n\tinc %0\n1:" : "+r"(result) : "r"(count) : "rcx");
    return result;
}
#else
#define count_zero(count) 0
#endif

int main(void) {
    return step(first) + step_alias(4) + (int)count_zero(3);
}
"""

HEAP_SHIFTED_REWRITE = """
import sys
import gtirb
nodes = [(gtirb.Section(name=""), gtirb.ByteInterval(), gtirb.CodeBlock(), gtirb.Symbol(name=""))
         for _ in range(int(sys.argv[1]))]
sys.argv = ["teapot", *sys.argv[2:]]
from teapot.cmdline import main
main()
"""


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--rewrite":
        Path(sys.argv[5]).write_text(json.dumps(rewritten_code(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))))
    else:
        unittest.main()
