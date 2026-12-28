import argparse
import ctypes
import gc
import logging

import gtirb

from teapot import cli_options
from teapot.arch import module_isa_name
from teapot.pipeline import InstrumentationOptions, TeapotPipeline
from teapot.riscv_profile import PURE
from teapot.runtime_contract import load_runtime_contract
from teapot.utils.reproducible import load_ir
from teapot.utils.serialization import compact_for_pprinter, save_protobuf_ordered


def parse_arguments():
    parser = argparse.ArgumentParser(description="Rewrite a disassembled program so that it runs and checks the wrong "
                                                 "paths of its branches. docs/options.md explains the options.")
    parser.add_argument("input", help="GTIRB file from DDisasm")
    parser.add_argument("output", help="GTIRB file for gtirb-pprinter")
    parser.add_argument("--runtime-contract", metavar="JSON", required=True,
                        help="the lib<archive>.contract.json beside the libcheckpoint archive that you will link. "
                             "Address layout, tag storage, RISC-V profile, coverage and nested speculation follow it")
    cli_options.add_shared_options(parser)
    parser.add_argument("--adaptive-fault-precheck", action="store_true",
                        help="put a check in front of loads that often fault on wrong paths; the runtime must be built "
                             "for it")
    diagnosis = parser.add_argument_group("measurements and diagnosis")
    diagnosis.add_argument("--disable", metavar="LIST", type=cli_options.part_list, default=[],
                           help="leave out parts of the instrumentation, separated by commas: "
                                + ", ".join(cli_options.PARTS))
    diagnosis.add_argument("--debug-source", metavar="ELF",
                           help="keep the source lines of this ELF; after printing, run "
                                "python -m teapot.debug_lines IR RAW.S OUTPUT.S")
    diagnosis.add_argument("--rewrite-progress", action="store_true", help="print what the rewriter is doing")
    cli_options.refuse_replaced(parser)
    return parser.parse_args()


def rewrite(args):
    runtime_contract = load_runtime_contract(args.runtime_contract)
    runtime_contract.check_nested_density(args.nested_density)
    ir = load_ir(args.input)
    value_translation = None
    if args.aarch64_value_translation:
        from teapot.arch.aarch64.value_translation import ValueTranslation
        if ir.modules[0].isa != gtirb.Module.ISA.ARM64:
            raise ValueError("--aarch64-value-translation needs an AArch64 program")
        value_translation = ValueTranslation()
        value_translation.plan(ir.modules[0])
    options = InstrumentationOptions(
        **cli_options.shared_fields(args),
        **{cli_options.PARTS[name]: False for name in args.disable},
        debug_source=args.debug_source,
        enable_fault_training=args.adaptive_fault_precheck,
        enable_fault_publishing=args.adaptive_fault_precheck)
    TeapotPipeline(ir, options, runtime_contract=runtime_contract, value_translation=value_translation).run()
    return ir, runtime_contract


def save(ir, path):
    # Protobuf serialization constructs a second representation of the IR.
    # Return memory released by the rewrite passes before building it.
    compact = compact_for_pprinter(ir)
    print(f"[teapot] left out for the printer: {compact.cfg_edges_removed} CFG edges, "
          f"{compact.code_only_sizes_removed} expression sizes", flush=True)
    gc.collect()
    try:
        malloc_trim = ctypes.CDLL(None).malloc_trim
    except (AttributeError, OSError):
        pass
    else:
        malloc_trim.argtypes = (ctypes.c_size_t,)
        malloc_trim.restype = ctypes.c_int
        malloc_trim(0)
    print("[teapot] begin serialization", flush=True)
    save_protobuf_ordered(ir, path)
    print("[teapot] end serialization", flush=True)


def print_link_notes(ir, args, runtime_contract):
    if any(module.isa in (gtirb.Module.ISA.X64, gtirb.Module.ISA.ARM64) for module in ir.modules):
        print("[teapot] x64/AArch64 final links require "
              "-Wl,-T,/path/to/teapot/scripts/X64EarlyRuntime.ld so Teapot's shadow "
              "is ready before ASan calls exported program functions "
              "(included in component layout.ld and checked by validate_linked).", flush=True)
    if any(module_isa_name(module) == 'RISCV64' for module in ir.modules):
        print("[teapot] RV final links require scripts/RISCV64EarlyRuntime.ld: "
              "CRT load_gp, runtime shadow setup, then ASan. Retain the CRT preinit "
              "pointer in .teapot_crt_preinit (included in component output).", flush=True)
    if any(module.isa == gtirb.Module.ISA.ARM64 for module in ir.modules):
        print("[teapot] AArch64 final links require -Wl,--emit-relocs and validation with "
              "python -m teapot.arch.aarch64.transfer_audit --strip-relocs FINAL-ELF "
              "before execution (also included in validate_linked).", flush=True)
    if any(module.isa == gtirb.Module.ISA.RISCV64 for module in ir.modules):
        print("[teapot] Own RV final executable links require -Wl,--no-relax "
              "(lp64-pure also -Wl,-z,separate-code). "
              "Input baselines and assembly-only flags are unchanged.", flush=True)
    if (args.adaptive_fault_precheck and args.target_identification == "software" and
            any(module.isa == gtirb.Module.ISA.ARM64 for module in ir.modules)):
        print("[teapot] A64 adaptive final links require "
              "-Wl,-T,/path/to/teapot/scripts/AArch64AdaptiveFault.ld "
              "from the Teapot source checkout. The linker owns the final rounded copy end, "
              "including thunks; omitting the script leaves the end symbol undefined.", flush=True)
    if runtime_contract.riscv_profile == PURE:
        print("[teapot] After linking, check the pure final ELF and built libraries with "
              "python -m teapot.riscv_pure_link --objdump TOOLCHAIN-OBJDUMP FILE... . "
              "Use F/D-disabled QEMU for pure runs.", flush=True)
    if any("teapotFaultRiscAssemblyScopes" in module.aux_data for module in ir.modules):
        from teapot.fault_risc_assembly import fault_risc_assembler_flags
        flags = sorted({flag for module in ir.modules for flag in fault_risc_assembler_flags(module)})
        print("[teapot] RV adaptive output requires: python -m teapot.fault_risc_assembly "
              "IR RAW.S OUTPUT.S before assembly (or the teapot.debug_lines CLI when used). "
              "Assemble with " + " ".join(flags) + "; link with -Wl,--no-relax -Wl,-z,separate-code. "
              "An unprepared listing is unsupported.", flush=True)


def main():
    args = parse_arguments()
    if args.rewrite_progress:
        logging.basicConfig(format="%(asctime)s [%(name)s] %(message)s", datefmt="%H:%M:%S")
        logging.getLogger("gtirb_rewriting").setLevel(logging.INFO)
    try:
        ir, runtime_contract = rewrite(args)
    except ValueError as error:
        cli_options.refuse("teapot", error)
    save(ir, args.output)
    print_link_notes(ir, args, runtime_contract)


if __name__ == "__main__":
    main()
