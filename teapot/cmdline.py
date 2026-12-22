import argparse
import ctypes
import gc
import hashlib
import logging
import sys

import gtirb
from teapot.arch.aarch64.narrow_islands import WaiverAnchors, add_assumed_islands_option, merge_waivers, waiver_entry

from teapot.arch import module_isa_name

from teapot.configs.runtime import ASAN_TAG_STORAGES, ASAN_TAG_STORAGE_SHADOW
from teapot.pipeline import InstrumentationOptions, TeapotPipeline
from teapot.preprocess.runtime_names import RuntimeNameError
from teapot.runtime_contract import RuntimeContractError, load_runtime_contract
from teapot.riscv_profile import RiscvProfileError
from teapot.utils.serialization import compact_for_pprinter, save_protobuf_ordered


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--riscv-profile", choices=("lp64d", "lp64-pure"), default="lp64d",
                        help="Explicit RV calling ABI/FP policy; lp64d preserves the historical RV64GC path.")
    parser.add_argument("--adaptive-fault-precheck", action="store_true",
                        help="Emit validated scalar fault prechecks (requires an ISA-matched publishing runtime; "
                             "single-threaded only). TEAPOT_FAULT_ADAPTATION=0 disables activation at startup.")
    parser.add_argument("--fault-continue", action="store_true",
                        help="Complete a faulting transient load with 0 and drop a faulting transient store, "
                             "as the comparison model's mode 1. Default off; output is byte-identical when off.")
    parser.add_argument("--fault-continue-secret-indirect", action="store_true",
                        help="With --fault-continue, also give the 0 SecretIndirect for a checked "
                             "attacker-indirect base (the model's mode 2). Default off.")
    parser.add_argument("--transient-store-guard", action="store_true",
                        help="Roll back a transient store into the runtime's metadata interval. "
                             "Requires a runtime built with TEAPOT_ENABLE_TRANSIENT_STORE_GUARD=ON.")
    parser.add_argument("--transient-store-guard-gated", action="store_true",
                        help="With --transient-store-guard, check only stores whose address tag is non-zero.")
    parser.add_argument('--force-checkpoint-df', action='store_true',
                        help='Save DF at every x64 checkpoint instead of selecting DF-sensitive sites')
    parser.add_argument('--x64-vector-state', choices=('auto', 'xmm0-7', 'sse', 'avx', 'full'),
                        default='auto', help=('Checkpoint vector state: auto uses per-site liveness '
                                              '(unknown means full); xmm0-7/sse/avx are unsafe '
                                              'overrides that can corrupt program results'))
    parser.add_argument("--conservative-flags", action="store_true",
                        help="Keep the condition flags live at every instruction instead of dead across calls and returns.")
    parser.add_argument("--target-identification", choices=("software", "aarch64-bti-pac"),
                        default="software", help="The experimental BTI+PAC mode requires its matching runtime and linker script.")
    parser.add_argument("input", nargs="?")
    parser.add_argument("output", nargs="?")
    parser.add_argument(
        "--debug-source", metavar="ELF",
        help=("Preserve source lines from the original ELF's DWARF (off by default). "
              "After printing, run python -m teapot.debug_lines IR RAW.S OUTPUT.S."),
    )
    parser.add_argument(
        "--runtime-contract", metavar="JSON", required=True,
        help=("The lib<archive>.contract.json beside the libcheckpoint archive this rewrite will be "
              "linked with (libcheckpoint_nested_hashed.contract.json for --enable-nested-speculation). "
              "Teapot refuses a runtime whose layout it does not emit and takes the DIFT layout from it, "
              "and its coverage mode: speculative coverage guards are pushed only for a runtime built "
              "for a fuzzer (-DTEAPOT_ENABLE_COVERAGE=ON)."),
    )
    parser.add_argument(
        "--dift-layout",
        help="Optional: the DIFT layout profile the runtime must have been built with.",
    )
    parser.add_argument(
        "--disable-dift",
        action="store_true",
        help="Skip DIFT propagation and DIFT external-call handling.",
    )
    parser.add_argument(
        "--transient-dift", choices=("lazy", "eager"), default="lazy",
        help="Flush transient LLVM tag replay before readers (default), or after each instruction's effects.",
    )
    parser.add_argument(
        "--disable-asan",
        action="store_true",
        help="Skip ASan stack poisoning instrumentation.",
    )
    parser.add_argument(
        "--aarch64-tag-storage",
        choices=ASAN_TAG_STORAGES,
        default=ASAN_TAG_STORAGE_SHADOW,
        help=(
            "AArch64 storage backend for Teapot ASan-style tags. "
            "The mte backend uses MTE allocation tags as software-read metadata."
        ),
    )
    parser.add_argument(
        "--disable-gadgets",
        action="store_true",
        help="Skip transient gadget detection policies and coverage guards (even for a coverage runtime).",
    )
    parser.add_argument(
        "--disable-mem-operand-gadgets",
        action="store_true",
        help="Skip transient memory-operand gadget policies.",
    )
    parser.add_argument(
        "--disable-port-gadgets",
        action="store_true",
        help="Skip transient port-contention gadget policies.",
    )
    parser.add_argument(
        "--disable-gadget-asan-check",
        action="store_true",
        help="Skip the transient memory-operand gadget policy ASan subcheck.",
    )
    parser.add_argument(
        "--disable-memlog",
        action="store_true",
        help="Skip transient memory logging.",
    )
    parser.add_argument(
        "--disable-checkpoints",
        action="store_true",
        help="Skip text checkpoint insertion and transient restore points.",
    )
    parser.add_argument(
        "--enable-nested-speculation",
        action="store_true",
        help=(
            "Use hashed scheduling for root and nested checkpoints. "
            "Link checkpoint_nested_hashed. The seed comes from argv[1] or TEAPOT_NESTED_SEED=<hex u64>."
        ),
    )
    parser.add_argument(
        "--nested-density", type=int, choices=range(4), metavar="J",
        help="Set the nested schedule density (0..3, default 0). Requires --enable-nested-speculation "
             "and a runtime that supports the requested value.",
    )
    parser.add_argument(
        "--disable-indirect-transform",
        action="store_true",
        help="Skip text indirect-branch target markers.",
    )
    parser.add_argument(
        "--disable-indirect-check",
        action="store_true",
        help="Skip transient indirect-branch destination checks.",
    )
    parser.add_argument(
        "--disable-aarch64-relax",
        action="store_true",
        help="Skip the AArch64 conditional-branch relaxation pass.",
    )
    parser.add_argument(
        "--rewrite-progress",
        action="store_true",
        help="Log coarse gtirb-rewriting phase and large-loop progress.",
    )
    parser.add_argument(
        "--compact-output",
        action="store_true",
        help=(
            "Before serialization, discard CFG edges and code-only symbolic "
            "expression widths that the GTIRB pretty-printer does not consume."
        ),
    )
    parser.add_argument('--aarch64-value-translation', action='store_true',
                        help='Prototype: leave byte and halfword jump tables as they are and translate the '
                             'loaded value through a private list per dispatch, instead of widening the tables.')
    add_assumed_islands_option(parser)
    parser.add_argument("--aarch64-narrow-table-islands-input-elf", metavar="ELF",
                        help="The ELF the input GTIRB was lifted from; its sha256 selects the entry of "
                             "--aarch64-narrow-table-islands-assume-unproved.")
    parser.add_argument("--aarch64-narrow-table-islands", action="store_true",
                        help="Route retained AArch64 byte and halfword switches through marked branch stubs.")
    parser.add_argument("--assume-private-jump-tables", action="store_true",
                        help="Assume AArch64 switch tables have no other readers when only the base lifetime is unproved (unsafe unless established externally).")
    args = parser.parse_args()

    if args.input is None or args.output is None:
        parser.error("input and output are required")
    try:
        runtime_contract = load_runtime_contract(args.runtime_contract)
        runtime_contract.check_nested_density(args.nested_density, args.enable_nested_speculation)
    except RuntimeContractError as error:
        sys.exit(f"teapot: {error}")
    if args.rewrite_progress:
        logging.basicConfig(
            format="%(asctime)s [%(name)s] %(message)s",
            datefmt="%H:%M:%S",
        )
        logging.getLogger("gtirb_rewriting").setLevel(logging.INFO)

    waivers = None
    args.aarch64_narrow_table_islands_assume_unproved = merge_waivers(args.aarch64_narrow_table_islands_assume_unproved)
    if args.aarch64_narrow_table_islands_assume_unproved is not None:
        if args.aarch64_narrow_table_islands_input_elf is None:
            parser.error("--aarch64-narrow-table-islands-assume-unproved requires --aarch64-narrow-table-islands-input-elf")
        with open(args.aarch64_narrow_table_islands_input_elf, "rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        waivers = waiver_entry(args.aarch64_narrow_table_islands_assume_unproved, digest)
        if waivers is None:
            parser.error(f"the waiver manifest has no entry for input ELF {digest}")

    ir = gtirb.IR.load_protobuf(args.input)
    anchors = None
    if args.aarch64_narrow_table_islands and any(m.isa == gtirb.Module.ISA.ARM64 for m in ir.modules):
        # Original ELF addresses bound to the untouched input, before any pass moves code or data.
        anchors = WaiverAnchors(ir.modules[0], waivers)
    value_translation = None
    if args.aarch64_value_translation:
        from teapot.arch.aarch64.value_translation import ValueTranslation
        value_translation = ValueTranslation()
        value_translation.plan(ir.modules[0])
    options = InstrumentationOptions(
        assume_private_jump_tables=args.assume_private_jump_tables,
        aarch64_narrow_table_islands=args.aarch64_narrow_table_islands,
        aarch64_value_translation=args.aarch64_value_translation,
        enable_dift=not args.disable_dift,
        eager_transient_dift=args.transient_dift == "eager",
        enable_asan=not args.disable_asan,
        enable_gadgets=not args.disable_gadgets,
        enable_memlog=not args.disable_memlog,
        enable_checkpoints=not args.disable_checkpoints,
        enable_indirect_transform=not args.disable_indirect_transform,
        enable_indirect_check=not args.disable_indirect_check,
        enable_conditional_branch_relax=(not args.disable_aarch64_relax or
                                         ir.modules[0].isa != gtirb.Module.ISA.ARM64),
        enable_mem_operand_gadgets=not args.disable_mem_operand_gadgets,
        enable_port_gadgets=not args.disable_port_gadgets,
        enable_gadget_asan_check=not args.disable_gadget_asan_check,
        enable_nested_speculation=args.enable_nested_speculation,
        nested_density=args.nested_density,
        aarch64_tag_storage=args.aarch64_tag_storage,
        target_identification=args.target_identification,
        debug_source=args.debug_source,
        conservative_flags=args.conservative_flags,
        force_checkpoint_df=args.force_checkpoint_df,
        x64_vector_state=args.x64_vector_state,
        enable_fault_training=args.adaptive_fault_precheck,
        enable_fault_publishing=args.adaptive_fault_precheck,
        enable_fault_continue=args.fault_continue,
        enable_fault_continue_secret_indirect=args.fault_continue_secret_indirect,
        enable_transient_store_guard=args.transient_store_guard,
        enable_transient_store_guard_gated=args.transient_store_guard_gated,
    )
    refusals = (RuntimeContractError, RuntimeNameError, RiscvProfileError)
    try:
        pipeline = TeapotPipeline(ir, args.dift_layout, options, runtime_contract=runtime_contract,
                                  riscv_profile=args.riscv_profile, narrow_table_candidates=anchors,
                                  value_translation=value_translation)
        pipeline.run()
    except refusals as error:
        sys.exit(f"teapot: {error}")
    del pipeline

    # Protobuf serialization constructs a second representation of the IR.
    # Return memory released by the rewrite passes before building it.
    print("[teapot] begin serialization cleanup", flush=True)
    if args.compact_output:
        compact_stats = compact_for_pprinter(ir)
        print(
            "[teapot] compact output "
            f"cfg_edges_removed={compact_stats.cfg_edges_removed} "
            f"symbolic_sizes_before={compact_stats.symbolic_sizes_before} "
            f"symbolic_sizes_after={compact_stats.symbolic_sizes_after} "
            f"code_only_sizes_removed={compact_stats.code_only_sizes_removed}",
            flush=True,
        )
    gc.collect()
    try:
        malloc_trim = ctypes.CDLL(None).malloc_trim
    except (AttributeError, OSError):
        pass
    else:
        malloc_trim.argtypes = (ctypes.c_size_t,)
        malloc_trim.restype = ctypes.c_int
        malloc_trim(0)
    print("[teapot] end serialization cleanup", flush=True)

    print("[teapot] begin serialization", flush=True)
    save_protobuf_ordered(ir, args.output)
    print("[teapot] end serialization", flush=True)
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
    if args.riscv_profile == "lp64-pure":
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


if __name__ == "__main__":
    main()
