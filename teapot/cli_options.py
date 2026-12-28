"""Options that teapot.cmdline and the component driver share, and what became of options that are gone."""
import argparse
from pathlib import Path
import sys
import traceback

# --disable NAME: the field of InstrumentationOptions that it switches off.
PARTS = {
    "dift": "enable_dift",
    "lazy-dift": "lazy_transient_dift",
    "asan": "enable_asan",
    "gadgets": "enable_gadgets",
    "mem-operand-gadgets": "enable_mem_operand_gadgets",
    "port-gadgets": "enable_port_gadgets",
    "gadget-asan-check": "enable_gadget_asan_check",
    "memlog": "enable_memlog",
    "checkpoints": "enable_checkpoints",
    "indirect-transform": "enable_indirect_transform",
    "indirect-check": "enable_indirect_check",
    "aarch64-relax": "enable_conditional_branch_relax",
}

_CONTRACT = "the file given to --runtime-contract says it"
REPLACED = {
    "--dift-layout": f"leave it out, {_CONTRACT}",
    "--riscv-profile": f"leave it out, {_CONTRACT}",
    "--aarch64-tag-storage": f"leave it out, {_CONTRACT}",
    "--mode": f"leave it out, {_CONTRACT}",
    "--enable-nested-speculation": "leave it out and use libcheckpoint_nested_hashed.contract.json",
    "--transient-dift": "for immediate updates use --disable lazy-dift",
    **{f"--disable-{name}": f"use --disable {name}" for name in PARTS if name != "lazy-dift"},
    "--compact-output": "leave it out, the output is always compact",
    "--conservative-flags": "leave it out, there is no replacement",
    "--force-checkpoint-df": "leave it out, there is no replacement",
    "--x64-vector-state": "leave it out, each branch saves what is in use",
    "--transient-store-guard-gated": "leave it out, the guard checks every store",
    "--aarch64-narrow-table-islands-assume-unproved": "use --aarch64-value-translation",
    "--aarch64-narrow-table-islands-input-elf": "use --aarch64-value-translation",
}


def refuse_replaced(parser, arguments=None):
    """An error that names the new way, for command lines written for an earlier version."""
    for argument in sys.argv[1:] if arguments is None else arguments:
        option = argument.split("=", 1)[0]
        if option in REPLACED:
            parser.error(f"{option} is gone: {REPLACED[option]}")


def part_list(text):
    names = text.split(",")
    for name in names:
        if name not in PARTS:
            raise argparse.ArgumentTypeError(f"{name!r} is none of {', '.join(PARTS)}")
    return names


def add_shared_options(parser):
    """What is simulated, and how AArch64 jump tables are treated."""
    simulation = parser.add_argument_group("simulation")
    simulation.add_argument("--nested-density", type=int, choices=range(4), metavar="J",
                            help="nested speculation: take 2^J samples (0 to 3, default 0) each time the visits of a "
                                 "branch outcome double")
    simulation.add_argument("--fault-continue", action=argparse.BooleanOptionalAction, default=None,
                            help="a load that faults on a wrong path gives 0 and a store is dropped (on, except with "
                                 "--adaptive-fault-precheck); when off, a fault ends the path")
    simulation.add_argument("--fault-continue-secret-indirect", action="store_true",
                            help="label this 0 as secret if the address was read out of bounds")
    simulation.add_argument("--transient-store-guard", action=argparse.BooleanOptionalAction, default=True,
                            help="end a wrong path that would write into the runtime's own data (on)")
    simulation.add_argument("--target-identification", choices=("software", "aarch64-bti-pac"), default="software",
                            help="how targets of indirect jumps are recognized; aarch64-bti-pac needs its runtime and "
                                 "linker script")
    tables = parser.add_argument_group("AArch64 byte and halfword jump tables")
    tables.add_argument("--aarch64-value-translation", action="store_true",
                        help="leave the tables as they are and translate the loaded value, instead of widening them")
    tables.add_argument("--aarch64-narrow-table-islands", action="store_true",
                        help="keep narrow tables and jump through marked stubs")
    tables.add_argument("--assume-private-jump-tables", action="store_true",
                        help="widen also where the address of a table leaves the function; unsafe if other code reads "
                             "the table")


def shared_fields(args):
    """The fields of InstrumentationOptions that add_shared_options sets."""
    fault_continue = args.fault_continue
    if fault_continue is None:  # the two do not work together
        fault_continue = not getattr(args, "adaptive_fault_precheck", False)
    return dict(nested_density=args.nested_density, enable_fault_continue=fault_continue,
                enable_fault_continue_secret_indirect=args.fault_continue_secret_indirect,
                enable_transient_store_guard=args.transient_store_guard,
                target_identification=args.target_identification,
                aarch64_value_translation=args.aarch64_value_translation,
                aarch64_narrow_table_islands=args.aarch64_narrow_table_islands,
                assume_private_jump_tables=args.assume_private_jump_tables)


def refuse(program, error):
    """End with the message of a refusal instead of a traceback, and with the place, in case it was none."""
    place = traceback.extract_tb(error.__traceback__)[-1]
    sys.exit(f"{program}: {error}\n({Path(place.filename).name}:{place.lineno})")
