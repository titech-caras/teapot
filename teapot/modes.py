"""Teapot's instrumentation modes and the option combinations each one supports.

One table, checked once before a rewrite starts (``TeapotPipeline.run``).
BTI and PAC form one mode, aarch64-bti-pac: it enables both, and neither is
selectable alone. Whether the selected runtime can serve the options is the
runtime contract's check (teapot/runtime_contract.py), not this table's.
"""
from dataclasses import dataclass, fields
from typing import Callable, FrozenSet, Optional, Tuple

from teapot.cli_options import PARTS


class ModeError(ValueError):
    """The options cannot be combined; the message names the conflict and the remedy."""


def _bti_pac_architecture():
    from teapot.arch.aarch64.bti_pac import AArch64BTIPACArchitecture
    return AArch64BTIPACArchitecture()


@dataclass(frozen=True)
class ModeSpec:
    name: str
    isas: FrozenSet[str]
    # (option field, what it enables, the flag that disabled it); each must be on.
    required: Tuple[Tuple[str, str, str], ...] = ()
    # Builds the mode's Architecture; None keeps the ISA's own.
    architecture: Optional[Callable[[], object]] = None


MODES = {
    "software": ModeSpec("software", frozenset({"x64", "aarch64", "riscv64"})),
    "aarch64-bti-pac": ModeSpec(
        "aarch64-bti-pac", frozenset({"aarch64"}),
        required=(("enable_indirect_transform", "target transformation", "--disable indirect-transform"),
                  ("enable_indirect_check", "target checking", "--disable indirect-check"),
                  ("enable_checkpoints", "checkpoints", "--disable checkpoints")),
        architecture=_bti_pac_architecture),
}

ISA_NAMES = {"x64": "x64", "aarch64": "AArch64", "riscv64": "RV64"}

# Component rewriting (one module of a final link of separately rewritten
# components) keeps these options at their defaults, each with the remedy for
# the flag that changed it. The target identification may vary: it is a link
# contract, checked against the runtime and the other components.
# Every option field is in exactly one of the two tables (tests/test_modes.py),
# so a new option is a conscious choice, neither forbidden nor allowed by
# accident.
COMPONENT_FIXED = {
    **{field: f"drop --disable {name}" for name, field in PARTS.items()},
    "debug_source": "source lines are not preserved; drop --debug-source",
    "enable_fault_publishing": "adaptive fault prechecks are whole-program only; drop --adaptive-fault-precheck",
}
COMPONENT_FREE = frozenset({"target_identification", "enable_fault_training",
                            "enable_fault_continue", "enable_fault_continue_secret_indirect",
                            "enable_transient_store_guard", "nested_density",
                            "aarch64_narrow_table_islands", "aarch64_value_translation",
                            "assume_private_jump_tables"})


def validate_options(options, isa: str, *, component: bool = False) -> ModeSpec:
    """The mode the options select, or a ModeError naming every conflict."""
    mode = MODES.get(options.target_identification)
    if mode is None:
        raise ModeError(f"unknown target identification {options.target_identification!r}; "
                        f"choose one of {', '.join(sorted(MODES))}")
    if isa not in mode.isas:
        raise ModeError(f"{mode.name} requires {' or '.join(ISA_NAMES[name] for name in sorted(mode.isas))}; "
                        f"this module is {ISA_NAMES.get(isa, isa)}")
    missing = [(what, flag) for field, what, flag in mode.required if not getattr(options, field)]
    if missing:
        raise ModeError(f"{mode.name} requires " + ", ".join(what for what, _ in missing) +
                        "; drop " + " and ".join(flag for _, flag in missing))
    if mode.name == "aarch64-bti-pac" and options.enable_fault_publishing:
        raise ModeError("aarch64-bti-pac does not support adaptive fault prechecks; "
                        "use --target-identification=software or drop --adaptive-fault-precheck")
    if options.enable_fault_continue_secret_indirect and not options.enable_fault_continue:
        raise ModeError("--fault-continue-secret-indirect requires --fault-continue")
    if options.enable_fault_continue and options.enable_fault_publishing:
        raise ModeError("--fault-continue cannot be combined with --adaptive-fault-precheck: "
                        "the precheck stub ends the window at a low address instead of faulting")
    if options.enable_fault_publishing and (isa not in ("x64", "aarch64", "riscv64") or
                                          not options.enable_checkpoints or options.debug_source):
        raise ModeError("adaptive fault prechecks require a supported 64-bit ISA, checkpoints and no source-line emission")
    if component:
        defaults = type(options)()
        changed = [f"{field} ({remedy})" for field, remedy in COMPONENT_FIXED.items()
                   if getattr(options, field) != getattr(defaults, field)]
        if changed:
            raise ModeError("component rewriting requires the default instrumentation: " + "; ".join(changed))
    return mode


def option_fields(options_type):
    return {field.name for field in fields(options_type)}
