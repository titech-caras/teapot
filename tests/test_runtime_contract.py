import io
import json
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import gtirb
from gtirb_rewriting.abi import _ABIS

from teapot.arch import get_arch
from teapot.pipeline import InstrumentationOptions
from teapot.preprocess.contract_record import (
    ANCHOR_OFFSET, NOTE_OWNER, NOTE_SECTION, NOTE_TYPE_RECORD, RECORD_AUX_DATA, RECORD_HEADER_SIZE,
    RECORD_KIND_MODULE, RECORD_MAGIC, RECORD_SECTION, add_contract_record)
from teapot.runtime_contract import (
    RuntimeContractError, SHADOW_MAPPING_ABI, abi_fingerprint, capability_bits, contract_anchor, load_runtime_contract)
from runtime_contract_support import FIXTURES, fixture_contract, fixture_contract_path, runtime_contract

ROOT = Path(__file__).resolve().parents[1]
ISAS = {"x64": gtirb.Module.ISA.X64, "aarch64": gtirb.Module.ISA.ARM64, "riscv64": gtirb.Module.ISA.RISCV64}


def arch_and_abi(name):
    arch = get_arch(gtirb.Module(name="probe", isa=ISAS[name]))
    return arch, arch.register_abi(_ABIS)


def edited_contract(directory, name, edit, *, refingerprint=True):
    """A copy of a fixture contract, changed by ``edit(data)``."""
    data = json.loads(fixture_contract_path(name).read_text())
    edit(data)
    if refingerprint:
        data["fingerprint"] = abi_fingerprint(data["abi"])
        data["anchor"] = contract_anchor(data["version"], data["fingerprint"])
    path = Path(directory) / "edited.contract.json"
    path.write_text(json.dumps(data))
    return path


def with_shadow_enforcement(data, mode):
    data["abi"].update(SHADOW_MAPPING_ABI, shadow_mapping_enforcement=mode)
    data["capabilities"].update(shadow_mapping_enforcement=bool(mode))
    data["capability_bits"] = capability_bits(name for name, enabled in data["capabilities"].items() if enabled)


class RuntimeContractLoadTests(unittest.TestCase):
    def test_enforcement_preserves_fault_modes_and_only_current_v2_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("x64", "aarch64", "riscv64"):
                arch, abi = arch_and_abi(name)
                for mode in (None, 0, 1):
                    for training, publishing in ((0, 0), (1, 0), (1, 1)):
                        def combined(data):
                            data["abi"].update(fault_training=training, fault_publishing=publishing)
                            data["capabilities"].update(fault_training=bool(training), fault_publishing=bool(publishing))
                            if mode is not None:
                                with_shadow_enforcement(data, mode)
                            data["capability_bits"] = capability_bits(
                                key for key, present in data["capabilities"].items() if present)
                        with self.subTest(isa=name, mode=mode, training=training, publishing=publishing):
                            contract = load_runtime_contract(edited_contract(directory, name, combined))
                            self.assertEqual(len(contract.capabilities & {"fault_training", "fault_publishing"}),
                                             training + publishing)
                            bits, _ = contract.check(arch, abi, InstrumentationOptions(
                                enable_fault_training=bool(training), enable_fault_publishing=bool(publishing)))
                            self.assertEqual(bits & 0x700, (training << 8) | (publishing << 9) | (bool(mode) << 10))
                for change in (
                    lambda data: data["abi"].update({"fault_windows.version": 0}),
                    lambda data: data["abi"].update({"fault_sites.header_size": 0}),
                    lambda data: data["abi"].update({"shadow_registry.capacity": 64}),
                ):
                    with self.subTest(isa=name, malformed=True):
                        contract = load_runtime_contract(edited_contract(directory, name, change))
                        with self.assertRaises(RuntimeContractError):
                            contract.check(arch, abi, InstrumentationOptions())
                for change in (
                    lambda data: data.update(version=1),
                    lambda data: data["capabilities"].pop("fault_training"),
                    lambda data: data["capabilities"].update(shadow_mapping_enforcement=False),
                    lambda data: data["abi"].update(fault_publishing=1),
                ):
                    with self.subTest(isa=name, incompatible=True), self.assertRaises(RuntimeContractError):
                        load_runtime_contract(edited_contract(directory, name, change))

    def test_enforcement_mode_requires_matching_capability_and_complete_abi(self):
        arch, abi = arch_and_abi("x64")
        options = InstrumentationOptions()
        legacy = fixture_contract("x64")
        self.assertFalse(legacy.shadow_mapping_enforcement)
        with tempfile.TemporaryDirectory() as directory:
            modes = []
            for mode in (0, 1):
                contract = load_runtime_contract(edited_contract(directory, "x64",
                    lambda data: with_shadow_enforcement(data, mode)))
                modes.append(contract)
                bits, _ = contract.check(arch, abi, options)
                self.assertEqual(contract.shadow_mapping_enforcement, bool(mode))
                self.assertEqual(bool(bits & 0x400), bool(mode))
            self.assertNotEqual(modes[0].fingerprint, modes[1].fingerprint)
            self.assertNotEqual(legacy.fingerprint, modes[1].fingerprint)
            for edit in (lambda data: data["abi"].update(shadow_mapping_enforcement=2),
                         lambda data: data["abi"].update(shadow_mapping_enforcement=0)):
                def mismatch(data):
                    with_shadow_enforcement(data, 1)
                    edit(data)
                with self.assertRaisesRegex(RuntimeContractError, "shadow_mapping_enforcement"):
                    load_runtime_contract(edited_contract(directory, "x64", mismatch))
            for key in SHADOW_MAPPING_ABI:
                def mismatch(data):
                    with_shadow_enforcement(data, 1)
                    data["abi"][key] += 1
                contract = load_runtime_contract(edited_contract(directory, "x64", mismatch))
                with self.assertRaisesRegex(RuntimeContractError, key.replace(".", r"\.")):
                    contract.check(arch, abi, options)
            def incomplete(data):
                with_shadow_enforcement(data, 1)
                data["abi"].pop("shadow_registry.capacity")
            contract = load_runtime_contract(edited_contract(directory, "x64", incomplete))
            with self.assertRaisesRegex(RuntimeContractError, "shadow_registry.capacity"):
                contract.check(arch, abi, options)

    def test_fixtures_load_with_their_fingerprints(self):
        for path in sorted(FIXTURES.glob("*.contract.json")):
            with self.subTest(path=path.name):
                contract = load_runtime_contract(path)
                data = json.loads(path.read_text())
                self.assertEqual(contract.fingerprint, data["fingerprint"])
                self.assertEqual(contract.anchor, data["anchor"])

    def test_unusable_files_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = (
                ("missing or malformed ABI field dift.layout", lambda data: data["abi"].pop("dift.layout"), True),
                ("runtime values must be integers",
                 lambda data: data["runtime"].update({"max_checkpoints": "1"}), True),
                ("not a libcheckpoint runtime contract", lambda data: data.update(schema="other"), True),
                ("contract version 3", lambda data: data.update(version=3), True),
                ("is not the hash of its ABI section",
                 lambda data: data["abi"].update({"memlog.entry_size": 32}), False),
                ("capability_bits disagrees", lambda data: data.update(capability_bits=0), True),
                ("unknown or missing capabilities", lambda data: data["capabilities"].update(future=True), True),
                ("ABI values must be integers or strings",
                 lambda data: data["abi"].update({"little_endian": True}), True),
                ("missing or malformed ABI field coverage", lambda data: data["abi"].pop("coverage"), True),
                ("missing or malformed ABI field coverage", lambda data: data["abi"].update(coverage=2), True),
                ("missing or malformed ABI field coverage", lambda data: data["abi"].update(coverage="1"), True),
                # The mode is the archive's COVERAGE switch, which sets both.
                ("the coverage capability disagrees with ABI field coverage",
                 lambda data: data["abi"].update(coverage=1), True),
                ("the coverage capability disagrees with ABI field coverage",
                 lambda data: data.update(capabilities=dict(data["capabilities"], coverage=True),
                                          capability_bits=data["capability_bits"] | capability_bits({"coverage"})),
                 True),
            )
            for message, edit, refingerprint in cases:
                with self.subTest(message=message):
                    path = edited_contract(directory, "x64", edit, refingerprint=refingerprint)
                    with self.assertRaisesRegex(RuntimeContractError, message):
                        load_runtime_contract(path)
            with self.assertRaisesRegex(RuntimeContractError, "cannot read the runtime contract"):
                load_runtime_contract(Path(directory) / "missing.contract.json")


class RuntimeContractCheckTests(unittest.TestCase):
    def test_every_fixture_matches_what_teapot_emits(self):
        for name, isa, options in (
                ("x64", "x64", InstrumentationOptions()),
                ("aarch64", "aarch64", InstrumentationOptions()),
                ("aarch64-bti", "aarch64", InstrumentationOptions(target_identification="aarch64-bti-pac")),
                ("aarch64-mte", "aarch64", InstrumentationOptions(aarch64_tag_storage="mte")),
                ("riscv64", "riscv64", InstrumentationOptions()),
                ("x64-coverage", "x64", InstrumentationOptions()),
                ("aarch64-coverage", "aarch64", InstrumentationOptions()),
                ("riscv64-coverage", "riscv64", InstrumentationOptions())):
            for nested in (False, True):
                with self.subTest(runtime=name, nested=nested):
                    arch, abi = arch_and_abi(isa)
                    contract = runtime_contract(name, nested=nested)
                    options_here = InstrumentationOptions(**{**options.__dict__,
                                                             "enable_nested_speculation": nested})
                    bits, layout = contract.check(arch, abi, options_here)
                    self.assertEqual(layout.name, contract.abi["dift.layout"])
                    expected = {"dift_runtime"} | ({"nested", "hashed_nested"} if nested else set())
                    expected |= {"x64_vector_full"} if isa == "x64" else set()
                    expected |= ({"aarch64_bti_pac"} if options.target_identification == "aarch64-bti-pac"
                                 else set())
                    expected |= {"riscv64_float_state"} if isa == "riscv64" else set()
                    expected |= {"coverage"} if name.endswith("-coverage") else set()
                    self.assertEqual(bits, capability_bits(expected))

    def assertRefused(self, name, options, pattern, *, edit=None, isa=None, dift_layout_name=None):
        isa = isa or name.split("-")[0]
        arch, abi = arch_and_abi(isa)
        with tempfile.TemporaryDirectory() as directory:
            contract = (load_runtime_contract(edited_contract(directory, name, edit)) if edit
                        else runtime_contract(name))
            with self.assertRaisesRegex(RuntimeContractError, pattern):
                contract.check(arch, abi, options, dift_layout_name)

    def test_abi_differences_name_each_field(self):
        options = InstrumentationOptions()
        self.assertRefused("x64", options, r"abi\.memlog\.entry_size: runtime 32, Teapot emits 24",
                           edit=lambda data: data["abi"].update({"memlog.entry_size": 32}))
        self.assertRefused("aarch64", options,
                           r"abi\.target_metadata\.scratch_reg: runtime 56, Teapot emits 24",
                           edit=lambda data: data["abi"].update({"target_metadata.scratch_reg": 56}))
        self.assertRefused("riscv64", options, r"abi\.dift\.reg\.t0: runtime 6, Teapot emits 5",
                           edit=lambda data: data["abi"].update({"dift.reg.t0": 6}))
        self.assertRefused("x64", options, r"abi\.future\.field: the runtime has 1, which this Teapot does not know",
                           edit=lambda data: data["abi"].update({"future.field": 1}))
        self.assertRefused("x64", options, r"abi\.dift\.tag\.secret: Teapot emits 2; the runtime has no such field",
                           edit=lambda data: data["abi"].pop("dift.tag.secret"))

    def test_options_the_archive_cannot_serve(self):
        self.assertRefused("x64", InstrumentationOptions(), "describes a x64 runtime; this module is aarch64",
                           isa="aarch64")
        self.assertRefused("x64", InstrumentationOptions(enable_nested_speculation=True),
                           "capability nested: nested speculation needs the nested runtime")
        self.assertRefused("aarch64", InstrumentationOptions(target_identification="aarch64-bti-pac"),
                           "capability aarch64_bti_pac")
        self.assertRefused("aarch64-mte", InstrumentationOptions(), "tag storage: the runtime uses mte")
        self.assertRefused("aarch64", InstrumentationOptions(aarch64_tag_storage="mte"),
                           "tag storage: the runtime uses shadow")
        self.assertRefused("x64", InstrumentationOptions(), "--dift-layout asks for x64-la48",
                           dift_layout_name="x64-la48")
        self.assertRefused("x64", InstrumentationOptions(), "capability dift_runtime",
                           edit=lambda data: data.update(
                               capabilities=dict(data["capabilities"], dift_runtime=False),
                               capability_bits=data["capability_bits"] & ~capability_bits({"dift_runtime"})))
        self.assertRefused("x64", InstrumentationOptions(), "capability x64_vector_full",
                           edit=lambda data: data.update(
                               capabilities=dict(data["capabilities"], x64_vector_full=False),
                               capability_bits=data["capability_bits"] & ~capability_bits({"x64_vector_full"})))
        # A single-level rewrite can ask for less vector state than the archive provides.
        arch, abi = arch_and_abi("x64")
        bits, _ = runtime_contract("x64").check(
            arch, abi, InstrumentationOptions(enable_dift=False, enable_port_gadgets=False,
                                              x64_vector_state="xmm0-7"))
        self.assertEqual(bits, 0)
        bits, _ = runtime_contract("x64").check(
            arch, abi, InstrumentationOptions(enable_dift=False, enable_port_gadgets=False,
                                              x64_vector_state="sse"))
        self.assertEqual(bits, capability_bits({"x64_vector_sse"}))
        # The x64 and AArch64 port-contention policies read the DIFT shadow without
        # DIFT propagation too; the RISC-V one reads register tags only.
        bits, _ = runtime_contract("x64").check(arch, abi, InstrumentationOptions(enable_dift=False))
        self.assertEqual(bits, capability_bits({"dift_runtime", "x64_vector_full"}))
        riscv, riscv_abi = arch_and_abi("riscv64")
        bits, _ = runtime_contract("riscv64").check(riscv, riscv_abi, InstrumentationOptions(enable_dift=False))
        self.assertEqual(bits, capability_bits({"riscv64_float_state"}))

    def test_application_range_fields_are_checked_on_load(self):
        cases = (
            ("dift.app_range_count must be an integer from 1 to 5",
             lambda abi: abi.update({"dift.app_range_count": 0})),
            ("dift.app_range_count must be an integer from 1 to 5",
             lambda abi: abi.update({"dift.app_range_count": 6})),
            ("dift.app_range_count must be an integer from 1 to 5",
             lambda abi: abi.update({"dift.app_range_count": "5"})),
            ("missing or malformed ABI field dift.app_range4.end", lambda abi: abi.pop("dift.app_range4.end")),
            ("dift.app_range4.start is past dift.app_range_count but not zero",
             lambda abi: abi.update({"dift.app_range_count": 4})),
        )
        with tempfile.TemporaryDirectory() as directory:
            for message, change in cases:
                with self.subTest(message=message), self.assertRaisesRegex(RuntimeContractError, message):
                    load_runtime_contract(edited_contract(directory, "x64", lambda data: change(data["abi"])))

    def test_riscv_checkpoints_need_the_float_state(self):
        # Without the FP state a rollback leaves the FP registers and FCSR as the
        # speculative path left them; nothing proves a module free of them.
        self.assertRefused("riscv64-nofp", InstrumentationOptions(),
                           "capability riscv64_float_state: a rollback would not restore the floating-point "
                           "registers and FCSR; build the runtime with -DTEAPOT_ENABLE_RISCV_FLOAT_STATE=ON",
                           isa="riscv64")
        riscv, abi = arch_and_abi("riscv64")
        bits, _ = runtime_contract("riscv64").check(riscv, abi, InstrumentationOptions())
        self.assertTrue(bits & capability_bits({"riscv64_float_state"}))
        # Without checkpoints nothing rolls back.
        bits, _ = runtime_contract("riscv64-nofp").check(riscv, abi, InstrumentationOptions(enable_checkpoints=False))
        self.assertFalse(bits & capability_bits({"riscv64_float_state"}))

    def test_application_ranges_are_fingerprinted(self):
        # The ranges come from the runtime and enter the fingerprint, so an archive
        # whose shadow covers other ranges under the same layout name has another
        # anchor and cannot be linked in its place.
        contract = runtime_contract("x64")
        layout = contract.dift_layout()
        self.assertEqual(len(layout.app_ranges), contract.abi["dift.app_range_count"])
        self.assertEqual(layout.app_ranges[-1], (contract.abi["dift.app_range4.start"],
                                                 contract.abi["dift.app_range4.end"]))
        arch, abi = arch_and_abi("x64")
        with tempfile.TemporaryDirectory() as directory:
            narrower = load_runtime_contract(edited_contract(directory, "x64", lambda data: data["abi"].update(
                {"dift.app_range4.end": data["abi"]["dift.app_range4.end"] - 0x1000})))
            self.assertNotEqual(narrower.anchor, contract.anchor)
            _, checked = narrower.check(arch, abi, InstrumentationOptions())
            self.assertEqual(checked.app_ranges[-1][1], contract.abi["dift.app_range4.end"] - 0x1000)
            with self.assertRaisesRegex(RuntimeContractError, "not the hash of its ABI section"):
                load_runtime_contract(edited_contract(directory, "x64", lambda data: data["abi"].update(
                    {"dift.app_range4.end": 0}), refingerprint=False))

    def test_x64_vector_state_matrix(self):
        # A runtime built with a forced TEAPOT_X64_VECTOR_STATE saves that much
        # whatever the rewrite asks for, so it serves a rewrite only if that is
        # at least what the rewrite needs; auto needs the full state.
        order = {"xmm0-7": 1, "sse": 2, "avx": 3, "full": 4, "auto": 4}
        provides = {0: {"x64_vector_sse", "x64_vector_avx", "x64_vector_full"},
                    1: set(), 2: {"x64_vector_sse"}, 3: {"x64_vector_sse", "x64_vector_avx"},
                    4: {"x64_vector_sse", "x64_vector_avx", "x64_vector_full"}}
        arch, abi = arch_and_abi("x64")
        vector = {"x64_vector_sse", "x64_vector_avx", "x64_vector_full"}
        with tempfile.TemporaryDirectory() as directory:
            for forced, names in provides.items():
                def edit(data, names=names):
                    capabilities = {name: (value if name not in vector else name in names)
                                    for name, value in data["capabilities"].items()}
                    data.update(capabilities=capabilities, capability_bits=capability_bits(
                        name for name, value in capabilities.items() if value))
                contract = load_runtime_contract(edited_contract(directory, "x64", edit))
                for state, level in order.items():
                    options = InstrumentationOptions(x64_vector_state=state)
                    with self.subTest(forced=forced, state=state):
                        if forced == 0 or forced >= level:
                            contract.check(arch, abi, options)
                        else:
                            with self.assertRaisesRegex(RuntimeContractError, "capability x64_vector_"):
                                contract.check(arch, abi, options)


class CoverageModeTests(unittest.TestCase):
    """Speculative coverage only for a runtime built for a fuzzer, fixed by its contract."""

    def test_the_runtime_decides_the_coverage_pushes(self):
        for isa in ("x64", "aarch64", "riscv64"):
            arch, abi = arch_and_abi(isa)
            for nested in (False, True):
                with self.subTest(isa=isa, nested=nested):
                    plain = fixture_contract(isa, nested=nested)
                    covered = fixture_contract(isa, nested=nested, coverage=True)
                    options = InstrumentationOptions(enable_nested_speculation=nested)
                    self.assertFalse(plain.coverage)
                    self.assertTrue(covered.coverage)
                    self.assertFalse(plain.emits_coverage(options))
                    self.assertTrue(covered.emits_coverage(options))
                    # A rewrite that pushes guards requires the runtime that replays them.
                    plain_bits, _ = plain.check(arch, abi, options)
                    covered_bits, _ = covered.check(arch, abi, options)
                    self.assertEqual(covered_bits, plain_bits | capability_bits({"coverage"}))
                    self.assertFalse(plain_bits & capability_bits({"coverage"}))
                    # --disable-gadgets skips them, even for a fuzzer's runtime.
                    no_gadgets = InstrumentationOptions(enable_gadgets=False, enable_nested_speculation=nested)
                    self.assertFalse(covered.emits_coverage(no_gadgets))
                    bits, _ = covered.check(arch, abi, no_gadgets)
                    self.assertFalse(bits & capability_bits({"coverage"}))

    def test_the_mode_is_part_of_the_fingerprint(self):
        # The two builds differ in the coverage mode alone, and their anchors
        # differ: a module rewritten for one does not link with the other.
        for isa in ("x64", "aarch64", "riscv64"):
            with self.subTest(isa=isa):
                plain, covered = fixture_contract(isa), fixture_contract(isa, coverage=True)
                self.assertEqual({key for key in set(plain.abi) | set(covered.abi)
                                  if plain.abi.get(key) != covered.abi.get(key)}, {"coverage"})
                self.assertEqual(plain.capabilities ^ covered.capabilities, {"coverage"})
                self.assertNotEqual(plain.fingerprint, covered.fingerprint)
                self.assertNotEqual(plain.anchor, covered.anchor)
        with tempfile.TemporaryDirectory() as directory:
            def enable(data):
                data["abi"]["coverage"] = 1
                data["capabilities"]["coverage"] = True
                data["capability_bits"] |= capability_bits({"coverage"})
            edited = load_runtime_contract(edited_contract(directory, "x64", enable))
            self.assertEqual(edited.anchor, fixture_contract("x64", coverage=True).anchor)
            with self.assertRaisesRegex(RuntimeContractError, "not the hash of its ABI section"):
                load_runtime_contract(edited_contract(directory, "x64", enable, refingerprint=False))

    @unittest.skipUnless(shutil.which("cc"), "requires an ELF compiler and linker")
    def test_a_module_for_the_other_mode_does_not_link(self):
        # The module record refers to its runtime's anchor, which only an archive
        # of the same coverage mode defines (libcheckpoint's runtime record).
        plain, covered = fixture_contract("x64"), fixture_contract("x64", coverage=True)
        for module_contract, runtime in ((plain, covered), (covered, plain), (plain, plain)):
            with self.subTest(module=module_contract.coverage, runtime=runtime.coverage), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "runtime.S").write_text(
                    f".text\n.global _start\n_start: ret\n.section libcheckpoint_contract,\"a\"\n"
                    f".global {runtime.anchor}\n{runtime.anchor}: .8byte 0\n"
                    '.section .note.GNU-stack,"",@progbits\n')
                (root / "module.S").write_text(
                    f'.section {RECORD_SECTION},"a"\n.balign 8\n.8byte {module_contract.anchor}\n'
                    '.section .note.GNU-stack,"",@progbits\n')
                result = subprocess.run(["cc", "-nostdlib", "-no-pie", "-Wl,-e,_start", "runtime.S", "module.S",
                                         "-o", "linked"], cwd=root, capture_output=True, text=True)
                if module_contract is runtime:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(module_contract.anchor, result.stderr)


class NestedDensityContractTests(unittest.TestCase):
    def test_density_rejections_precede_input_loading(self):
        from teapot import cmdline
        for arguments, manifest, expected in (
                (["--nested-density", "0"], "x64", "requires --enable-nested-speculation"),
                (["--enable-nested-speculation", "--nested-density", "1"], "x64-nested", "maximum of 0"),
                (["--enable-nested-speculation", "--nested-density", "4"], "x64-nested", "invalid choice"),
        ):
            argv = ["teapot", "missing-input", "output", "--runtime-contract", str(fixture_contract_path(manifest))]
            with self.subTest(arguments=arguments), redirect_stderr(io.StringIO()) as err, \
                    patch("sys.argv", [*argv, *arguments]), patch.object(gtirb.IR, "load_protobuf") as load_ir:
                with self.assertRaises(SystemExit) as exited:
                    cmdline.main()
                self.assertIn(expected, err.getvalue() + str(exited.exception))
                load_ir.assert_not_called()

    def test_density_record_encoding(self):
        for name, isa in ISAS.items():
            # Exercise the wire format independently of the installed schedules.
            contract = fixture_contract(name, nested=True)
            contract = replace(contract, runtime={**contract.runtime, "nested_density_max": 3})
            bits = capability_bits({"nested", "hashed_nested"})
            records = {}
            for density in (None, 0, 1, 2, 3):
                with self.subTest(isa=name, density=density):
                    module = gtirb.Module(name="probe", isa=isa)
                    gtirb.Symbol(name=contract.anchor, payload=gtirb.ProxyBlock(module=module), module=module)
                    options = InstrumentationOptions(enable_nested_speculation=True, nested_density=density)
                    block = add_contract_record(module, contract, bits, options)
                    data = bytes(block.byte_interval.contents)
                    records[density] = data
                    header_size, json_size = struct.unpack_from("<II", data, 8)
                    expected_size = RECORD_HEADER_SIZE + (8 if density else 0)
                    self.assertEqual(header_size, expected_size)
                    policy = json.loads(data[header_size:header_size + json_size])["policy"]["options"]
                    if density:
                        self.assertEqual(struct.unpack_from("<Q", data, RECORD_HEADER_SIZE), (density,))
                        self.assertEqual(policy["nested_density"], density)
                    else:
                        self.assertNotIn("nested_density", policy)
            self.assertEqual(records[None], records[0])

    def test_density_requires_nesting_and_runtime_support(self):
        arch, abi = arch_and_abi("x64")
        nested = fixture_contract("x64", nested=True)
        options = InstrumentationOptions(enable_nested_speculation=True)
        for density in (None, 0):
            nested.check(arch, abi, replace(options, nested_density=density))
        for density in (0, 1, 2, 3):
            with self.subTest(density=density), self.assertRaisesRegex(RuntimeContractError, "requires --enable"):
                fixture_contract("x64").check(arch, abi, InstrumentationOptions(nested_density=density))
        for density in (1, 2, 3):
            with self.subTest(density=density), self.assertRaisesRegex(RuntimeContractError, "maximum of 0"):
                nested.check(arch, abi, replace(options, nested_density=density))
        # A current hashed archive implements densities 0..3.
        capable = replace(nested, runtime={**nested.runtime, "nested_density_max": 3})
        for density in (None, 0, 1, 2, 3):
            capable.check(arch, abi, replace(options, nested_density=density))
        for density in (-1, 4, 1.0, True, "0"):
            with self.subTest(density=density), self.assertRaisesRegex(RuntimeContractError, "integer from 0 to 3"):
                nested.check(arch, abi, replace(options, nested_density=density))

    def test_density_max_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, value in (("x64", 0), ("x64-nested", -1), ("x64-nested", 4), ("x64-nested", True)):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(
                        RuntimeContractError, "nested_density_max|runtime values must be integers"):
                    path = edited_contract(directory, name, lambda data: data["runtime"].update(nested_density_max=value),
                                           refingerprint=False)
                    load_runtime_contract(path)


class ContractRecordTests(unittest.TestCase):
    def test_module_record_layout(self):
        contract = fixture_contract("aarch64")
        module = gtirb.Module(name="probe", isa=gtirb.Module.ISA.ARM64)
        anchor = gtirb.Symbol(name=contract.anchor, payload=gtirb.ProxyBlock(module=module), module=module)
        options = InstrumentationOptions(enable_nested_speculation=True)
        bits = capability_bits({"nested", "dift_runtime"})
        block = add_contract_record(module, contract, bits, options)

        section = block.byte_interval.section
        self.assertEqual(section.name, RECORD_SECTION)
        self.assertNotIn(gtirb.Section.Flag.Writable, section.flags)
        contents = bytes(block.byte_interval.contents)
        self.assertEqual(len(contents) % 8, 0)
        magic, version, kind, header_size, json_size, fingerprint, required = \
            struct.unpack_from("<IHHIIQQ", contents)
        self.assertEqual((magic, version, kind, header_size), (RECORD_MAGIC, contract.version, RECORD_KIND_MODULE,
                                                               RECORD_HEADER_SIZE))
        self.assertEqual((f"{fingerprint:016x}", required), (contract.fingerprint, bits))
        self.assertEqual(contents[ANCHOR_OFFSET:ANCHOR_OFFSET + 8], bytes(8))
        expression = block.byte_interval.symbolic_expressions[ANCHOR_OFFSET]
        self.assertIs(expression.symbol, anchor)
        self.assertEqual(module.aux_data["symbolicExpressionSizes"].data[
            gtirb.Offset(block.byte_interval, ANCHOR_OFFSET)], 8)
        record = json.loads(contents[header_size:header_size + json_size])
        self.assertEqual(record["requirements"], ["nested", "dift_runtime"])
        self.assertEqual(record["abi"], dict(contract.abi))
        self.assertEqual(record["policy"]["options"]["enable_nested_speculation"], True)
        self.assertEqual(json.loads(module.aux_data[RECORD_AUX_DATA].data), record)
        self.assertFalse(any(contents[header_size + json_size:]))
        self.assertNotIn("component", record)
        # A note refers to the record, so section GC keeps it.
        note = next(s for s in module.sections if s.name == NOTE_SECTION)
        interval = next(iter(note.byte_intervals))
        namesz, descsz, kind = struct.unpack_from("<III", bytes(interval.contents))
        self.assertEqual((namesz, descsz, kind), (len(NOTE_OWNER), 8, NOTE_TYPE_RECORD))
        (offset, expression), = interval.symbolic_expressions.items()
        self.assertEqual(offset, 12 + 12)
        self.assertIs(expression.symbol.referent, block)

    def test_record_states_the_coverage_mode(self):
        for coverage in (False, True):
            with self.subTest(coverage=coverage):
                contract = fixture_contract("x64", coverage=coverage)
                module = gtirb.Module(name="probe", isa=gtirb.Module.ISA.X64)
                gtirb.Symbol(name=contract.anchor, payload=gtirb.ProxyBlock(module=module), module=module)
                arch, abi = arch_and_abi("x64")
                options = InstrumentationOptions()
                bits, _ = contract.check(arch, abi, options)
                block = add_contract_record(module, contract, bits, options)
                contents = bytes(block.byte_interval.contents)
                _, _, _, header_size, json_size, _, required = struct.unpack_from("<IHHIIQQ", contents)
                record = json.loads(contents[header_size:header_size + json_size])
                self.assertIs(record["policy"]["coverage"], coverage)
                self.assertEqual("coverage" in record["requirements"], coverage)
                self.assertEqual(bool(required & capability_bits({"coverage"})), coverage)
                self.assertEqual(record["abi"]["coverage"], int(coverage))

    def test_component_record_names_its_component(self):
        contract = fixture_contract("x64")
        module = gtirb.Module(name="probe", isa=gtirb.Module.ISA.X64)
        gtirb.Symbol(name=contract.anchor, payload=gtirb.ProxyBlock(module=module), module=module)
        block = add_contract_record(module, contract, 0, InstrumentationOptions(), "ab" * 8)
        contents = bytes(block.byte_interval.contents)
        _, _, _, header_size, json_size, _, _ = struct.unpack_from("<IHHIIQQ", contents)
        self.assertEqual(json.loads(contents[header_size:header_size + json_size])["component"], "ab" * 8)

    def test_record_needs_the_imported_anchor(self):
        module = gtirb.Module(name="probe", isa=gtirb.Module.ISA.X64)
        with self.assertRaisesRegex(ValueError, "was not imported"):
            add_contract_record(module, fixture_contract("x64"), 0, InstrumentationOptions())


@unittest.skipUnless(shutil.which("cmake") and (ROOT / "libcheckpoint/CMakeLists.txt").is_file(),
                     "requires CMake and the libcheckpoint checkout")
class FixtureRegenerationTests(unittest.TestCase):
    """Keep legacy fixtures frozen; validate the current extension of each ABI."""

    CONFIGURATIONS = {
        "x64": ("gcc", "x86_64", []),
        "aarch64": ("aarch64-linux-gnu-gcc", "aarch64", ["-DTEAPOT_DIFT_LAYOUT=aarch64-vma42"]),
        "aarch64-bti": ("aarch64-linux-gnu-gcc", "aarch64",
                        ["-DTEAPOT_DIFT_LAYOUT=aarch64-vma42", "-DTEAPOT_EXPERIMENTAL_AARCH64_BTI=ON"]),
        "aarch64-mte": ("aarch64-linux-gnu-gcc", "aarch64",
                        ["-DTEAPOT_DIFT_LAYOUT=aarch64-vma42", "-DTEAPOT_AARCH64_TAG_STORAGE=mte"]),
        "riscv64": ("riscv64-linux-gnu-gcc", "riscv64", ["-DTEAPOT_ENABLE_RISCV_FLOAT_STATE=ON"]),
        "riscv64-nofp": ("riscv64-linux-gnu-gcc", "riscv64", []),
        # The runtimes built for a fuzzer.
        "x64-coverage": ("gcc", "x86_64", ["-DTEAPOT_ENABLE_COVERAGE=ON"]),
        "aarch64-coverage": ("aarch64-linux-gnu-gcc", "aarch64",
                             ["-DTEAPOT_DIFT_LAYOUT=aarch64-vma42", "-DTEAPOT_ENABLE_COVERAGE=ON"]),
        "riscv64-coverage": ("riscv64-linux-gnu-gcc", "riscv64",
                             ["-DTEAPOT_ENABLE_RISCV_FLOAT_STATE=ON", "-DTEAPOT_ENABLE_COVERAGE=ON"]),
    }

    def test_fixtures_match_the_runtime(self):
        for name, (compiler, processor, options) in self.CONFIGURATIONS.items():
            with self.subTest(runtime=name):
                if not shutil.which(compiler):
                    self.skipTest(f"requires {compiler}")
                with tempfile.TemporaryDirectory() as directory:
                    command = ["cmake", "-S", str(ROOT / "libcheckpoint"), "-B", directory,
                               "-DBUILD_TESTING=OFF", "-DTEAPOT_BUILD_NESTED_RUNTIME=ON",
                               f"-DCHECKPOINT_ARCH={processor}", *options]
                    if processor != "x86_64":
                        command += ["-DCMAKE_SYSTEM_NAME=Linux", f"-DCMAKE_SYSTEM_PROCESSOR={processor}",
                                    f"-DCMAKE_C_COMPILER={compiler}", f"-DCMAKE_ASM_COMPILER={compiler}"]
                    result = subprocess.run(command, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    # Editing a probed header must configure again.
                    depends = (Path(directory) / "CMakeFiles/Makefile.cmake").read_text()
                    for header in ("checkpoint.h", "config.h", "dift_support.h", "runtime_contract.h", "shadow_mapping.h"):
                        self.assertIn(f"libcheckpoint/include/{header}", depends)
                    for nested in (False, True):
                        archive = "libcheckpoint_nested_hashed" if nested else "libcheckpoint"
                        generated = json.loads((Path(directory) / f"{archive}.contract.json").read_text())
                        fixture = json.loads(fixture_contract_path(name, nested=nested).read_text())
                        # These archived fixtures deliberately exercise old-runtime
                        # eager fallback. Current builds add exactly this extension.
                        fixture["abi"].update(SHADOW_MAPPING_ABI, shadow_mapping_enforcement=1)
                        fixture["capabilities"].update(fault_training=False, fault_publishing=False,
                                                       shadow_mapping_enforcement=True,
                                                       fault_continue=False, transient_store_guard=False)
                        fixture["runtime"]["signal_installer_coverage"] = 1
                        if nested:
                            fixture["runtime"]["nested_density_max"] = 3
                        fixture["fingerprint"] = abi_fingerprint(fixture["abi"])
                        for field in ("version", "fingerprint", "abi", "capabilities", "runtime"):
                            self.assertEqual(generated[field], fixture[field],
                                             f"{name}{' nested' if nested else ''}: {field}; regenerate "
                                             "tests/fixtures/runtime_contracts from libcheckpoint")


if __name__ == "__main__":
    unittest.main()
