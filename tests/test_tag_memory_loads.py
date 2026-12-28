"""A wrong-path load from tag memory has memory tag 0: the tag address of a tag address is application memory."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

from teapot.arch import AArch64Architecture, RISCV64Architecture, X64Architecture
from teapot.datacls.dift_layout import TAG_WINDOW_SHIFT
from teapot.passes.transient.lazy_dift import transient_replay_pass
from dift_layout_data import layout_data_path, load_layouts
from runtime_contract_support import fixture_layout
from llvm_support import optimized

CHECK = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
extern unsigned char dift_reg_tags[48];
extern uint64_t scratchpad[];
void *memory_history_top;
unsigned char dift_reg_queued_tags[48] __attribute__((aligned(16)));
unsigned char dift_reg_queue_pending[8];
extern void func(void);
static unsigned char tag_of_load(unsigned char *address) {
    scratchpad[SLOT] = (uintptr_t)address;
    dift_reg_tags[3] = 0x55;
    func();
    return dift_reg_tags[3];
}
int main(void) {
    const uintptr_t pages[] = {PAGES};
    for (unsigned i = 0; i < sizeof pages / sizeof *pages; ++i) {
        unsigned char *data = (void *)pages[i], *tags = (void *)(pages[i] ^ XOR_MASK);
        assert(mmap(data, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == data);
        assert(mmap(tags, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == tags);
        memset(data, 0xff, 4096);
        tags[64] = 4;
        assert(tag_of_load(data + 64) == 4);
        assert(tag_of_load(data + 128) == 0);
        assert(tag_of_load(tags + 64) == 0);
        assert(tag_of_load(tags + 128) == 0);
    }
    return 0;
}
'''
# One page in each application range that a test process can map.
PAGES = {"x64": (0x100000000000 - 4096, 0x510000000000, 0x700000000000),
         "aarch64": (0x6000000000, 0x1ffe0000000), "riscv64": (0x5000000000,)}


class TagMemoryLoadTests(unittest.TestCase):
    def _run(self, arch, slot, build):
        cc = "gcc" if arch.name == "x64" else arch.name + "-linux-gnu-gcc"
        launcher = [] if arch.name == "x64" else ["qemu-" + arch.name, "-L", f"/usr/{arch.name}-linux-gnu"]
        if not shutil.which(cc) or (launcher and not shutil.which(launcher[0])) or (
                arch.name == "x64" and platform.machine() != "x86_64"):
            self.skipTest("target compiler and execution environment required")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pages = ",".join(map(hex, PAGES[arch.name]))
            (root / "check.c").write_text(CHECK)
            flags = ["-march=rv64gc", "-mabi=lp64d", "-Wl,--no-relax"] if arch.name == "riscv64" else []
            built = subprocess.run(
                [cc, "-O2", "-no-pie", *flags, f"-DSLOT={slot}", f"-DPAGES={pages}",
                 f"-DXOR_MASK={fixture_layout(arch.name).xor_mask:#x}UL",
                 root / "check.c", build(root), "-o", root / "check"], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([*launcher, root / "check"], capture_output=True, text=True, timeout=15)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)

    def test_replayed_load(self):
        for arch in (X64Architecture(), AArch64Architecture(), RISCV64Architecture()):
            for size in (1, 8):
                with self.subTest(arch=arch.name, size=size):
                    replay = transient_replay_pass(arch, SimpleNamespace(abi=arch.abi), None, None,
                                                   dift_layout=fixture_layout(arch.name))
                    replay._reset()
                    slot = replay.scratchpad_offset
                    address = replay._load("i64", replay._build_gep(
                        "i64", "scratchpad", slot, ptr_type=replay.SCRATCHPAD_ARR_TYPE))
                    tag = replay._alloca("i8")
                    replay._store("i8", "0", tag)
                    replay._or_shadow_mem_tag_into_tag(tag, address, size=size)
                    replay._store("i8", replay._load("i8", tag), replay._build_gep(
                        "i8", "dift_reg_tags", 3, ptr_type=replay.DIFT_REG_TAGS_TYPE))

                    def build(root):
                        ir = optimized(replay, replay._format_llvm_ir(
                            "\n".join(replay.llvm_ir), target_triple=replay.target_triple))
                        (root / "replay.o").write_bytes(replay.target_machine.emit_object(ir))
                        return root / "replay.o"

                    self._run(arch, slot, build)

    def test_x64_policy_snippet(self):
        arch = X64Architecture()
        tag, address = (arch.abi.get_register(name) for name in ("rcx", "rsi"))

        def build(root):
            (root / "snippet.S").write_text(f"""
                .intel_syntax noprefix
                .globl func, dift_reg_tags, scratchpad
            func:
                xor ecx, ecx
                mov rsi, scratchpad
                {arch.dift_or_mem_tag_snippet(tag, address, fixture_layout("x64"))}
                mov dift_reg_tags+3, cl
                ret
                .bss
                .balign 16
            dift_reg_tags: .skip 48
            scratchpad: .skip 8
                .section .note.GNU-stack,"",@progbits
            """)
            return root / "snippet.S"

        self._run(arch, 0, build)

    @unittest.skipUnless(layout_data_path().is_file(), "requires the libcheckpoint checkout")
    def test_windows_separate_tags_from_application_memory(self):
        for layout in load_layouts()[0].values():
            for start, end in layout.app_ranges:
                for address in (start, end - 1):
                    for expected in (False, True):
                        with self.subTest(layout=layout.name, address=hex(address), tag=expected):
                            window = (address ^ (layout.xor_mask if expected else 0)) >> TAG_WINDOW_SHIFT
                            self.assertEqual(expected, any(
                                first <= window < last for first, last in layout.tag_windows))


if __name__ == "__main__":
    unittest.main()
