"""A function that the compiler could have split: every register is live over the jumps between its two halves.

program(machine) gives C and assembly. The hot half fills all registers with random values and jumps, the cold half stores
what arrives, fills them again and jumps back, where they are stored, too; once with plain jumps, once with conditional
ones. Then a call of a function that only returns. main() compares, and prints the registers
that arrived with another value. Used by test_parts.py.
"""
import random

ROUNDS = 5  # stored in the cold half and in the hot half, the same with conditional jumps, and after the call


def _x64():
    registers = [r for r in "rax rbx rcx rdx rsi rdi rbp r8 r9 r10 r11 r12 r13 r14 r15".split()]
    vectors = [f"xmm{n}" for n in range(16)]

    def fill(values, taken):
        text = [f"movabs ${values[v]:#x},%rax\nmovq %rax,%{v}" for v in vectors]
        text += [f"movabs ${values[r]:#x},%{r}" for r in registers if r != "rax"]
        # Flags last: CF, PF, AF, SF, OF random, ZF decides the conditional jump.
        return "\n".join(text) + f"\npushq ${values['flags'] & 0x895 | 0x202 | taken << 6}\npopfq\nmovabs ${values['rax']:#x},%rax"

    def store(at):
        text = [f"mov %{r},{at + 8 * i}(%rsp)" for i, r in enumerate(registers)]
        text += [f"movq %{v},{at + 8 * (len(registers) + i)}(%rsp)" for i, v in enumerate(vectors)]
        return "\n".join(text) + f"\npushfq\npop %rax\nand $0x8d5,%eax\nmov %rax,{at + 8 * 31}(%rsp)"

    def expected(values, taken):
        return [values[r] for r in registers + vectors] + [values["flags"] & 0x895 | taken << 6]

    saved = "rbx rbp r12 r13 r14 r15".split()
    enter = "\n".join(f"push %{r}" for r in saved) + "\npush %rdi\nsub $FRAME,%rsp"
    leave = "mov FRAME(%rsp),%rdi\nmov %rsp,%rsi\nmov $FRAME/8,%ecx\ncld\nrep movsq\nadd $FRAME+8,%rsp\n" + \
        "\n".join(f"pop %{r}" for r in reversed(saved)) + "\nret"
    return dict(names=registers + vectors + ["flags"], fill=fill, store=store, expected=expected, enter=enter, leave=leave,
                jump="jmp {}", branch="je {}", call="call {}", changed="flags")


def _aarch64():
    registers = [f"x{n}" for n in range(31)]
    vectors = [f"d{n}" for n in range(32)]

    def constant(register, value):
        return "\n".join(f"mov{'k' if n else 'z'} {register},#{value >> 16 * n & 0xffff:#x},lsl #{16 * n}" for n in range(4))

    def fill(values, taken):
        text = [constant("x0", values[v]) + f"\nfmov {v},x0" for v in vectors]
        text.append(f"mov x0,#{values['flags'] >> 28 << 28 & 0xb0000000 | taken << 30:#x}\nmsr nzcv,x0")
        return "\n".join(text + [constant(r, values[r]) for r in registers])

    def store(at):
        text = [f"str {r},[sp,#{at + 8 * i}]" for i, r in enumerate(registers + vectors)]
        return "\n".join(text) + f"\nmrs x0,nzcv\nstr x0,[sp,#{at + 8 * 63}]"

    def expected(values, taken):
        return [values[r] for r in registers + vectors] + [values["flags"] >> 28 << 28 & 0xb0000000 | taken << 30]

    pairs = [(f"x{n}", f"x{n + 1}") for n in range(19, 31, 2)] + [(f"d{n}", f"d{n + 1}") for n in range(8, 16, 2)]
    enter = "sub sp,sp,#176\n" + "\n".join(f"stp {a},{b},[sp,#{16 * i}]" for i, (a, b) in enumerate(pairs)) + \
        "\nstr x0,[sp,#160]\nsub sp,sp,#FRAME"
    leave = "ldr x0,[sp,#FRAME+160]\nmov x1,sp\nmov x2,#FRAME\n8: ldr x3,[x1],#8\nstr x3,[x0],#8\nsubs x2,x2,#8\nb.ne 8b\nadd sp,sp,#FRAME\n" + \
        "\n".join(f"ldp {a},{b},[sp,#{16 * i}]" for i, (a, b) in enumerate(pairs)) + "\nadd sp,sp,#176\nret"
    return dict(names=registers + vectors + ["nzcv"], fill=fill, store=store, expected=expected, enter=enter, leave=leave,
                jump="b {}", branch="b.eq {}", call="bl {}", changed="x30")


def _riscv64():
    registers = ["ra"] + [f"t{n}" for n in range(7)] + [f"s{n}" for n in range(12)] + [f"a{n}" for n in range(8)]
    vectors = [f"f{n}" for n in range(16)]  # not all: an offset from sp has 12 bits

    def fill(values, taken):  # a7 is zero where a conditional jump has to be taken
        text = [f"li t0,{values[v]:#x}\nfmv.d.x {v},t0" for v in vectors]
        return "\n".join(text + [f"li {r},{0 if r == 'a7' and taken else values[r]:#x}" for r in registers])

    def store(at):
        return "\n".join([f"sd {r},{at + 8 * i}(sp)" for i, r in enumerate(registers)] +
                         [f"fsd {v},{at + 8 * (len(registers) + i)}(sp)" for i, v in enumerate(vectors)])

    def expected(values, taken):
        return [0 if r == "a7" and taken else values[r] for r in registers + vectors]

    saved = ["ra"] + [f"s{n}" for n in range(12)]
    saved_vectors = ["f8", "f9"]
    enter = "addi sp,sp,-224\n" + "\n".join(f"sd {r},{8 * i}(sp)" for i, r in enumerate(saved)) + "\n" + \
        "\n".join(f"fsd {v},{8 * (13 + i)}(sp)" for i, v in enumerate(saved_vectors)) + "\nsd a0,200(sp)\nli t0,-FRAME\nadd sp,sp,t0"
    leave = "li t0,FRAME\nadd t1,sp,t0\nld a0,200(t1)\nmv a1,sp\n8: ld t2,0(a1)\nsd t2,0(a0)\naddi a0,a0,8\naddi a1,a1,8\nbne a1,t1,8b\nmv sp,t1\n" + \
        "\n".join(f"ld {r},{8 * i}(sp)" for i, r in enumerate(saved)) + "\n" + \
        "\n".join(f"fld {v},{8 * (13 + i)}(sp)" for i, v in enumerate(saved_vectors)) + "\naddi sp,sp,224\nret"
    return dict(names=registers + vectors, fill=fill, store=store, expected=expected, enter=enter, leave=leave,
                jump="jal zero,{}", branch="beqz a7,{}", call="jal ra,{}", changed="ra")


def program(machine, seed=1):
    """(C source, assembly source)"""
    rng = random.Random(seed)
    m = {"x64": _x64, "aarch64": _aarch64, "riscv64": _riscv64}[machine]()
    size = 8 * (len(m["names"]) + len(m["names"]) % 2)
    values = [{name: rng.getrandbits(64) for name in m["names"] + ["flags"]} for _ in range(5)]
    fill, store = m["fill"], m["store"]
    hot = [m["enter"], fill(values[0], 0), m["jump"].format("live_cold"), "live_back1:", store(size), fill(values[2], 1),
           m["branch"].format("live_cold2"), "live_back2:", store(3 * size), fill(values[4], 0), m["call"].format("live_leaf"),
           store(4 * size), m["leave"]]
    cold = ["live_cold:", store(0), fill(values[1], 0), m["jump"].format("live_back1"), "live_cold2:", store(2 * size),
            fill(values[3], 1), m["branch"].format("live_back2"), m["jump"].format("live_cold")]
    assembly = "\n".join([
        f".equ FRAME,{ROUNDS * size}", ".text", ".globl live", ".type live,%function", "live:", *hot, ".size live,.-live",
        '.section .text.unlikely,"ax",%progbits', ".type live_cold,%function", *cold, ".size live_cold,.-live_cold",
        ".globl live_leaf", ".type live_leaf,%function", "live_leaf:", "ret", ".size live_leaf,.-live_leaf",
        '.section .note.GNU-stack,"",%progbits', ""])
    expected = [m["expected"](values[n], n in (2, 3)) for n in range(5)]
    rows = ",\n".join("{" + ", ".join(f"{value:#x}ull" for value in row) + "}" for row in expected)
    names = ", ".join(f'"{name}"' for name in m["names"])
    changed = m["names"].index(m["changed"])  # by a call: the link register; no compiler relies on x64's flags behind one
    filler = "\n".join(f"__attribute__((noinline)) int fill{n}(int x) {{ return x * {n + 3} + (x > {n} ? fill{n - 1}(x - 1) : {n}); }}"
                       if n else "__attribute__((noinline)) int fill0(int x) { return x + 1; }" for n in range(60))
    return f"""
#include <stdint.h>
#include <stdio.h>
void live(uint64_t *);
static const uint64_t expected[{ROUNDS}][{len(m['names'])}] = {{{rows}}};
static const char *const names[] = {{{names}}};
static uint64_t found[{ROUNDS}][{size // 8}];
{filler}
int main(void) {{
    int wrong = 0;
    live(&found[0][0]);
    for (int round = 0; round < {ROUNDS}; round++)
        for (int i = 0; i < {len(m['names'])}; i++)
            if (found[round][i] != expected[round][i] && !(round == 4 && i == {changed})) {{
                printf("round %d: %s\\n", round, names[i]);
                wrong++;
            }}
    printf("%d registers wrong, %d\\n", wrong, fill59(9));
    return 0;
}}
""", assembly
