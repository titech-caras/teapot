/* A generic regression input for Teapot's AArch64 dest32 jump-table recovery (not taken from any library).

   run() is a byte-code interpreter: a switch in a loop. The empty inline asm keeps LLVM from compressing the
   jump table (AArch64CompressJumpTables skips functions with inline asm), so Clang emits JumpTableDest32
   (adr xB, . ; ldrsw ; add ; br). The calls in the loop make it keep the loop-invariant table address in a
   callee-saved register set up before the loop, so the ADRP/ADD is not in the dispatch's parent block and the
   dispatch is reached from the loop entry and from every case's back edge. */

__attribute__((noinline)) int ext(int v)
{
    __asm__ volatile("" : "+r"(v));
    return v * 3 + 1;
}

int run(const unsigned char *code, int n)
{
    int acc = 0, pc = 0;
    while (pc < n) {
        unsigned op = code[pc++];
        __asm__ volatile("" : "+r"(op));
        switch (op) {
        case 0: acc += 1; break;
        case 1: acc -= 3; break;
        case 2: acc *= 5; break;
        case 3: acc = ext(acc); break;
        case 4: acc ^= 0x55; break;
        case 5: acc = acc / 2; break;
        case 6: acc += pc; break;
        case 7: acc = ext(acc + 7); break;
        case 8: acc <<= 1; break;
        case 9: return acc;
        case 10: acc = ext(acc) - ext(pc); break;
        case 11: acc |= 0x100; break;
        case 12: acc &= 0xff0; break;
        case 13: acc -= pc * 3; break;
        case 14: acc = ext(acc ^ pc); break;
        case 15: acc += acc >> 3; break;
        case 16: acc = (acc << 4) - acc; break;
        default: acc = -acc; break;
        }
    }
    return acc;
}

