#ifndef EMPTY_FDE_LIBRARY
#include "component_exceptions.cpp"
#else
extern "C" void leaf() {}
#endif

// GNU ld discards FDEs that are already empty in an input object. The test
// helper zeros this uncalled nop's linked FDE range, preserving all code.
asm(".pushsection .text\n"
    ".globl empty_unwind_range\n"
    ".type empty_unwind_range, %function\n"
    "empty_unwind_range:\n"
    ".cfi_startproc\n"
    ".cfi_def_cfa_offset 32\n"
    "nop\n"
    ".cfi_endproc\n"
    ".size empty_unwind_range, .-empty_unwind_range\n"
    ".popsection\n");
