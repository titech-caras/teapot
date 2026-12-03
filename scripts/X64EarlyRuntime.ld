/* x64 and AArch64: ASan initialization can call an exported, instrumented program function.
   Map Teapot's shadow first, without enabling speculation before main. */
SECTIONS
{
  .preinit_array : ALIGN(8)
  {
    PROVIDE_HIDDEN (__preinit_array_start = .);
    KEEP (*:checkpoint.c.o(.preinit_array))
    KEEP (*(.preinit_array))
    PROVIDE_HIDDEN (__preinit_array_end = .);
  }
}
INSERT BEFORE .init_array;
