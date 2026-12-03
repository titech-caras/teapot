/* Preserve the validated CRT GP setup before runtime C, then prepare Teapot's
   shadow before ASan calls an exported instrumented executable function. */
SECTIONS
{
  .preinit_array : ALIGN(8)
  {
    PROVIDE_HIDDEN (__preinit_array_start = .);
    KEEP (*(.teapot_crt_preinit))
    KEEP (*crt1.o(.preinit_array))
    KEEP (*:checkpoint.c.o(.preinit_array))
    KEEP (*(.preinit_array))
    PROVIDE_HIDDEN (__preinit_array_end = .);
  }
}
INSERT BEFORE .init_array;
