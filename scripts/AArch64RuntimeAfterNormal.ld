/* Supplement the AArch64 software component layout at final link.
 * Native calls into the far end of a large normal component can then use
 * BL directly. Keep the runtime outside both instrumented text ranges.
 */
SECTIONS {
  .text.teapot_runtime : {
    libcheckpoint.a:*(.text .text.*)
    */libcheckpoint.a:*(.text .text.*)
  }
} INSERT AFTER .teapot_component_text;
