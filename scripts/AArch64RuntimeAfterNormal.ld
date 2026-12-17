/* Pass after the generated software component layout in an AArch64 LLD link.
 * Keep the runtime and its native helpers together in ordinary .text.
 * LLD supplies the usual input sections for this empty output description.
 * The INSERT places native .text between normal and transient output sections.
 */
SECTIONS {
  .text : { }
} INSERT AFTER .teapot_component_text;
