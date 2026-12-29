"""The linker script that puts all components into one program."""
from pathlib import Path

from elftools.elf.elffile import ELFFile

from teapot.components.common import require

# scripts/ is beside the package.
_ROOT = Path(__file__).resolve().parents[2]


def component_tls_sections(isa, tls):
    """Keep the main TLS template next to TP when archive members add .tbss."""
    if not tls or tls['misalignment'] or isa not in ('X64', 'RISCV64'):
        return ''
    align = max(1, tls['align'])
    tdata = '.tdata .tdata.* .gnu.linkonce.td.*'
    tbss = '.tbss .tbss.* .gnu.linkonce.tb.* .tcommon'
    if isa == 'X64':
        # Variant II: put archive zeros below the executable. Pad the prefix so
        # the original distance from its first byte to aligned TP is preserved.
        span = (tls['memsz'] + align - 1) // align * align
        first = '.tdata' if tls['filesz'] else '.tbss'
        main_sections = tdata if tls['filesz'] else tbss
        trailing_bss = f'.tbss : {{ *({tbss}) }}' if tls['filesz'] else ''
        return f"""SECTIONS {{
  {first} : ALIGN({align}) {{
    *.a:*({tbss})
    . = ALIGN(. + {span}, ALIGNOF({first})) - {span};
    *({main_sections})
  }}
  {trailing_bss}
}} INSERT BEFORE .init_array;"""
    if not tls['filesz']:
        # Variant I, a single .tbss: the normal executable-first input order
        # already puts the executable at offset zero.
        return ''
    # Keep archive alignment from rounding up the beginning of the main .tbss.
    # Separate NOBITS outputs need an explicit address: .tbss does not advance
    # the ordinary location counter in a GNU ld script.
    return f"""SECTIONS {{
  .tdata ALIGN(MAX({align}, MAX(ALIGNOF(.tdata), ALIGNOF(.teapot_archive_tbss)))) : {{ *({tdata}) }}
  .tbss : {{ *component-000.o({tbss}) }}
  .teapot_archive_tbss ALIGN(ADDR(.tdata) + {tls['memsz']}, MAX(1, ALIGNOF(.teapot_archive_tbss))) : {{
    *.a:*({tbss})
  }}
}} INSERT BEFORE .init_array;"""


def component_executable_span(component):
    """Combined size of a component's rewritten text, trampolines and transient copy."""
    cache = component.get('cache_path')
    if not cache:
        return None
    path = Path(cache) / 'component.o'
    if not path.is_file():
        raise FileNotFoundError(f'component cache is missing its object: {path}')
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        total = 0
        for name in ('.teapot_component_text', '.teapot_trampolines', '.teapot_transient'):
            section = elf.get_section_by_name(name)
            if section is not None:
                total += section['sh_size']
        return total


# What a direct AArch64 branch reaches, less some room for the runtime between the sections.
BRANCH_RANGE = 128 * 1024 * 1024 - 1024 * 1024


def aarch64_component_layout(components):
    """Keep every component's code and its transient copy adjacent.

    Grouping all text first and all copies second makes the final distance
    between one component's text and its own transient grow with every other
    component, so a closure whose executable sections together exceed 128 MiB
    needs linker veneers even though no single component does.  LLD's veneers
    load the destination into x16, which is live on the rewritten internal
    branch targets this audit protects.

    Native archive code in .text can call an executable definition directly,
    as can the executable's .init. Keep the native startup sections and the
    executable together at the front. Place smaller libraries first so a large
    transient copy does not separate ordinary .text from their entry points.
    Each selected DT_INIT is reached through an init-array pointer, but its BL
    to the library's own call_weak_fn needs to stay in range.
    """
    if len(components) < 2:
        return None  # nothing to keep apart; see runtime_between
    spans = [component_executable_span(component) for component in components]
    if any(span is None for span in spans):
        return None
    # Below the direct-branch range the original grouping is already safe.
    # Leaving it untouched keeps every smaller closure's final link identical.
    if sum(spans) <= BRANCH_RANGE:
        return None
    order = [0, *sorted(range(1, len(components)), key=spans.__getitem__)]
    layout = ["SECTIONS {",
              "  .init : { KEEP(*(.init)) }",
              "  .fini : { KEEP(*(.fini)) }",
              "  .teapot_linked_normal ALIGN(16) : {",
              "    __teapot_linked_normal_start = .;",
              "    __teapot_linked_transient_start = .;",
              "  }"]
    for index in order:
        if index:
            layout += [f"  .text.teapot_init_{index:03d} : {{",
                       f"    KEEP(*component-{index:03d}.o(.text.__teapot_lifecycle_*.init))",
                       "  }"]
        layout += [f"  .teapot_component_{index:03d} ALIGN(16) : {{",
                   f"    KEEP(*component-{index:03d}.o(.teapot_component_text))",
                   f"    KEEP(*component-{index:03d}.o(.teapot_trampolines))",
                   f"    KEEP(*component-{index:03d}.o(.teapot_transient))",
                   "  }"]
    layout += ["  .teapot_linked_end ALIGN(16) : {",
               "    __teapot_linked_normal_end = .;",
               "    __teapot_linked_transient_end = .;",
               "  }"]
    return layout


def runtime_between(components):
    """Put the runtime and other native code between the text and the transient copy of one large component.

    In front of them, it is out of reach for the far end of both. The linker would add veneers that overwrite x16,
    and the audit of the linked program refuses these. The empty description keeps the usual input sections of
    .text; the INSERT only moves it.
    """
    if len(components) != 1 or components[0].get('isa') != 'ARM64':
        return []
    if (component_executable_span(components[0]) or 0) <= BRANCH_RANGE:
        return []
    return ["SECTIONS {", "  .text : { }", "} INSERT AFTER .teapot_component_text;"]


def component_layout(components, target_identification='software', tls=None):
    if target_identification == 'aarch64-bti-pac':
        layout = ["SECTIONS {", "  .teapot_bti_normal ALIGN(65536) : {",
                  "    __teapot_bti_guard_start = .;",
                  "    __teapot_linked_normal_start = .; __teapot_bti_text_start = .;",
                  "    KEEP(*(.teapot_bti_normal))",
                  "    __teapot_linked_normal_end = .; __teapot_bti_text_end = .;",
                  "    . = ALIGN(65536);",
                  "    __teapot_linked_transient_start = .; __teapot_bti_transient_start = .;",
                  "    KEEP(*(.teapot_transient))",
                  "    __teapot_linked_transient_end = .; __teapot_bti_transient_end = .;",
                  "    . = ALIGN(16); KEEP(*(.teapot_bti_probe))",
                  "    . = ALIGN(65536); __teapot_bti_guard_end = .; }"]
    else:
        layout = (aarch64_component_layout(components)
                  if components and components[0].get('isa') == 'ARM64' else None)
        if layout is None:
            layout = ["SECTIONS {", "  .teapot_component_text : ALIGN(16) {",
                  "    __teapot_linked_normal_start = .; KEEP(*(.teapot_component_text))",
                  "    __teapot_linked_normal_end = .; }",
                  "  .teapot_transient : ALIGN(16) {",
                  "    __teapot_linked_transient_start = .; KEEP(*(.teapot_transient))",
                  "    __teapot_linked_transient_end = .; }"]
    layout += ["} INSERT AFTER .text;", "SECTIONS {", "  .teapot_component_guards : ALIGN(4) {",
              "    __guard_start__teapot__ = .;"]
    total_guards = 0
    for component in components:
        key = component["component_id"]
        # Refer to the actual start symbol, after input-section alignment.
        # Using '.' before KEEP would miss linker-inserted padding and alias
        # another component's coverage index.
        layout += ["    __teapot_component_guard_base_" + key +
                   " = ABSOLUTE((__guard_start__teapot___" + key + " - __guard_start__teapot__) / 4);",
                   "    KEEP(*(.teapot_component_guards." + key + "))"]
        total_guards += component["guard_count"]
    require(total_guards < 0x80000000, "coverage index relocation would overflow")
    # Keep every component's contract record under --gc-sections too: only the
    # runtime's __start_/__stop_ walk refers to them.
    layout += ["    __guard_end__teapot__ = .; }",
               "  teapot_contract : ALIGN(8) { KEEP(*(teapot_contract)) }", "} INSERT AFTER .data;"]
    if target_identification == 'software':
        layout += runtime_between(components)
    if any(component.get('isa') in ('X64', 'ARM64') for component in components):
        layout.append((_ROOT / 'scripts/X64EarlyRuntime.ld').read_text())
    elif any(component.get('isa') == 'RISCV64' for component in components):
        layout.append((_ROOT / 'scripts/RISCV64EarlyRuntime.ld').read_text())
    if tls:
        layout.append(component_tls_sections(components[0]['isa'], tls))
    return "\n".join(layout) + "\n"
