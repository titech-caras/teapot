#!/usr/bin/env python3
"""Validate the final link and remove non-loaded AArch64 audit relocations."""
import argparse
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from tools.sharedlib.convert import (fuzzer_archive_tls, validate_linked_copies, validate_linked_executable_exports,
                                     validate_linked_tls)
from teapot.arch.aarch64.transfer_audit import audit_binary


def validate_x64_preinit(elf):
    """The runtime must prepare depth-zero instrumentation before ASan callbacks."""
    if elf['e_machine'] != 'EM_X86_64' or elf.get_section_by_name('teapot_contract') is None:
        return
    table = elf.get_section_by_name('.symtab')
    array = elf.get_section_by_name('.preinit_array')
    entries = table.get_symbol_by_name('instrumentation_state_preinit') if table else None
    functions = table.get_symbol_by_name('instrumentation_preinit') if table else None
    if (not array or not entries or len(entries) != 1 or not functions or len(functions) != 1
            or entries[0]['st_value'] != array['sh_addr'] or array['sh_size'] < 8
            or int.from_bytes(array.data()[:8], 'little') != functions[0]['st_value']):
        raise ValueError('x64 Teapot preinit must run before ASan; link with the generated '
                         'component layout or scripts/X64EarlyRuntime.ld')


def validate_runtime_preinit(elf):
    """Retain CRT GP setup, then runtime shadow setup, before ASan callbacks."""
    if elf['e_machine'] != 'EM_RISCV':
        return validate_x64_preinit(elf)
    if elf.get_section_by_name('teapot_contract') is None:
        return
    table = elf.get_section_by_name('.symtab')
    array = elf.get_section_by_name('.preinit_array')
    crt = table.get_symbol_by_name('load_gp') if table else None
    entries = table.get_symbol_by_name('instrumentation_state_preinit') if table else None
    functions = table.get_symbol_by_name('instrumentation_preinit') if table else None
    if (not array or not crt or len(crt) != 1 or array['sh_size'] < 16
            or int.from_bytes(array.data()[:8], 'little') != crt[0]['st_value']):
        raise ValueError('RISC-V CRT load_gp must be the first preinit callback')
    if (not entries or len(entries) != 1 or not functions or len(functions) != 1
            or entries[0]['st_value'] != array['sh_addr'] + 8
            or int.from_bytes(array.data()[8:16], 'little') != functions[0]['st_value']):
        raise ValueError('Teapot preinit must run before ASan; link with the generated '
                         'component layout or scripts/RISCV64EarlyRuntime.ld')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True, help='Component inputs.json')
    parser.add_argument('--keep-audit-relocs', action='store_true',
                        help='Retain AArch64 link-time relocations in proof binaries')
    parser.add_argument('--fuzzer-archive', type=Path, action='append', default=[],
                        help='A pinned fuzzer archive linked into the binary (libhfuzz.a, libhfcommon.a); '
                             'admits its TLS variables while preserving executable TP offsets')
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    inputs = json.loads(args.inputs.read_text())
    executable = inputs['executable']
    with args.binary.open('rb') as stream:
        elf = ELFFile(stream)
        validate_linked_copies(elf, executable, inputs.get('external', ()), inputs.get('selected', ()))
        validate_linked_executable_exports(elf, executable)
        validate_linked_tls(elf, executable, fuzzer_archive_tls(args.fuzzer_archive))
        validate_runtime_preinit(elf)
    report = audit_binary(args.binary, strip_relocs=not args.keep_audit_relocs)
    if 'instrumented_ranges' in report:
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
