#!/usr/bin/env python3
"""Validate the final link and remove non-loaded AArch64 audit relocations."""
import argparse
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from tools.sharedlib.convert import validate_linked_copies, validate_linked_executable_exports, validate_linked_tls
from teapot.arch.aarch64.transfer_audit import audit_binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True, help='Component inputs.json')
    parser.add_argument('--keep-audit-relocs', action='store_true',
                        help='Retain AArch64 link-time relocations in proof binaries')
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    executable = json.loads(args.inputs.read_text())['executable']
    with args.binary.open('rb') as stream:
        elf = ELFFile(stream)
        validate_linked_copies(elf, executable)
        validate_linked_executable_exports(elf, executable)
        validate_linked_tls(elf, executable)
    report = audit_binary(args.binary, strip_relocs=not args.keep_audit_relocs)
    if 'instrumented_ranges' in report:
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
