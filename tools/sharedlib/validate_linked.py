#!/usr/bin/env python3
"""Validate loader COPY destinations and executable exports after component linking."""
import argparse
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from tools.sharedlib.convert import validate_linked_copies, validate_linked_executable_exports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True, help='Component inputs.json')
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    executable = json.loads(args.inputs.read_text())['executable']
    with args.binary.open('rb') as stream:
        elf = ELFFile(stream)
        validate_linked_copies(elf, executable)
        validate_linked_executable_exports(elf, executable)


if __name__ == '__main__':
    main()
