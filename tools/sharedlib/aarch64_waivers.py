#!/usr/bin/env python3
"""AArch64 narrow-table waiver manifests (--aarch64-narrow-table-islands-assume-unproved).

A version-2 manifest binds each entry to an input ELF's sha256 and names original ELF addresses only, so any fresh
lift of that ELF can use it (teapot/arch/aarch64/narrow_islands.py load_waivers).

  check WAIVERS.json --elf ELF...      Validate every entry against its ELF: each lookup address holds an
                                       LDRB/LDRH register-offset load of the stated width, each table lies in one
                                       allocated non-executable section, each split is an aligned code address.
  convert V1.json... --out-dir DIR [--lifts LIFTS.json...] --elf ELF...
                                       Convert version-1 manifests (bound to one lift by lift_sha256; a bundle
                                       keeps one entry per input under "components") into one version-2 manifest
                                       per input ELF, DIR/<sha256>.json, plus DIR/index.json (which ELFs each
                                       version-1 manifest named).
                                       Lookup, table and split addresses were already original addresses and are
                                       checked as above. leave_unclaimed_fields were addresses after widening: the
                                       converter replays GOT normalization and widening with islands on the pinned
                                       lift and maps each one to the original address of the same residual field;
                                       a field the replay does not reproduce at that address refuses conversion.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4
LOADS = {0x38600800: 1, 0x78600800: 2}   # LDRB/LDRH Wt,[Xn,Rm{,ext}] (word & 0xffe00c00)


def sha(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def section_at(elf, address, size=1):
    found = [s for s in elf.iter_sections() if s['sh_flags'] & SHF_ALLOC and s['sh_type'] != 'SHT_NOBITS'
             and s['sh_addr'] <= address and address + size <= s['sh_addr'] + s['sh_size']]
    return found[0] if len(found) == 1 else None


def check_entry(elf_path, entry):
    """Problems of one entry against its ELF ([] when every address is a plausible original address)."""
    problems = []
    with open(elf_path, 'rb') as stream:
        elf = ELFFile(stream)
        for load, row in sorted(entry['lookups'].items(), key=lambda item: int(item[0], 16)):
            address = int(load, 16)
            text = section_at(elf, address, 4)
            if text is None or not text['sh_flags'] & SHF_EXECINSTR or address % 4:
                problems.append(f'lookup {load}: not an aligned code address')
            else:
                word = int.from_bytes(text.data()[address - text['sh_addr']:][:4], 'little')
                if LOADS.get(word & 0xffe00c00) != row['width']:
                    problems.append(f'lookup {load}: {word:08x} is not a width-{row["width"]} register-offset load')
            start = int(row['table'], 16)
            data = section_at(elf, start, row['count'] * row['width'])
            if data is None or data['sh_flags'] & SHF_EXECINSTR:
                problems.append(f'lookup {load}: table {row["table"]} x{row["count"]} is not in one data section')
            if 'split' in row:
                split = int(row['split'], 16)
                code = section_at(elf, split, 4)
                if code is None or not code['sh_flags'] & SHF_EXECINSTR or split % 4:
                    problems.append(f'lookup {load}: split {row["split"]} is not an aligned code address')
        for field in entry.get('leave_unclaimed_fields') or ():
            data = section_at(elf, int(field, 16))
            if data is None or data['sh_flags'] & SHF_EXECINSTR:
                problems.append(f'leave_unclaimed field {field} is not in a data section')
    return problems


def replay_residual_fields(elf_path, lift_path, lookups):
    """{address after widening: original address} of every residual scaled field when GOT normalization and
    widening with islands (the listed extents assumed, nothing left unclaimed) run on the pinned lift, as the
    component builder runs them (experiments/reusable_libraries/rewrite_components.py build_component)."""
    import gtirb
    from gtirb_rewriting import PassManager
    from teapot.arch.aarch64.architecture import AArch64Architecture
    from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
    from teapot.passes.preprocessing.normalize_aarch64_got_anchors_pass import (
        NormalizeAArch64GotAnchorsPass, record_got_relocations)
    from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
    from teapot.utils.decoder import CachedGtirbInstructionDecoder
    from teapot.utils.return_abi import POINTER_RETURNS, SCHEMA, function_fingerprint
    from tools.sharedlib import convert
    from tools.sharedlib.aarch64_return_abi import produce
    from uuid import UUID

    item = convert.inspect(Path(elf_path), 'selected')
    ir = gtirb.IR.load_protobuf(str(lift_path))
    module, = ir.modules
    record_got_relocations(module, item)
    evidence = produce(str(elf_path), str(lift_path))
    module.aux_data[POINTER_RETURNS] = gtirb.AuxData({
        UUID(row['function_uuid']): (function_fingerprint(module, UUID(row['function_uuid'])), row['id'])
        for row in evidence['records']}, SCHEMA)
    islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, lookups, ())
    manager = PassManager()
    manager.add(NormalizeAArch64GotAnchorsPass(CachedGtirbInstructionDecoder(module.isa)))
    manager.add(WidenAArch64ByteJumpTablesPass(islands=islands))
    try:
        manager.run(ir)
    except ValueError as error:
        if 'no proved bounded lookup covers this field' not in str(error):
            raise
    return {now: original for original, now, _ in getattr(islands, 'residual_fields', ())}


def find_elf(elves, digest):
    path = elves.get(digest)
    if path is None:
        sys.exit(f'aarch64_waivers: no --elf has sha256 {digest}')
    return path


def convert_manifests(paths, lift_indexes, elves):
    components, sources, index = {}, [], {}
    for path in paths:
        manifest = json.loads(Path(path).read_text())
        sources.append(dict(path=str(path), sha256=sha(path)))
        for digest, entry in (manifest.get('components') or {manifest['input_sha256']: manifest}).items():
            if entry.get('input_sha256', digest) != digest:
                sys.exit(f'{path}: bundle entry {digest} names input {entry["input_sha256"]}')
            out = dict(lookups=entry['lookups'],
                       provenance=dict(converted_from=str(path), lift_sha256=entry['lift_sha256']))
            elf = find_elf(elves, digest)
            fields = entry.get('leave_unclaimed_fields') or []
            if fields:
                lift = lift_indexes.get(entry['lift_sha256'])
                if lift is None or sha(lift) != entry['lift_sha256']:
                    sys.exit(f'{path}: pinned lift {entry["lift_sha256"]} not found (--lifts)')
                mapping = replay_residual_fields(elf, lift, entry['lookups'])
                missing = [field for field in fields if int(field, 16) not in mapping]
                if missing:
                    sys.exit(f'{path}: the replay has no residual field at {missing} after widening')
                out['leave_unclaimed_fields'] = [hex(mapping[int(field, 16)]) for field in fields]
                out['provenance']['leave_unclaimed_fields_after_widening'] = fields
            problems = check_entry(elf, out)
            if problems:
                sys.exit(f'{path}: entry {digest}: ' + '; '.join(problems))
            index.setdefault(str(path), []).append(digest)
            if digest in components:
                if {k: v for k, v in components[digest].items() if k != 'provenance'} != \
                        {k: v for k, v in out.items() if k != 'provenance'}:
                    sys.exit(f'{path}: entry {digest} conflicts with ' + components[digest]['provenance']['converted_from'])
                components[digest]['provenance'].setdefault('also_in', []).append(str(path))
                continue
            components[digest] = out
    return components, index, sources


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check')
    check.add_argument('manifest', type=Path)
    check.add_argument('--elf', type=Path, action='append', default=[])
    conv = sub.add_parser('convert')
    conv.add_argument('manifests', type=Path, nargs='+')
    conv.add_argument('--out-dir', type=Path, required=True)
    conv.add_argument('--lifts', type=Path, action='append', default=[],
                      help='lifts.json of a drill staging directory (lift_sha256 -> {dir}); dir/lift.gtirb is used')
    conv.add_argument('--elf', type=Path, action='append', default=[])
    args = parser.parse_args()
    elves = {sha(path): path for path in args.elf}
    if args.command == 'check':
        from teapot.arch.aarch64.narrow_islands import load_waivers
        manifest = load_waivers(args.manifest)
        bad = {digest: check_entry(find_elf(elves, digest), entry) for digest, entry in manifest['components'].items()}
        bad = {digest: problems for digest, problems in bad.items() if problems}
        print(json.dumps(dict(components=len(manifest['components']), problems=bad), indent=1))
        sys.exit(1 if bad else 0)
    lifts = {}
    for index in args.lifts:
        for digest, row in json.loads(index.read_text()).items():
            lifts[digest] = (index.parent / row['dir'] / 'lift.gtirb')
    components, index, sources = convert_manifests(args.manifests, lifts, elves)
    from teapot.arch.aarch64.narrow_islands import load_waivers
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for digest, entry in components.items():
        path = args.out_dir / f'{digest}.json'
        path.write_text(json.dumps(dict(schema='teapot-aarch64-narrow-table-waivers', version=2,
                                        components={digest: entry}), indent=1, sort_keys=True) + '\n')
        load_waivers(path)
    (args.out_dir / 'index.json').write_text(json.dumps(dict(sources=sources, manifests=index), indent=1) + '\n')
    print(json.dumps({digest: dict(lookups=len(entry['lookups']), fields=entry.get('leave_unclaimed_fields', []))
                      for digest, entry in components.items()}, indent=1))


if __name__ == '__main__':
    main()
