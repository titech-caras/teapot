#!/usr/bin/env python3
"""AArch64 narrow-table waiver manifests (--aarch64-narrow-table-islands-assume-unproved).

A version-2 manifest binds each entry to an input ELF's sha256 and names original ELF addresses only, so any fresh
lift of that ELF can use it (teapot/arch/aarch64/narrow_islands.py load_waivers).

  check WAIVERS.json --elf ELF...      Validate every entry against its ELF: each lookup address holds an
                                       LDRB/LDRH register-offset load of the stated width, each table lies in one
                                       allocated non-executable section, each split is an aligned code address.
  replay SPEC.json                     Run one component of a closure through rewrite_components (this tree)
                                       on a pinned lift up to the islands planning and stop there (see replay()).
                                       mode "map" converts one version-1 entry; mode "verify" applies a version-2
                                       manifest through the real option and records the waiver records.
  assemble MAP.json... --out-dir DIR --elf ELF...
                                       One version-2 manifest per input ELF (DIR/<sha256>.json, checked) from map
                                       results, plus DIR/index.json; two maps of one ELF must agree.

Version-1 manifests named one DDisasm lift (lift_sha256) and gave lookup, table and split addresses as the module
had them at the islands snapshot, after preprocessing (which can move code: the drill's GCC libarchive narrow loads
sat 0x1d0 below their ELF addresses), and leave_unclaimed_fields after widening. Only a replay of the same
preprocessing on the same lift can translate them, so conversion is a replay, not arithmetic.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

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


class Done(Exception):
    pass


def replay(spec_path):
    """Replay one closure component through this tree's rewrite_components up to the islands planning.

    SPEC: {"mode": "map"|"verify", "tree", "contract", "drill_argv" (a rewrite_components argv JSON for the closure,
    e.g. a drill rw job's rc-argv.json; its --out/--cache/--converter/--teapot/--runtime-contract and waiver options
    are replaced), "target" (the component's input path), "lift_dir" (pinned lift: lift.gtirb and
    lift/{stdout,stderr,result.json}), "lift_sha256", "v1" (map: the version-1 entry), "v2" (verify: the version-2
    manifest), "out"}.
    map: the v1 lookups are applied at their snapshot-time addresses, as the version-1 loader did; WaiverAnchors
    (bound to the untouched lift) translate the lookups, tables and splits to original ELF addresses and the residual
    fields after widening to their original addresses, giving the version-2 entry.
    verify: the version-2 manifest goes through the real option and loader. Both record the waiver and
    left-unclaimed records for comparison with the original run's component.json."""
    spec = json.loads(Path(spec_path).read_text())
    tree = Path(spec['tree'])
    sys.path[:0] = [str(tree)]
    work = Path(tempfile.mkdtemp(prefix='waiver-replay-'))
    argv, skip = [], False
    for arg in json.loads(Path(spec['drill_argv']).read_text())[1:]:
        if skip:
            skip = False
            continue
        if arg in ('--aarch64-narrow-table-islands-assume-unproved', '--out', '--cache', '--converter', '--teapot',
                   '--runtime-contract'):
            skip = True
            continue
        argv.append(arg)
    argv += ['--out', str(work / 'out'), '--cache', str(work / 'cache'), '--converter',
             str(tree / 'tools/sharedlib/convert.py'), '--teapot', str(tree), '--runtime-contract', spec['contract']]
    if spec['mode'] == 'verify':
        argv += ['--aarch64-narrow-table-islands-assume-unproved', spec['v2']]
    (work / 'cache').mkdir()
    rc_path = tree / 'experiments/reusable_libraries/rewrite_components.py'
    sys.argv = [str(rc_path)] + argv
    module_spec = importlib.util.spec_from_file_location('rewrite_components', rc_path)
    rc = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(rc)
    import teapot.arch.aarch64.narrow_islands as ni

    target = os.path.realpath(spec['target'])
    real_cached, real_run = rc.cached_component, rc.run
    state = {}

    def narrowed(args, converter, item, context, selected_symbols, priority):
        if os.path.realpath(item['path']) != target:
            return {'skipped': True}
        state['input_sha256'] = item['sha256']
        return real_cached(args, converter, item, context, selected_symbols, priority)

    def run(root, name, command):
        if name != 'lift':
            return real_run(root, name, command)
        src, directory = Path(spec['lift_dir']), Path(root) / name
        directory.mkdir()
        argv = [str(a) for a in command]
        ir = Path(argv[argv.index('--ir') + 1])
        shutil.copyfile(src / 'lift.gtirb', ir)
        if rc.sha(ir) != spec['lift_sha256']:
            raise ValueError('pinned lift digest mismatch')
        for stream in ('stdout', 'stderr', 'result.json'):
            shutil.copyfile(src / 'lift' / stream, directory / stream)
        (directory / 'command.json').write_text(json.dumps(argv))
        return directory

    real_snapshot, real_prepare, real_candidates = (ni.NarrowTableIslands.snapshot, ni.NarrowTableIslands.prepare,
                                                    ni.WaiverAnchors.candidates)
    v1 = spec.get('v1') or {}

    def candidates(self):
        if spec['mode'] == 'map':
            state['anchors'] = self
            return dict(v1['lookups']), {}
        return real_candidates(self)

    def snapshot(self, module, widening):
        if spec['mode'] == 'map':
            # Original split addresses before the snapshot splits their blocks.
            anchors = self.anchors
            state['splits'] = {}
            for load, row in v1['lookups'].items():
                if 'split' in row:
                    dest = int(row['split'], 16)
                    owner, = [b for b in module.code_blocks_on(dest) if b.address <= dest < b.address + b.size]
                    state['splits'][load] = anchors.original(owner, dest)
        snapshots = real_snapshot(self, module, widening)
        state['snapshots'] = []
        for lookup, table in snapshots:
            original = self.anchors.original(lookup.dispatch, lookup.load) if self.anchors else None
            row = dict(load=hex(lookup.load), original_load=None if original is None else hex(original),
                       width=lookup.width, count=lookup.count, refused=table if isinstance(table, str) else None)
            if lookup.table is not None:
                owners = [b for b in module.data_blocks_on(lookup.table)
                          if b.address <= lookup.table < b.address + b.size]
                original_table = self.anchors.original(owners[0], lookup.table) if len(owners) == 1 else None
                row.update(table=hex(lookup.table),
                           original_table=None if original_table is None else hex(original_table))
            state['snapshots'].append(row)
        return snapshots

    def prepare(self, module, snapshots, widening):
        try:
            real_prepare(self, module, snapshots, widening)
            state['prepare'] = 'ok'
        except ValueError as error:
            state['prepare'] = str(error)
        state['waivers'] = sorted(self.waivers.values(), key=lambda w: int(w['load'], 16))
        state['left_unclaimed'] = self.left_unclaimed
        state['residual_fields'] = [[hex(o), hex(n), w, t, b] for o, n, w, t, b in getattr(self, 'residual_fields', ())]
        raise Done()

    rc.cached_component, rc.run = narrowed, run
    ni.NarrowTableIslands.snapshot, ni.NarrowTableIslands.prepare, ni.WaiverAnchors.candidates = (
        snapshot, prepare, candidates)
    try:
        rc.main()
        state['error'] = 'the islands planning never ran'
    except Done:
        pass
    except BaseException as error:   # a refusal before planning
        state['error'] = f'{type(error).__name__}: {error}'
    if spec['mode'] == 'map' and 'waivers' in state:
        by_load = {row['load']: row for row in state['snapshots']}
        lookups, problems = {}, []
        for load, row in v1['lookups'].items():
            seen = by_load.get(load)
            if seen is None or seen['original_load'] is None or seen.get('original_table') is None:
                problems.append(f'lookup {load}: not found or not mapped in the snapshot ({seen})')
                continue
            new = dict(table=seen['original_table'], count=row['count'], width=row['width'])
            if 'split' in row:
                if state['splits'].get(load) is None:
                    problems.append(f'lookup {load}: split {row["split"]} not mapped')
                    continue
                new['split'] = hex(state['splits'][load])
            lookups[seen['original_load']] = new
        mapping = {now: original for original, now, *_ in state['residual_fields']}
        listed = list(v1.get('leave_unclaimed_fields') or ())
        fields = [mapping[field] for field in listed if field in mapping]
        if listed and len(fields) != len(listed):
            # This tree may widen other tables than the original run's (another widening rule), which moves the
            # residual fields elsewhere. Then match the original run's left-unclaimed records (component.json:
            # field after widening, width, target, base) to the replay's residual fields by (width, target, base)
            # in address order; the whole list must correspond one to one.
            records = json.loads(Path(spec['drill_component']).read_text()).get(
                'aarch64_narrow_table_left_unclaimed', []) if spec.get('drill_component') else []
            records = sorted(records, key=lambda r: int(r['field'], 16))
            residual = sorted(state['residual_fields'], key=lambda r: int(r[0], 16))
            if (sorted(r['field'] for r in records) == sorted(listed) and len(records) == len(residual) and
                    all((r['width'], r['target'], r['base']) == (w, t, b)
                        for r, (_, _, w, t, b) in zip(records, residual))):
                by_field = {r['field']: o for r, (o, *_) in zip(records, residual)}
                fields = [by_field[field] for field in listed]
                state['fields_matched_by'] = 'width/target/base sequence of the original run\'s records'
            else:
                problems.append(f'leave_unclaimed fields {listed}: not reproduced after widening '
                                f'(replay residual {residual}, original records {records})')
        state['v2_entry'] = dict(lookups=lookups, **({'leave_unclaimed_fields': fields} if fields else {}))
        state['problems'] = problems
    state.pop('anchors', None)
    state['spec'] = spec
    Path(spec['out']).write_text(json.dumps(state, indent=1, default=str) + '\n')
    shutil.rmtree(work, ignore_errors=True)
    print(json.dumps({k: state.get(k) for k in ('error', 'prepare', 'problems')}, default=str)[:2000])
    return state




def assemble(maps, out_dir, elves):
    components, index = {}, {}
    for path in maps:
        state = json.loads(Path(path).read_text())
        spec, entry = state['spec'], state.get('v2_entry')
        if state.get('error') or state.get('problems') or entry is None:
            sys.exit(f'{path}: the replay did not map this entry: {state.get("error") or state.get("problems")}')
        digest = state['input_sha256']
        entry = dict(entry, provenance=dict(converted_from=spec.get('manifest') or spec.get('key'),
                                            lift_sha256=spec['lift_sha256'], replay=str(path),
                                            v1=spec['v1']))
        index.setdefault(str(spec.get('key')), []).append(digest)
        if digest in components:
            if {k: v for k, v in components[digest].items() if k != 'provenance'} != \
                    {k: v for k, v in entry.items() if k != 'provenance'}:
                sys.exit(f'{path}: entry {digest} conflicts with ' + components[digest]['provenance']['replay'])
            continue
        problems = check_entry(find_elf(elves, digest), entry)
        if problems:
            sys.exit(f'{path}: entry {digest}: ' + '; '.join(problems))
        components[digest] = entry
    from teapot.arch.aarch64.narrow_islands import load_waivers
    out_dir.mkdir(parents=True, exist_ok=True)
    for digest, entry in components.items():
        target = out_dir / f'{digest}.json'
        target.write_text(json.dumps(dict(schema='teapot-aarch64-narrow-table-waivers', version=2,
                                          components={digest: entry}), indent=1, sort_keys=True) + '\n')
        load_waivers(target)
    (out_dir / 'index.json').write_text(json.dumps(index, indent=1, sort_keys=True) + '\n')
    return components


def find_elf(elves, digest):
    path = elves.get(digest)
    if path is None:
        sys.exit(f'aarch64_waivers: no --elf has sha256 {digest}')
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check')
    check.add_argument('manifest', type=Path)
    check.add_argument('--elf', type=Path, action='append', default=[])
    run = sub.add_parser('replay')
    run.add_argument('spec', type=Path)
    build = sub.add_parser('assemble')
    build.add_argument('maps', type=Path, nargs='+')
    build.add_argument('--out-dir', type=Path, required=True)
    build.add_argument('--elf', type=Path, action='append', default=[])
    args = parser.parse_args()
    if args.command == 'replay':
        state = replay(args.spec)
        sys.exit(1 if state.get('error') or state.get('problems') else 0)
    elves = {sha(path): path for path in args.elf}
    if args.command == 'check':
        from teapot.arch.aarch64.narrow_islands import load_waivers
        manifest = load_waivers(args.manifest)
        bad = {digest: check_entry(find_elf(elves, digest), entry) for digest, entry in manifest['components'].items()}
        bad = {digest: problems for digest, problems in bad.items() if problems}
        print(json.dumps(dict(components=len(manifest['components']), problems=bad), indent=1))
        sys.exit(1 if bad else 0)
    components = assemble(args.maps, args.out_dir, elves)
    print(json.dumps({digest: dict(lookups=len(entry['lookups']), fields=entry.get('leave_unclaimed_fields', []))
                      for digest, entry in components.items()}, indent=1))


if __name__ == '__main__':
    main()
