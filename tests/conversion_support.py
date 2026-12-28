"""A program with converted libraries, but without instrumentation: shows what the conversion alone does at run time."""
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import gtirb

from teapot.components import closure, conversion, frontend, inspection, link_objects, rewrite

STARTUP = Path(__file__).resolve().parents[1] / 'scripts/RISCV64EarlyRuntime.ld'


def link_converted(out, executable, selected, external, *, ddisasm, cc='gcc', **options):
    """Convert with the component driver's functions, link everything into out/program and return the file records."""
    out = Path(out)
    out.mkdir()
    policy = dict(resolve_selected_versions=False, preserve_selected_lifecycle=False, preserve_weak_imports=True)
    policy.update(options)
    args = SimpleNamespace(out=out, cc=cc, ddisasm=ddisasm, jobs=1, allow_ambiguous_data_pointers=False,
                           relocation_complete_data=False, riscv_materialize_pages=False, **policy)
    executable = inspection.inspect(executable, 'executable', **policy)
    selected = [inspection.inspect(path, 'selected', **policy) for path in selected]
    external = [inspection.inspect(path, 'external') for path in external]
    order = closure.validate_closure(executable, selected, external)
    args.selected_sonames = {item['soname'] for item in selected}
    objects, library_tls = [], []
    for index, item in enumerate([executable, *selected]):
        directory = out / str(index)
        directory.mkdir()
        priority = 100 + order.index(item['soname']) if item in selected else 0
        subprocess.run(frontend.frontend_argv(args, item, directory / 'lift.gtirb'), check=True, capture_output=True)
        ir = gtirb.IR.load_protobuf(directory / 'lift.gtirb')
        library_tls.append(conversion.convert_module(args, ir.modules[0], item, priority, directory))
        conversion.order_startup_arrays(args, ir.modules[0], item, priority)
        ir.save_protobuf(directory / 'converted.gtirb')
        assembly = directory / 'converted.S'
        subprocess.run(['gtirb-pprinter', '--ir', directory / 'converted.gtirb', '--asm', assembly,
                        *(option for option in rewrite.printer_options(args, item) if option != '--layout')],
                       check=True, capture_output=True)
        objects.append(directory / 'converted.o')
        subprocess.run([cc, '-c', assembly, '-o', objects[-1]], check=True, capture_output=True)
    adapter = link_objects.build_library_tls_adapter(args, selected)
    riscv = ['-Wl,--no-relax', f'-Wl,-T,{STARTUP}'] if executable['machine'] == 'EM_RISCV' else []
    linked = subprocess.run([cc, '-no-pie', '-nostdlib', *riscv, *objects, *([adapter] if adapter else []),
                             *(item['path'] for item in external), '-o', out / 'program'], capture_output=True, text=True)
    if linked.returncode:
        raise AssertionError(linked.stderr)
    records = dict(executable=executable, selected=selected, external=external)
    return json.loads(json.dumps(records)), library_tls
