"""Small object files that the link of all components needs beside them."""
import json

from teapot.components.common import dump, run, sha
from teapot.components.tls import library_tls_helper, library_tls_namespace


def build_lifecycle_dispatcher(args, main_object, objects, initialization_order):
    """A normal ET_REL adapter, linked into the executable before rewriting."""
    descriptors = [json.loads((obj.parent / 'lifecycle.json').read_text()) for obj in objects]
    by_name = {entry['soname']: entry for entry in descriptors}
    ordered = [json.loads((main_object.parent / 'lifecycle.json').read_text())]
    ordered += [by_name[name] for name in reversed(initialization_order)]
    declarations, calls = [], []
    for entry in ordered:
        if entry['fini_array']:
            begin, end = entry['fini_array']
            declarations.append('extern fini_fn %s[], %s[];' % (begin, end))
            calls.append('for (fini_fn *p = %s; p != %s;) (*--p)();' % (end, begin))
        if entry['fini']:
            declarations.append('extern void %s(void);' % entry['fini'])
            calls.append('%s();' % entry['fini'])
    source = args.out / 'lifecycle.c'
    source.write_text('\n'.join([
        'typedef void (*fini_fn)(void);',
        'extern int __cxa_atexit(void (*)(void *), void *, void *);',
        'extern void abort(void);', *declarations,
        'static void finish(void *unused) { (void)unused;', *calls, '}',
        'static void register_finish(void) { if (__cxa_atexit(finish, 0, 0)) abort(); }',
        '__attribute__((used, section(".init_array.65534")))',
        'static fini_fn const register_finish_callback = register_finish;', '']))
    obj = args.out / 'lifecycle.o'
    run(args.out, 'compile-lifecycle', [args.cc, '-c', '-O2', '-fno-pie', '-fno-pic',
                                      '-fno-stack-protector', source, '-o', obj])
    dump(args.out / 'lifecycle.json', {'initialization_order': initialization_order,
                                     'finalization': ordered, 'adapter_sha256': sha(obj)})
    return obj


def build_library_tls_adapter(args, selected):
    """The helpers that replace merged libraries' __tls_get_addr calls.

    Each returns, with __tls_get_addr's calling convention, the Local-Exec
    address of its library block plus one tls_index offset.
    """
    lines = []
    for item in selected:
        block = library_tls_namespace(item) + '_block'
        for offset in sorted({offset for _, offset in item.get('tls_index_slots', ())}):
            name = library_tls_helper(item, offset)
            body = ({'EM_X86_64': ['movq %fs:0, %rax', f'leaq {block}@tpoff+{offset}(%rax), %rax', 'ret'],
                     'EM_AARCH64': [f'movz x0, #:tprel_g1:{block}+{offset}', f'movk x0, #:tprel_g0_nc:{block}+{offset}',
                                    'ret'],
                     'EM_RISCV': ['.option push', '.option norvc', f'lui a0, %tprel_hi({block}+{offset})',
                                  f'add a0, a0, tp, %tprel_add({block}+{offset})',
                                  f'addi a0, a0, %tprel_lo({block}+{offset})', 'ret', '.option pop']})[item['machine']]
            lines += ['.text', '.p2align 2', f'.globl {name}', f'.hidden {name}', f'.type {name}, %function',
                      f'{name}:', *('\t' + line for line in body), f'.size {name}, .-{name}']
    if not lines:
        return None
    source = args.out / 'library-tls.S'
    source.write_text('\n'.join(lines + ['.section .note.GNU-stack,"",%progbits', '']))
    obj = args.out / 'library-tls.o'
    run(args.out, 'compile-library-tls', [args.cc, '-c', source, '-o', obj])
    return obj


def build_bti_startup(args):
    # Preinit runs before any selected-library constructors. This entry prepares
    # signals, BTI and PAC without enabling speculation or tainting argv; main
    # retains its libcheckpoint_enable_aarch64_bti_pac call.
    prepare = 'libcheckpoint_prepare_aarch64_bti_pac_components'
    source = args.out / 'bti-startup.c'
    source.write_text(f'extern void {prepare}(void);\n'
                      '__attribute__((used, section(".preinit_array")))\n'
                      'void (*const __teapot_bti_component_preinit)(void) =\n'
                      f'    {prepare};\n')
    obj = args.out / 'bti-startup.o'
    run(args.out, 'compile-bti-startup', [args.cc, '-c', '-fno-pie', '-fno-pic', source, '-o', obj])
    return obj
