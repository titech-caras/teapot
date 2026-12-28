"""What the final link of components needs to know about each architecture."""

TARGETS = {
    'X64': dict(machine='EM_X86_64', marker=bytes.fromhex('4887db904887d290')),
    'ARM64': dict(machine='EM_AARCH64', marker=bytes.fromhex('9f2280d29fa280d2')),
    'RISCV64': dict(machine='EM_RISCV', marker=bytes.fromhex('1300401113004051')),
}


def target_for(isa, target_identification='software'):
    if target_identification == 'aarch64-bti-pac':
        if isa != 'ARM64':
            raise ValueError('BTI/PAC components require AArch64')
        return dict(TARGETS[isa], marker=bytes.fromhex('df2403d59fa280d2'),
                    text_section='.teapot_bti_normal')
    return dict(TARGETS[isa], text_section='.teapot_component_text')


def for_machine(machine):
    matches = [(isa, target) for isa, target in TARGETS.items() if target['machine'] == machine]
    if len(matches) != 1:
        raise ValueError('unsupported component ELF architecture: ' + machine)
    return matches[0]
