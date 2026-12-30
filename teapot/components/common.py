"""What all parts of the component driver use: refusals, files, commands and the ELF numbers of the architectures."""
import hashlib
import json
from pathlib import Path
import subprocess
import time

RELOCS_X64 = {1, 6, 7, 8}  # 64, GLOB_DAT, JUMP_SLOT, RELATIVE; COPY is resolved separately.
ARCHITECTURES = {
    'EM_X86_64': {'name': 'x64', 'relocations': RELOCS_X64, 'copy': 5,
                 'relative': 8, 'got': 6, 'plt': 7, 'emulation': 'elf_x86_64',
                 'interpreter': '/lib64/ld-linux-x86-64.so.2', 'tls_ie': 18, 'tls_dynamic': {16, 17, 36}},
    'EM_AARCH64': {'name': 'aarch64', 'relocations': {257, 1025, 1026, 1027},
                   'copy': 1024, 'relative': 1027, 'got': 1025, 'plt': 1026,
                   'emulation': 'aarch64linux', 'interpreter': '/lib/ld-linux-aarch64.so.1',
                   'tls_ie': 1030, 'tls_dynamic': {1028, 1029, 1031}},
    'EM_RISCV': {'name': 'riscv64', 'relocations': {2, 3, 5}, 'copy': 4,
                 'relative': 3, 'got': 2, 'plt': 5, 'emulation': 'elf64lriscv',
                 'interpreter': '/lib/ld-linux-riscv64-lp64d.so.1', 'tls_ie': 11, 'tls_dynamic': {6, 7, 8, 9, 12}},
}


class Unsupported(RuntimeError):
    pass


def reject(code, path, detail):
    raise Unsupported('{}: {}: {}'.format(code, path, detail))


def require(condition, *message):
    """A fail-closed check that, unlike assert, survives python -O."""
    if not condition:
        raise ValueError(*message)

def sha(path):
    with Path(path).open('rb') as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def dump(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def content_key(recipe):
    return hashlib.sha256(json.dumps(recipe, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def run(root, name, command):
    directory = root / name
    directory.mkdir()
    argv = [str(arg) for arg in command]
    dump(directory / "command.json", argv)
    start = time.monotonic()
    with (directory / "stdout").open("wb") as stdout, (directory / "stderr").open("wb") as stderr:
        completed = subprocess.run(argv, stdout=stdout, stderr=stderr)
    dump(directory / "result.json", {"status": completed.returncode,
                                    "seconds": time.monotonic() - start})
    if completed.returncode:
        said = (directory / "stderr").read_bytes().decode(errors="replace").strip() or "It said nothing."
        if len(said) > 2000:
            said = said[:1000] + "\n...\n" + said[-1000:]
        raise RuntimeError(f"{argv[0]} ended with status {completed.returncode}; its messages are in {directory}\n{said}")
    return directory
