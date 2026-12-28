"""What shapes the output, as key of the component cache: tools, packages and the runtime's interface."""
from pathlib import Path
import re
import shutil
import subprocess
import sys

import gtirb

from teapot.riscv_profile import PURE, PURE_ABI
from teapot.components.common import content_key, sha


def pure_cache_identity():
    return dict(riscv_profile=PURE, riscv_abi=dict(PURE_ABI), riscv_codegen_policy='integer-objdump-v1')


def native_tool_identity(command):
    path = Path(shutil.which(command) or command).resolve()
    result = {'path': str(path), 'sha256': sha(path), 'libraries': {}}
    process = subprocess.run(['ldd', str(path)], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
    for match in re.finditer(r'(/[^\s()]+)', process.stdout):
        library = Path(match.group(1))
        if library.is_file():
            result['libraries'][str(library.resolve())] = sha(library)
    return result


def python_identity():
    import elftools
    import google.protobuf
    packages = {}
    for module in (gtirb, elftools, google.protobuf):
        directory = Path(module.__file__).resolve().parent
        packages[module.__name__] = content_key({
            str(p.relative_to(directory)): sha(p) for p in sorted(directory.rglob('*'))
            if p.is_file() and p.suffix in ('.py', '.so')})
    return {'version': sys.version, 'executable_sha256': sha(sys.executable), 'packages': packages}
