"""What shapes the output, as key of the component cache: tools, packages and the runtime's interface."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import gtirb

from teapot.components.common import content_key, sha
from teapot.riscv_profile import PURE, PURE_ABI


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


def tree_hash(root):
    root = Path(root)
    return {str(path.relative_to(root)): sha(path)
            for path in sorted(root.rglob("*.py")) if path.is_file()}


def imported_package_hash(package, declared_root):
    """Hash the code actually imported, and reject a contradictory CLI pin.

    Both a checkout root and a site-packages/package directory are accepted.
    Paths are provenance checks, not key material: equal code remains portable.
    """
    origin = Path(package.__file__).resolve()
    root = Path(declared_root).resolve()
    try:
        origin.relative_to(root)
    except ValueError:
        raise RuntimeError(f'{package.__name__} imported from {origin}, '
                           f'outside declared source {root}; set PYTHONPATH')
    return tree_hash(origin.parent)

# Python packages that shape the instrumented output, by distribution and import name.
OUTPUT_PACKAGES = (("llvmlite", "llvmlite"), ("mcasm", "mcasm"), ("capstone", "capstone"),
                   ("gtirb-capstone", "gtirb_capstone"), ("gtirb-functions", "gtirb_functions"),
                   ("gtirb-layout", "gtirb_layout"), ("leb128", "leb128"))


def dependency_versions():
    """What the installed Python packages contribute to the output.

    The packages that shape it are hashed file by file: llvmlite and mcasm carry
    LLVM, and capstone its decoder, as shared libraries inside the package. A
    package without distribution metadata, such as a checkout on PYTHONPATH, is
    hashed all the same. Their own dependencies, such as networkx and
    intervaltree under gtirb and gtirb-layout, enter by version, as every
    installed distribution does.
    """
    from importlib import metadata
    import importlib
    import llvmlite.binding as llvm
    packages = {}
    for distribution, name in OUTPUT_PACKAGES:
        try:
            directory = Path(importlib.import_module(name).__file__).resolve().parent
        except ImportError:
            packages[distribution] = None
            continue
        try:
            version = metadata.version(distribution)
        except metadata.PackageNotFoundError:
            version = None
        files = {str(path.relative_to(directory)): sha(path) for path in sorted(directory.rglob("*"))
                 if path.is_file() and "__pycache__" not in path.parts}
        packages[distribution] = {"version": version, "files": hashlib.sha256(
            json.dumps(files, sort_keys=True).encode()).hexdigest()}
    packages["llvm"] = ".".join(map(str, llvm.llvm_version_info))
    packages["installed"] = sorted({(item.metadata["Name"], item.version)
                                    for item in metadata.distributions() if item.metadata["Name"]})
    return packages


def toolchain_identity(cc):
    """The compiler driver and the assembler and preprocessor it actually runs.

    A program the driver does not run as a separate file has no identity: clang
    prints a bare ``cc1`` because its compiler is built in.
    """
    identity = {"driver": native_tool_identity(cc)}
    for program in ("as", "cc1"):
        path = subprocess.run([cc, "-print-prog-name=" + program], stdout=subprocess.PIPE,
                              text=True, check=True).stdout.strip()
        if "/" not in path and shutil.which(path) is None:
            identity[program] = None
        else:
            identity[program] = native_tool_identity(path)
    return identity


def portable_identity(identity):
    """A native tool's identity without its paths, as cache key material.

    The same bytes at another mount (a host build, or a frontend under another
    prefix) then share components; ``tools.json`` keeps the paths.
    """
    if identity is None:
        return None
    return {"sha256": identity["sha256"],
            "libraries": sorted((Path(path).name, digest)
                                for path, digest in identity["libraries"].items())}


def contract_identity(contract):
    # What a component's code and record depend on: the runtime's ABI, by its
    # fingerprint, and whether it is the nested one. Archives that differ only in
    # other capabilities, provenance or the runtime's own facts get the same
    # objects (each record lists what it needs).
    # The coverage mode is in the fingerprint too, since it decides whether the
    # components push coverage guards (components always enable gadgets); it is
    # spelled out so that keys and manifests show it.
    result = {"version": contract.version, "fingerprint": contract.fingerprint, "coverage": contract.coverage,
            "fault_sites_version": contract.abi["fault_sites.version"],
            "fault_training_capable": "fault_training" in contract.capabilities,
            "fault_publishing_capable": "fault_publishing" in contract.capabilities,
            "fault_windows_version": contract.abi["fault_windows.version"]}
    if contract.nested:
        result['nested'] = True
    if contract.riscv_profile == PURE:
        result['riscv_abi'] = dict(PURE_ABI)
    return result


def link_facts(contract, isa, target_identification):
    """What a part or a program of parts has to agree on with everything that it is linked with."""
    result = dict(isa=isa, dift_layout=contract.abi['dift.layout'], tag_storage=contract.tag_storage,
                  target_identification=target_identification)
    if contract.riscv_profile == PURE:
        result.update(riscv_profile=PURE, riscv_abi=dict(PURE_ABI))
    return result
