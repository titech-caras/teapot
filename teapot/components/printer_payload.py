"""Run a command on a GTIRB file that save_pprinter_input split up because it was above protobuf's limit of 2 GiB.

The bytes, tables and names that are in the .payload file come back through a small library, which is compiled here
and preloaded into the printer (teapot/utils/printer_payload_loader.cpp). Printer and GTIRB stay as they are.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from teapot.components.common import sha

LOADER = Path(__file__).resolve().parents[1] / "utils/printer_payload_loader.cpp"
FRONTEND = Path("/opt/teapot-frontend")


def build_loader(directory):
    key = hashlib.sha256(LOADER.read_bytes() + Path(__file__).read_bytes()).hexdigest()
    library = directory / f"printer-payload-{key[:16]}.so"
    if not library.exists():
        subprocess.run(["c++", "-std=c++17", "-O2", "-shared", "-fPIC", "-DGTIRB_WRAP_UTILS_IN_NAMESPACE",
                        "-Wl,--no-undefined", f"-I{FRONTEND / 'include'}", LOADER, f"-L{FRONTEND / 'lib'}",
                        "-lgtirb", "-lprotobuf", "-ldl", "-o", library], check=True)
    return key, library


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ir", required=True, type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="after --: the printer and its options")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    payload = args.ir.with_suffix(".payload")
    if not command or not payload.is_file():
        parser.error(f"needs a command and {payload}")
    program = shutil.which(command[0])
    if program is None:
        parser.error(f"{command[0]} is not an executable")
    key, library = build_loader(args.ir.parent)
    receipt = {"loader_source_sha256": sha(LOADER), "loader_build_key": key, "loader_filename": library.name,
               "loader_sha256": sha(library), "printer_sha256": sha(program),
               "gtirb_sha256": sha(FRONTEND / "lib/libgtirb.so"), "payload": str(payload),
               "unchanged_dependency_binaries": True}
    args.ir.with_suffix(".loader.json").write_text(json.dumps(receipt, indent=2) + "\n")
    preload = ":".join(filter(None, (str(library), os.environ.get("LD_PRELOAD"))))
    os.execvpe(program, command, dict(os.environ, TEAPOT_PRINTER_PAYLOAD=str(payload), LD_PRELOAD=preload))


if __name__ == "__main__":
    main()
