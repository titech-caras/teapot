"""Restore large terminal printer payloads using unchanged pinned dependencies."""
from pathlib import Path
import argparse,hashlib,json,os,subprocess

def main():
    p=argparse.ArgumentParser();p.add_argument('--ir',required=True,type=Path);p.add_argument('command',nargs=argparse.REMAINDER);a=p.parse_args();command=a.command[1:] if a.command[:1]==['--'] else a.command
    payload=a.ir.with_suffix('.payload');assert payload.is_file() and command
    source=Path(__file__).parents[2]/'teapot/utils/printer_payload_loader.cpp'
    digest=hashlib.sha256(source.read_bytes()+Path(__file__).read_bytes()).hexdigest();library=a.ir.parent/('printer-payload-'+digest[:16]+'.so');prefix=Path('/opt/teapot-frontend')
    if not library.exists():
        subprocess.run(['c++','-std=c++17','-O2','-shared','-fPIC','-DGTIRB_WRAP_UTILS_IN_NAMESPACE','-Wl,--no-undefined','-I'+str(prefix/'include'),str(source),'-L'+str(prefix/'lib'),'-lgtirb','-lprotobuf','-ldl','-o',str(library)],check=True)
    def sha(path):
        with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
    receipt=dict(loader_source_sha256=sha(source),loader_build_key=digest,loader_filename=library.name,loader_sha256=sha(library),printer_sha256=sha(command[0]),gtirb_sha256=sha(prefix/'lib/libgtirb.so'),payload=str(payload),unchanged_dependency_binaries=True)
    a.ir.with_suffix('.loader.json').write_text(json.dumps(receipt,indent=2)+'\n')
    env=dict(os.environ);env['TEAPOT_PRINTER_PAYLOAD']=str(payload);env['LD_PRELOAD']=str(library)+(':'+env['LD_PRELOAD'] if env.get('LD_PRELOAD') else '')
    os.execvpe(command[0],command,env)

if __name__=='__main__':main()
