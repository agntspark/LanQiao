"""Package this checkout as a readable standalone VPS script. No binary or keys."""
import hashlib
from pathlib import Path
import sys
root = Path(__file__).resolve().parents[1]
paths = ('lq.c','credentials.h','envelope.h','keygen.sh','vps/net.sh','vps/lqudp.service','vps/install.sh')
script = """#!/usr/bin/env bash
# Generated from the seven files named below. Rebuild via python3 tools/build_installer.py.
# No hidden downloads. The VPS installer gets distro dependencies through apt-get.
set -euo pipefail
umask 077
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
mkdir -m 700 "$dir/vps"
"""
for i,name in enumerate(paths):
    path = root/name
    if path.is_symlink() or not path.is_file(): raise RuntimeError(name)
    content=path.read_text(encoding="utf-8")
    tag=f'__END_LANQIAO_SOURCE_{i}__'
    assert tag not in content and 'BEGIN PRIVATE KEY' not in content and content.endswith('\n')
    script+=f"""cat > "$dir/{name}" <<'{tag}'\n{content}{tag}\n"""
script+='bash "$dir/vps/install.sh" "$@"\n'
target=root/'install.sh'
data=script.encode()
digest=hashlib.sha256(data).hexdigest()
if '--check' in sys.argv:
    assert target.read_bytes()==data,'rebuild install.sh'
    assert (root/'install.sh.sha256').read_text()==digest+'  install.sh\n'
    assert digest in (root/'README.md').read_text(),'update README.md SHA256'
else:
    target.write_bytes(data)
    target.chmod(0o755)
    (root/'install.sh.sha256').write_text(digest+'  install.sh\n')
print(digest)
