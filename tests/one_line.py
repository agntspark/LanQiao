"""Exercise the exact README shell command using a local copy, never a real VPS."""
from pathlib import Path
import os,subprocess,tempfile
root=Path(__file__).resolve().parents[1]
command=next(s for s in (root/'README.md').read_text().splitlines() if s.startswith('(set -eu;'))
with tempfile.TemporaryDirectory() as t:
    d=Path(t)
    (d/'curl').write_text("""#!/bin/sh
set -eu
while [ "$1" != "-o" ]; do shift; done
cp "$PAYLOAD" "$2"
if [ "$CORRUPT" = yes ]; then echo 'changed' >> "$2"; fi
""")
    (d/'bash').write_text("""#!/bin/sh
echo invoked >> "$LOG"
export PATH="$PREV_PATH"
exec /bin/bash "$1" --self-test
""")
    for f in ('curl','bash'): (d/f).chmod(0o700)
    log=d/'exec.log'
    for corrupt in ('yes','no'):
        env=dict(os.environ,PREV_PATH=os.environ['PATH'],PATH=t+':'+os.environ['PATH'],PAYLOAD=str(root/'install.sh'),
                 CORRUPT=corrupt,LOG=str(log),TMPDIR=t)
        r=subprocess.run(['/bin/bash','-c',command],env=env,capture_output=True,timeout=45)
        if corrupt=='yes':
            assert r.returncode!=0 and not log.exists(),r
        else:
            assert r.returncode==0 and b'PASS compile' in r.stdout,r
            assert log.read_text().count('invoked')==1
    print('PASS exact one-line command, local mock download, altered bytes rejected before execution, normal self-test')
