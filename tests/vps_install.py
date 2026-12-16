"""Disposable /etc, /run & command doubles. No privilege, system services or real routes."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import sys

ROOT = Path(__file__).resolve().parents[1]
if os.geteuid() == 0:
    sys.exit('Run the simulated install as a non-root user')

with tempfile.TemporaryDirectory() as directory:
    d = Path(directory)
    mock = d/'cmd'
    for p in ('cmd','usr/local/bin','usr/local/libexec','vps','etc/systemd/system',
              'etc/sysctl.d','run/systemd/system','data'):
        (d/p).mkdir(parents=True)
    for f in ('lq.c','credentials.h','envelope.h','keygen.sh','vps/net.sh','vps/lqudp.service'):
        shutil.copy(ROOT/f,d/f)
    s=(ROOT/'vps/install.sh').read_text()
    for orig in ('/etc/','/usr/local/','/run/'):
        s=s.replace(orig,str(d)+orig)
    s=s.replace('[[ $EUID == 0 ]]','[[ $EUID != 0 ]]').replace('-c $tundir','-d /tmp')
    s=s.replace('    export PATH=', '    export PATH='+str(mock)+':')
    s=s.replace('    sodium=-l:libsodium.so.23','    sodium=-l:libsodium.so.23')
    if subprocess.check_output(['cc','-print-file-name=libsodium.so'],text=True).strip()=='libsodium.so':
        s=s.replace('sodium=-lsodium','sodium=-l:libsodium.so.23')
    s=s.replace('for attempt in {1..10}', 'for attempt in 1').replace('    sleep 1','    :')
    (d/'vps/install.sh').write_text(s)
    (d/'etc/os-release').write_text('ID=debian\nVERSION_ID=13\n')
    (d/'forward').write_text('0\n')
    # Commands must never reach the host provisioning paths.
    for cmd in ('apt-get','getent','id','ip','ss','sysctl','nft','chgrp','systemctl',
                'useradd','userdel','install','runuser'):
        p=mock/cmd
        p.write_text("""#!/bin/bash
set -eu
cmd=$(basename "$0")
echo "$cmd $*" >> "$STAGE/commands"
case "$cmd $*" in
  'id lqudp'|'getent group lqudp'|'ip link show dev lq0'|'systemctl cat lqudp.service') exit 1;;
  'systemctl is-active --quiet lqudp.service') test -f "$STAGE/running";;
  'systemctl show '*) echo 4321;;
  'systemctl enable --now lqudp.service') touch "$STAGE/running"; test "$SIM" != start;;
  'systemctl disable --now lqudp.service') rm -f "$STAGE/running";;
  'ip -4 route get '*) echo '1.1.1.1 via 192.0.2.1 dev ens5';;
  'ip -4 route show '*) if [ "$SIM" = conflict ]; then echo '10.77.0.0/16 dev test'; fi;;
  'ip -o -4 addr show dev lq0') echo 'inet 10.77.39.1/30';;
  'ss -H -uan '*) if [ "$SIM" = busy ]; then echo 'UDP port busy'; fi;;
  'ss -H -ulnp '*) if [ "$SIM" != unhealthy ]; then echo 'pid=4321,fd=7'; fi;;
  'sysctl -n net.ipv4.ip_forward') cat "$STAGE/forward";;
  'sysctl -q -w '*) echo "$3" | cut -d= -f2 >"$STAGE/forward";;
  'install '*) args=(); while [ "$#" -gt 0 ]; do case "$1" in
     -g|-o) shift 2;; *) args+=("$1"); shift;; esac; done
     exec /usr/bin/install "\u0024{args[@]}";;
  'runuser '*) shift 3; exec "$@";;
  'useradd '*) touch "$STAGE/user";;
  'userdel '*) rm -f "$STAGE/user";;
esac
""")
        p.chmod(0o700)
    def run(*args,ok=True,fail=''):
        out=subprocess.run(['bash',d/'vps/install.sh',*args],env=dict(os.environ,STAGE=str(d),SIM=fail),
                           capture_output=True,timeout=36)
        assert (out.returncode==0)==ok,(args,out.stdout,out.stderr)
        assert b'PRIVATE KEY' not in out.stdout+out.stderr
    base=d/'etc/lqudp'
    archive=base/'export/router.tar'
    for state in ('busy','conflict','start','unhealthy'):
        run(ok=False,fail=state)
        assert not base.exists() and not (d/'running').exists() and not (d/'user').exists()
        assert not (d/'usr/local/bin/lq').exists() and not (d/'etc/systemd/system/lqudp.service').exists()
        assert (d/'forward').read_text().strip()=='0'
        assert not (d/'etc/sysctl.d/90-lqudp.conf').exists()
    print('PASS mock: UDP and subnet conflicts, failed start, failed health check, rollback')
    run()
    assert archive.stat().st_mode&0o777==0o600
    assert 'WAN=ens5' in (base/'vps.conf').read_text()
    assert (d/'forward').read_text().strip()=='1'
    with tarfile.open(archive) as tf:
        assert set(tf.getnames())=={'peer.pem','pair.key','me.pem','key.pem'}
        assert tf.extractfile('key.pem').read()!=(base/'keys/key.pem').read_bytes()
        assert tf.extractfile('peer.pem').read()==(base/'keys/me.pem').read_bytes()
        assert tf.extractfile('pair.key').read()==(base/'keys/pair.key').read_bytes()
    digest=lambda: hashlib.sha256(archive.read_bytes()+(base/'keys/key.pem').read_bytes()).digest()
    before=digest()
    run('--status')
    run()
    run(fail='unhealthy',ok=False)
    assert before==digest()
    print('PASS mock: root-only export mode, endpoint separation, status and idempotence')
    # Stand down the simulated installation, now supply a router-generated certificate.
    for path in ('etc/lqudp','etc/sysctl.d/90-lqudp.conf','usr/local/bin/lq','usr/local/libexec/lq-net',
                 'etc/systemd/system/lqudp.service','running','user'):
        target=d/path
        if target.is_dir(): shutil.rmtree(target)
        else: target.unlink()
    subprocess.run(['sh',d/'keygen.sh','client',d/'outside'],check=True,capture_output=True)
    run('--client-cert',d/'outside/me.pem')
    with tarfile.open(archive) as tf:
        assert set(tf.getnames())=={'peer.pem','pair.key'}
    assert (base/'keys/peer.pem').read_bytes()==(d/'outside/me.pem').read_bytes()
    assert not (d/'etc/sysctl.d/90-lqudp.conf').exists()
    print('PASS mock: pre-existing forwarding and locally generated client key are preserved')
