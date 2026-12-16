"""Simulate OpenWrt commands under a private temporary directory. No system changes."""
import os
import subprocess as sp
import tempfile
from pathlib import Path

root=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    log=d/"calls"
    (d/'nftables.d').mkdir()
    (d/'config').mkdir()
    config=d/'config/firewall'
    config.write_text('original\n')
    os.environ.update(PATH=td+":"+os.environ["PATH"],LOG=str(log),MOCK=td,FAIL="")
    for cmd in ("ip","uci","fw4","firewall","nft"):
        p=d/cmd
        p.write_text("""#!/bin/sh
echo "$0 $*" >> "$LOG"
case "$*" in
'batch') cat >> "$LOG";;
'-q get firewall.lq3zone.name') echo lq3;;
'-q get firewall.lq3allow.name') echo LQ3-selected-device;;
'-q get firewall.@defaults[0].flow_offloading') [ "$FAIL" = offload ] && echo 1;;
'-q get'*) exit 1;;
'changes firewall') [ "$FAIL" = pending ] && echo "pending";;
'commit firewall') echo "commit" >> "$MOCK/config/firewall";;
'list chain inet fw4 '*) [ "$FAIL" != missing ] || exit 1; cat "$MOCK/nftables.d/87-lq3-guard.nft";;
'check') [ "$FAIL" != check ] || exit 1;;
'reload') if [ "$FAIL" = reload ] && [ ! -f "$MOCK/reload" ]; then touch "$MOCK/reload"; exit 1; fi;;
'-4 rule add pref 11302'*) touch "$MOCK/block";;
'-4 rule del pref 11302'*) rm -f "$MOCK/block";;
'-4 rule show') [ -f "$MOCK/block" ] && echo "11302: from all prohibit";;
'-4 route get '*) [ "$FAIL" != direct ] && echo "1.1.1.1 dev lq0 table 186";;
'-4 rule add pref 11301'*) [ "$FAIL" != route ] || exit 1;;
esac
exit 0
""")
        p.chmod(0o700)
    for cmd in ("lq-route","lq-fw"):
        s=(root/"openwrt"/cmd).read_text()
        for base in ['/var/run/','/etc/lqudp/','/usr/sbin/','/etc/init.d/','/etc/']:
            s=s.replace(base,td+'/')
        p=d/cmd
        p.write_text(s)
        p.chmod(0o700)
    def call(cmd,*args,ok=True,fail=""):
        r=sp.run(["sh",str(d/cmd),*args],capture_output=True,env={**os.environ,'FAIL':fail})
        assert (r.returncode==0)==ok,(cmd,args,fail,r.returncode,r.stderr)
    address="192.168.1.40"
    mac="02:11:22:33:44:55"
    guard=('lq-fw','guard',address,mac)
    route=('lq-route','on',address)
    snippet=d/'nftables.d/87-lq3-guard.nft'
    owner=d/'firewall.owner'
    call(*route,ok=False)
    call('lq-fw','guard','0.0.0.0/0',mac,ok=False)
    call('lq-fw','guard',address,'invalid',ok=False)
    for fail in ['pending','offload','check','reload','missing']:
        call(*guard,ok=False,fail=fail)
        assert not owner.exists() and not snippet.exists()
        assert config.read_text()=='original\n'
    print("PASS simulated guard rejects offload/pending changes, rolls back check/reload/missing-chain failures")
    call(*guard)
    assert 'meta nfproto ipv6 counter drop' in snippet.read_text()
    assert 'oifname != "lq0" counter drop' in snippet.read_text()
    assert 'th dport 53 counter drop' in snippet.read_text()
    call(*guard,ok=False)
    call('lq-route','on','192.168.1.41',ok=False)
    for fail in ['route','direct','missing']:
        call(*route,ok=False,fail=fail)
        assert not (d/'lqudp.route').exists() and not (d/'block').exists()
        assert owner.exists() and snippet.exists()
    call(*route)
    call('lq-route','status')
    call('lq-fw','off',ok=False)
    assert 'default dev lq0' in log.read_text()
    assert 'rule add pref 11301 iif br-lan from '+address+'/32 lookup 186' in log.read_text()
    assert 'suppress_prefixlength' not in log.read_text()
    call('lq-route','off')
    assert snippet.exists() and owner.exists()
    call('lq-fw','off',fail='check',ok=False)
    assert snippet.exists() and owner.exists()
    call('lq-fw','off')
    assert not owner.exists() and not snippet.exists()
    print("PASS simulated source binding, route failure, guard persistence, reverse-order removal")
