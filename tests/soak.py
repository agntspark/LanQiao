"""Offline load, idle keep-alive and recovery without manual rekey or daemon restart."""
from check import ROOT,Relay,process,packet,port,SINK,B,run
from pathlib import Path
import tempfile,os,shutil,time,struct
def test(d):
    c,s=d/'c',d/'s'
    secret=os.urandom(32)
    for path,role in [(c,'client'),(s,'server')]:
        run("sh",ROOT/"keygen.sh",role,path,check=True,capture_output=True)
        (path/'pair.key').write_bytes(secret)
        (path/'pair.key').chmod(0o600)
    for a,b in ((c,s),(s,c)):
        shutil.copyfile(a/'me.pem',b/'peer.pem')
    p=port()
    with process("server",p,s,True) as (ps,ts),Relay(p) as relay, \
         process("client",relay.port,c,True) as (pc,tc):
        tc.send(packet(B,SINK,128))
        assert ts.recv(1500)==packet(B,SINK,128)
        for i in range(16000):
            a,b,s1,s2=(B,SINK,tc,ts) if i%2 else (SINK,B,ts,tc)
            q=packet(a,b,40+(i*653)%1121,struct.pack('!I',i))
            s1.send(q); assert s2.recv(1500)==q
        print("PASS 16000 alternating directions, byte exact, one packet outstanding",flush=True)
        received=len(relay.sent)+len(relay.responses)
        time.sleep(16)
        assert len(relay.sent)+len(relay.responses)>=received+2
        print("PASS idle keepalive and reply observed",flush=True)
        relay.blackout=True
        before=relay.dropped
        time.sleep(40)
        assert relay.dropped>before
        marker=len(relay.sent)
        start=time.monotonic()
        relay.blackout=False
        q=packet(B,SINK,1160)
        tc.send(q)
        ts.settimeout(35)
        assert ts.recv(1500)==q
        assert any(len(v)==1252 for v in relay.sent[marker:])
        assert pc.poll() is None and ps.poll() is None
        print("PASS 40s full UDP blackout; both processes alive; fresh path confirmation; "
              f"first delivery {time.monotonic()-start:.2f}s after restoration",flush=True)

with tempfile.TemporaryDirectory() as td:
    test(Path(td))
