"""Compare UDP payload bytes for identical inner packets. No external network."""
import os,shutil,tempfile,sys,statistics,hashlib
from pathlib import Path
import check as h
from check import Relay,process,port,packet,B,SINK,run
here=h.ROOT
other=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else None
rounds=10
sizes=[64,1160,96,512]*128
packets=[packet(B,SINK,n) for n in sizes]
def measure(root,c,s):
    h.ROOT=root
    p=port()
    with process("server",p,s,True) as (ps,ts),Relay(p) as relay, \
         process("client",relay.port,c,True) as (pc,tc):
        relay.mode=""
        tc.send(packets[0]); assert ts.recv(1500)==packets[0]
        start=len(relay.sent)
        for q in packets:
            tc.send(q)
            assert ts.recv(1500)==q
        chunks=relay.sent[start:]
        assert len(chunks)==len(packets)
        return sum(map(len,chunks))
def main(d):
    c,s=d/'c',d/'s'
    secret=os.urandom(32)
    for path,role in [(c,'client'),(s,'server')]:
        run("sh",here/"keygen.sh",role,path,check=True,capture_output=True)
        (path/'pair.key').write_bytes(secret)
        (path/'pair.key').chmod(0o600)
    for a,b in ((c,s),(s,c)): shutil.copyfile(a/'me.pem',b/'peer.pem')
    print("512 packets. Repeat 64,1160,96,512 bytes x128. Inner bytes:",sum(sizes))
    print("Identical input SHA256:",hashlib.sha256(b''.join(packets)).hexdigest())
    roots=[here] if other is None else [other,here]
    results={root:[] for root in roots}
    for i in range(rounds):
        for root in roots[::1 if i%2==0 else -1]:
            results[root].append(measure(root,c,s))
    for root in roots:
        print('LQ/3' if root==here else 'LQ/2', 'UDP payload totals:', *results[root])
        pct=[100*(n/sum(sizes)-1) for n in results[root]]
        print('mean overhead %.2f%%; median %.2f%%; range %.2f%% .. %.2f%%' %
              (statistics.mean(pct),statistics.median(pct),min(pct),max(pct)))
    if other:
        print("mean total UDP payload change: %+.2f%%"%
              (100*(statistics.mean(results[here])/statistics.mean(results[other])-1)))

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as td:
        main(Path(td))
