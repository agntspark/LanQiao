"""Linux offline tests: real UDP + OpenSSL, datagram sockets in place of TUN."""
import contextlib
import os
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess as sp
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
LOCAL="127.0.0.1"
A="10.77.39.1"
B="10.77.39.2"
SINK="93.184.216.34"  # inner test addresses are never sent onto the network
def port():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind((LOCAL,0))
        return s.getsockname()[1]

def packet(src,dst,size,content=b'sample',proto=17):
    payload=content.ljust(size-28,b'-')
    udp=struct.pack('!HHHH',3000,3333,len(payload)+8,0)+payload
    head=struct.pack("!BBHHHBBH4s4s",0x45,0,len(udp)+20,11,0,64,proto,0,
                     socket.inet_aton(src),socket.inet_aton(dst))
    n=sum(struct.unpack("!10H",head))
    while n>65535:
        n=(n&65535)+(n>>16)
    return head[:10]+struct.pack('!H',n^65535)+head[12:]+udp

def run(*args,**kwargs):
    return sp.run(list(map(str,args)),**kwargs)

@contextlib.contextmanager
def process(kind,p,keys,tun=False):
    socks=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM) if tun else ()
    args=[str(ROOT/('lq-test' if tun else 'lq')),kind,LOCAL,str(p),str(keys)]
    if tun: args.append("fd:"+str(socks[0].fileno()))
    proc=sp.Popen(args,pass_fds=[socks[0].fileno()] if tun else (),stderr=sp.PIPE)
    try:
        if tun:
            socks[0].close()
            socks[1].settimeout(5)
        time.sleep(.12)
        assert proc.poll() is None, proc.stderr.read()
        yield (proc,socks[1] if tun else None)
        assert proc.poll() is None, proc.stderr.read()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
        if tun: socks[1].close()
        out=proc.stderr.read()
        assert proc.returncode==0 and b"runtime error:" not in out, out

class Relay:
    """Record ciphertext, optionally lose, duplicate or corrupt a test datagram."""
    def __init__(self,remote):
        self.server=(LOCAL,remote)
        self.s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.s.bind((LOCAL,0))
        self.port=self.s.getsockname()[1]
        self.stop=False
        self.blackout=False
        self.drop_big_from=None
        self.drop_first_from=None
        self.hold_one=False
        self.saved=None
        self.dropped=0
        self.client=None
        self.mode="drop"
        self.sent=[]
        self.responses=[]
        self.seen=threading.Event()
        self.thread=threading.Thread(target=self.loop,daemon=True)
    def __enter__(self):
        self.thread.start()
        return self
    def __exit__(self,*_):
        self.stop=True
        self.thread.join()
        self.s.close()
    def loop(self):
        while not self.stop:
            if not select.select([self.s],[],[],.05)[0]: continue
            b,addr=self.s.recvfrom(65535)
            if self.blackout:
                self.dropped+=1
                continue
            origin="server" if addr==self.server else "client"
            if len(b)==1252 and origin in (self.drop_big_from,self.drop_first_from):
                self.drop_first_from=None
                self.dropped+=1
                continue
            if addr==self.server:
                self.responses.append(b)
                self.s.sendto(b,self.client)
                continue
            self.client=addr
            self.sent.append(b)
            op=self.mode
            self.mode=""
            if op=="drop": continue
            if self.hold_one:
                self.saved=b
                self.hold_one=False
                continue
            if op=="dup": self.s.sendto(b,self.server)
            if op=="bad": b=b[:-1]+bytes([b[-1]^1])
            self.s.sendto(b,self.server)
            if self.saved:
                self.s.sendto(self.saved,self.server)
                self.saved=None
            self.seen.set()

def rejected(s):
    assert not select.select([s],[],[],.3)[0], "unexpected tunnel packet"

def test(d):
    c,s,bad,wrong=[d/x for x in ['client','server','other-client','other-server']]
    for path,role in [(c,'client'),(s,'server'),(bad,'client'),(wrong,'server')]:
        run("sh",ROOT/"keygen.sh",role,path,check=True,capture_output=True)
    secret=os.urandom(32)
    for path in (c,s,bad,wrong):
        (path/'pair.key').write_bytes(secret)
        (path/'pair.key').chmod(0o600)
    for p,q in ((s,c),(c,s),(s,bad),(wrong,c)):
        shutil.copyfile(p/'me.pem',q/'peer.pem')
    # Only loopback receives these synthetic packets.
    p=port()
    with process("echo",p,s):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as raw:
            for buf in (b'',b'bad',os.urandom(256),os.urandom(1400)):
                raw.sendto(buf,(LOCAL,p))
            rejected(raw)
    print("PASS unauthenticated UDP not answered")
    with process("echo",p,s), Relay(p) as relay:
        relay.mode=""
        (bad/"pair.key").write_bytes(os.urandom(32))
        with sp.Popen([str(ROOT/"lq"),"check",LOCAL,str(relay.port),str(bad)],
                      stderr=sp.PIPE) as probe:
            assert relay.seen.wait(2)
            time.sleep(.25)
            assert probe.poll() is None
            assert not relay.responses
            probe.terminate()
        (bad/"pair.key").write_bytes(secret)
    print("PASS valid-looking datagram with wrong outer key not answered")
    # c expects wrong server now. Confirm no silent trust or fallback.
    p=port()
    with process("echo",p,s):
        r=run(ROOT/"lq","check",LOCAL,p,c,capture_output=True,timeout=16)
        assert r.returncode==1 and b"OK" not in r.stdout,r
    print("PASS wrong server pin rejected")
    shutil.copyfile(s/"me.pem",c/"peer.pem")
    shutil.copyfile(s/"me.pem",bad/"peer.pem")
    shutil.copyfile(c/"me.pem",s/"peer.pem")
    with process("echo",p,s):
        r=run(ROOT/"lq","check",LOCAL,p,bad,capture_output=True,timeout=16)
        assert r.returncode==1 and b"OK" not in r.stdout,r
    print("PASS wrong client pin rejected")
    with process("echo",p,s):
        for _ in range(2):
            time.sleep(.08)
            r=run(ROOT/"lq","check",LOCAL,p,c,capture_output=True,timeout=16)
            assert r.returncode==0 and b"DTLSv1.2" in r.stdout,r
    print("PASS repeated authenticated UDP probe; no TUN")
    with process("server",p,s,True) as (ps,ts), Relay(p) as relay, \
         process("client",relay.port,c,True) as (pc,tc):
        token=os.urandom(32)
        q=packet(B,SINK,1160,token)
        tc.send(q)
        assert ts.recv(2000)==q
        assert not any(token in chunk or b"lq-client" in chunk for chunk in relay.sent)
        assert not any(b"lq-server" in chunk for chunk in relay.responses)
        assert max(map(len,relay.sent))<=1252
        assert len({chunk[:24] for chunk in relay.sent})==len(relay.sent)
        print("PASS captured client datagrams bounded and all sample nonces unique")
        print("PASS loss of first handshake packet, 1160-byte upload, encrypted body")
        resp=packet(SINK,B,600)
        ts.send(resp)
        assert tc.recv(2000)==resp
        print("PASS reverse direction")
        for invalid in [q[:-2],b'',b'\x60'+q[1:],packet(B,SINK,1161),
                        packet(A,SINK,64),packet(B,"10.0.0.7",64),
                        packet(B,"169.254.169.254",64),packet(B,"127.0.0.1",64)]:
            tc.send(invalid)
        rejected(ts)
        ts.send(packet(SINK,A,50))
        rejected(tc)
        print("PASS length, IPv6, MTU, source, private/metadata and reverse-destination checks")
        relay.mode="dup"
        tc.send(q)
        assert ts.recv(2000)==q
        rejected(ts)
        print("PASS captured datagram replay not delivered twice")
        relay.seen.clear()
        relay.mode="bad"
        tc.send(q)
        assert relay.seen.wait(2)
        rejected(ts)
        tc.send(q)
        assert ts.recv(2000)==q
        print("PASS ciphertext tamper dropped and next valid packet accepted")
        for n in range(100):
            v=packet(B,SINK,64+n,struct.pack('!H',n))
            tc.send(v)
            assert ts.recv(2000)==v
        print("PASS 100 sequential packets through the test adapter")
        start=len(relay.sent)
        sizes=[64,1160,96,512]*128
        for n in sizes:
            v=packet(B,SINK,n)
            tc.send(v)
            assert ts.recv(2000)==v
        lengths=[len(x) for x in relay.sent[start:]]
        if len(lengths)==len(sizes):  # no coincident timer
            # 37 B DTLS record + 4 B LQ + 46 B envelope
            pads=[l-n-87 for l,n in zip(lengths,sizes)]
            assert min(pads)>=0 and max(lengths)<=1252
            assert sum(pads)<=2048+sum((n+41)//16 for n in sizes)
            print("PASS 512 mixed packets, headroom and credit bound. "
                  f"Inner={sum(sizes)}, UDP bodies={sum(lengths)}, "
                  f"padding={sum(pads)}, max={max(lengths)} bytes, "
                  f"UDP-body overhead={100*(sum(lengths)/sum(sizes)-1):.1f}%")
        else: raise AssertionError("timer fired during measurement; retry test")
    os.chmod(c/'key.pem',0o644)
    r=run(ROOT/"lq","check",LOCAL,p,c,capture_output=True,timeout=3)
    assert r.returncode==1 and b"key.pem" in r.stderr
    print("PASS non-private key rejected")

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp))
