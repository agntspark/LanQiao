"""LQ/3 negative tests for secrets, path MTU, recovery and cross-session isolation."""
from check import ROOT,LOCAL,Relay,run,process,packet,rejected,port,SINK,B
import ctypes as ct
import ctypes.util
import os,signal,shutil,time,tempfile
from pathlib import Path

def initial_decrypts(secret,direction,b):
    # Independent check: the bootstrap PSK should open handshake samples only.
    sodium=ct.CDLL(ctypes.util.find_library('sodium') or "libsodium.so.23")
    assert sodium.sodium_init()>=0
    key=ct.create_string_buffer(32)
    assert sodium.crypto_kdf_derive_from_key(key,ct.c_size_t(32),ct.c_uint64(direction),
                                              b'LQ3-PAIR',secret)==0
    out=ct.create_string_buffer(1500)
    outlen=ct.c_ulonglong()
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
        out,ct.byref(outlen),None,b[24:],ct.c_ulonglong(len(b)-24),b'LQ/3',
        ct.c_ulonglong(4),b[:24],key)==0

def path_test(s,c):
    for side in ["client","server"]:
        p=port()
        with process("echo",p,s),Relay(p) as relay:
            relay.mode=""
            relay.drop_first_from=side
            r=run(ROOT/"lq","check",LOCAL,relay.port,c,capture_output=True,timeout=16)
            assert r.returncode==0 and relay.dropped==1 and b'UDP=1252' in r.stdout,r
            assert 1252 in map(len,relay.sent) and 1252 in map(len,relay.responses)
    print("PASS first full-size datagram lost in each direction and recovered")
    p=port()
    with process("echo",p,s),Relay(p) as relay:
        relay.mode=""
        relay.drop_big_from="server"
        r=run(ROOT/"lq","check",LOCAL,relay.port,c,capture_output=True,timeout=17)
        assert r.returncode!=0 and b"OK" not in r.stdout and relay.dropped>=2,r
        assert 1252 in map(len,relay.sent)
    print("PASS one-way size limit denied readiness despite successful small handshake")

def key_test(d,c,s):
    def verify(path,role,ok):
        r=run(ROOT/"lq","verify",role,path,capture_output=True,timeout=4)
        assert (r.returncode==0)==ok,r
        return r.stdout.splitlines()
    cc=verify(c,"client",True)
    ss=verify(s,"server",True)
    assert cc[1].split()[-1]==ss[2].split()[-1] and cc[2].split()[-1]==ss[1].split()[-1]
    verify(c,"server",False)
    d=d/"negative"
    shutil.copytree(c,d)
    os.chmod(d,0o755)
    verify(d,"client",False)
    os.chmod(d,0o700)
    (d/"key.pem").unlink()
    (d/"key.pem").symlink_to(c/"key.pem")
    verify(d,"client",False)
    (d/"key.pem").unlink()
    os.mkfifo(d/"key.pem",0o600)
    verify(d,"client",False)
    (d/"key.pem").unlink()
    shutil.copy2(c/"key.pem",d/"key.pem")
    (d/"pair.key").write_bytes(b'x'*31)
    verify(d,"client",False)
    print("PASS offline pin cross-check and fail-closed role, directory, symlink, FIFO, short key")

def test(d):
    c,s=d/'c',d/'s'
    secret=os.urandom(32)
    for path,role in [(c,'client'),(s,'server')]:
        run("sh",ROOT/"keygen.sh",role,path,check=True,capture_output=True)
        (path/'pair.key').write_bytes(secret)
        (path/'pair.key').chmod(0o600)
    for a,b in ((c,s),(s,c)):
        shutil.copyfile(a/'me.pem',b/'peer.pem')
    key_test(d,c,s)
    path_test(s,c)
    p=port()
    with process("server",p,s,True) as (ps,ts), Relay(p) as relay, \
         process("client",relay.port,c,True) as (pc,tc):
        q=packet(B,SINK,106)
        tc.send(q); assert ts.recv(1500)==q
        resp=packet(SINK,B,512)
        ts.send(resp); assert tc.recv(1500)==resp
        for direction,samples in ((1,relay.sent),(2,relay.responses)):
            assert initial_decrypts(secret,direction,samples[0])
            assert not initial_decrypts(secret,direction,samples[-1])
        print("PASS PSK alone opens captured bootstrap but neither sampled application direction")
        relay.hold_one=True
        first,second=packet(B,SINK,101),packet(B,SINK,102)
        tc.send(first); tc.send(second)
        assert ts.recv(1500)==second and ts.recv(1500)==first
        print("PASS legitimate reordered packets delivered once")
        tc.send(q[:10]+bytes([q[10]^1])+q[11:])
        for ip in ('10.0.0.1','127.0.0.1','169.254.169.254','224.0.0.1'):
            ts.send(packet(ip,B,64))
        rejected(ts); rejected(tc)
        print("PASS bad IP checksum and forged reverse private-source packets refused")
        stale=relay.sent[-1]
        before=relay.dropped
        relay.drop_first_from="server"
        pc.send_signal(signal.SIGUSR1)
        time.sleep(.5)
        tc.send(q)
        assert ts.recv(2000)==q and relay.dropped==before+1
        relay.s.sendto(stale,relay.server)
        rejected(ts)
        tc.send(q)
        assert ts.recv(2000)==q
        print("PASS live client rekey with lost reply and old association replay rejected")

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp))
