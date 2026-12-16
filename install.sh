#!/usr/bin/env bash
# Generated from the seven files named below. Rebuild via python3 tools/build_installer.py.
# No hidden downloads. The VPS installer gets distro dependencies through apt-get.
set -euo pipefail
umask 077
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
mkdir -m 700 "$dir/vps"
cat > "$dir/lq.c" <<'__END_LANQIAO_SOURCE_0__'
#define _GNU_SOURCE
/* LQ/3. Linux only. One pinned DTLS peer and one preconfigured point-to-point TUN. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <sys/resource.h>

#define MTU 1160
#define HDR 4
#define PROBE_SIZE (MTU + 5)
#define MAX_FRAME (PROBE_SIZE + HDR)
#define CLIENT_IP 0x0a4d2702u /* 10.77.39.2 */
#define SERVER_IP 0x0a4d2701u
enum frame { HELLO=1, READY, CONFIRM, ACCEPTED, IP, PING, PONG, BYE };
enum role { SERVER, CLIENT, CHECK, ECHO };
static volatile sig_atomic_t stopping,rotate;
static void request_rekey(int sig) { (void)sig; rotate=1; }
static unsigned char cookie_key[32], peer_digest[32];
static void stop(int sig) { (void)sig; stopping=1; }
static int64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) abort();
    return (int64_t)t.tv_sec*1000 + t.tv_nsec/1000000;
}
static void die(const char *s) {
    if (errno) perror(s); else fprintf(stderr,"%s\n",s);
    ERR_print_errors_fp(stderr);
    exit(1);
}
static void digest(X509 *,unsigned char *);
#include "credentials.h"
#include "envelope.h"

static int tun_open(const char *name) {
#ifdef LQ_TEST
    /* Local tests only. Production does not accept external descriptors. */
    if (!strncmp(name,"fd:",3)) return atoi(name+3);
#endif
    if (!if_nametoindex(name)) die("Create the persistent lq0 TUN first");
    int fd=open("/dev/net/tun", O_RDWR|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) die("open /dev/net/tun");
    struct ifreq q={0};
    if (strlen(name)>=sizeof(q.ifr_name)) die("interface name too long");
    strcpy(q.ifr_name,name);
    q.ifr_flags=IFF_TUN|IFF_NO_PI;
    if (ioctl(fd,TUNSETIFF,&q)<0) die("attach TUN");
    return fd;
}
/* Stateless return-routability cookie. No client identity is inferred from it. */
static int cookie(SSL *ssl, unsigned char *out, unsigned int *len) {
    struct sockaddr_storage peer={0};
    if (BIO_dgram_get_peer(SSL_get_rbio(ssl),&peer)<=0 || peer.ss_family!=AF_INET)
        return 0;
    struct sockaddr_in *a=(struct sockaddr_in *)&peer;
    unsigned char v[6];
    memcpy(v,&a->sin_addr,4); memcpy(v+4,&a->sin_port,2);
    return HMAC(EVP_sha256(),cookie_key,sizeof cookie_key,v,sizeof v,out,len)!=NULL;
}
static int verify_cookie(SSL *ssl,const unsigned char *p,unsigned int n) {
    unsigned char v[EVP_MAX_MD_SIZE]; unsigned int size=0;
    return cookie(ssl,v,&size) && n==size && !CRYPTO_memcmp(p,v,size);
}
static void digest(X509 *x,unsigned char *buf) {
    unsigned int n=0;
    if (!x || X509_digest(x,EVP_sha256(),buf,&n)!=1 || n!=32)
        die("certificate digest failed");
}
static SSL_CTX *context(int server) {
    SSL_CTX *c=SSL_CTX_new(DTLS_method());
    if (!c || !SSL_CTX_set_min_proto_version(c,DTLS1_2_VERSION) ||
        !SSL_CTX_set_max_proto_version(c,DTLS1_2_VERSION) ||
        !SSL_CTX_set_cipher_list(c,"ECDHE-ECDSA-AES128-GCM-SHA256") ||
        !SSL_CTX_set1_groups_list(c,"X25519:P-256")) die("DTLS context");
    identity(c,server);
    SSL_CTX_set_options(c,SSL_OP_NO_COMPRESSION|SSL_OP_NO_RENEGOTIATION|
                          SSL_OP_NO_TICKET|SSL_OP_NO_QUERY_MTU);
    SSL_CTX_set_session_cache_mode(c,SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(c,SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT,NULL);
    if (server) {
        SSL_CTX_set_cookie_generate_cb(c,cookie);
        SSL_CTX_set_cookie_verify_cb(c,verify_cookie);
    }
    return c;
}
static int retry(SSL *s,int result) {
    int why=SSL_get_error(s,result);
    return why==SSL_ERROR_WANT_READ || why==SSL_ERROR_WANT_WRITE;
}
static int handshake(SSL *s,int fd,int server,struct sockaddr_in addr) {
    BIO *bio=SSL_get_rbio(s);
    struct pollfd p={fd,POLLIN,0};
    if (server) {
        if (RAND_bytes(cookie_key,sizeof cookie_key)!=1) return 0;
        SSL_set_accept_state(s);
        BIO_ADDR *src=BIO_ADDR_new();
        if (!src) return 0;
        int rc=0;
        while (!stopping) {
            int n=poll(&p,1,500);
            if (n<0 && errno!=EINTR) break;
            if (n<=0) continue;
            ERR_clear_error();
            rc=DTLSv1_listen(s,src);
            if (rc!=0) break;
        }
        size_t len=sizeof addr.sin_addr;
        if (rc<=0 || BIO_ADDR_family(src)!=AF_INET ||
            !BIO_ADDR_rawaddress(src,&addr.sin_addr,&len) || len!=4) {
            BIO_ADDR_free(src); return 0;
        }
        addr.sin_port=BIO_ADDR_rawport(src);
        BIO_ADDR_free(src);
    } else SSL_set_connect_state(s);
    if (connect(fd,(struct sockaddr *)&addr,sizeof addr)<0 ||
        BIO_ctrl_set_connected(bio,&addr)<=0 || !SSL_set_mtu(s,MAX_RAW)) return 0;
    int64_t until=now()+12000;
    while (!stopping && now()<until) {
        ERR_clear_error();
        int r=SSL_do_handshake(s);
        if (r==1) {
            X509 *x=SSL_get0_peer_certificate(s);
            if (!x || SSL_get_verify_result(s)!=X509_V_OK ||
                DTLS_get_data_mtu(s)<MAX_RAW-37) return 0;
            unsigned char d[32]; digest(x,d);
            return CRYPTO_memcmp(d,peer_digest,32)==0 && derive_session_keys(s,server);
        }
        if (!retry(s,r)) return 0;
        if (poll(&p,1,100)<0 && errno!=EINTR) return 0;
        if (DTLSv1_handle_timeout(s)<0) return 0;
    }
    return 0;
}
/* Each logical frame is one DTLS application record; no stream reassembly. */
static int send_frame(SSL *s,int type,const unsigned char *p,int n) {
    unsigned char pkt[MAX_FRAME]={'L','Q',3,(unsigned char)type};
    if (n<0 || n>MAX_FRAME-HDR || (type==IP && n>MTU)) return 0;
    if (n) memcpy(pkt+HDR,p,(size_t)n);
    ERR_clear_error();
    return SSL_write(s,pkt,n+HDR)==n+HDR;
}
static int read_frame(SSL *s,unsigned char *b,int *len) {
    ERR_clear_error();
    int n=SSL_read(s,b,MAX_FRAME+1);
    if (n<=0) return retry(s,n)?0:-1;
    if (n<HDR || n>MAX_FRAME || memcmp(b,"LQ\3",3)!=0 ||
        b[3]<HELLO || b[3]>BYE) return -1;
    *len=n-HDR;
    return b[3];
}
static int public_v4(uint32_t a) {
    /* Refuse non-unicast, provider/shared, test, documentation and local ranges. */
    return (a>>24)!=0 && (a>>24)!=10 && (a>>24)!=127 && (a>>24)<224 &&
           (a>>22)!=0x191 && (a>>16)!=0xa9fe && (a>>20)!=0xac1 &&
           (a>>16)!=0xc0a8 && (a>>17)!=0x6309 && (a>>8)!=0xc00000 &&
           (a>>8)!=0xc00002 && (a>>8)!=0xc63364 && (a>>8)!=0xcb0071;
}
static int valid_ip(const unsigned char *p,int n,int from_client) {
    if (n<20 || n>MTU || p[0]!=0x45 || (p[2]*256+p[3])!=n || !p[8]) return 0;
    unsigned sum=0;
    for (int i=0;i<20;i+=2) sum+=p[i]*256+p[i+1];
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    if (sum!=65535) return 0;
    unsigned flags=p[6]*256+p[7], offset=(flags&8191)*8u;
    if ((flags&0x8000) || ((flags&0x4000) && (flags&0x3fff)) ||
        ((flags&0x2000) && ((n-20)%8 || n==20)) || offset+(unsigned)n>65535) return 0;
    uint32_t src,dst;
    memcpy(&src,p+12,4); memcpy(&dst,p+16,4);
    src=ntohl(src); dst=ntohl(dst);
    if ((from_client?src:dst)!=CLIENT_IP) return 0;
    uint32_t remote=from_client?dst:src;
    if (remote==SERVER_IP)
        return p[9]==1 && !(flags&0x3fff) && n>=28 && p[20]==(from_client?8:0) && !p[21];
    return public_v4(remote);
}
#define TOKEN 27
#define CLIENT_PART 15
#define OPEN_TIMEOUT 9000
#define REKEY_RECORDS 8000000UL
#define REKEY_MS 3600000
static int interval(void) {
    unsigned char x;
    return RAND_bytes(&x,1)==1 ? 9000+20*(int)x : 11000;
}
static int send_path(SSL *s,int type,const unsigned char *proof) {
    unsigned char probe[PROBE_SIZE]={0};
    int len=type==HELLO?CLIENT_PART:TOKEN;
    memcpy(probe,proof,(size_t)len);
    return send_frame(s,type,probe,(type==HELLO || type==READY)?PROBE_SIZE:len);
}
/* Require a max-size record in BOTH directions, then return the peer's challenge.
 * Repeated HELLO, READY, CONFIRM and ACCEPTED are handled idempotently.
 * TUN data is not consumed until the peer has proved receipt. */
static int session(SSL *s,int fd,int tun,enum role role) {
    int server=role==SERVER || role==ECHO;
    unsigned char buf[MAX_FRAME+1],pkt[MTU+1],proof[TOKEN]={0};
    unsigned char outstanding[8]={0},*data=buf+HDR;
    proof[0]=role==CHECK; proof[1]=MTU>>8; proof[2]=MTU&255;
    if (RAND_bytes(proof+(server?CLIENT_PART:3),12)!=1) return 0;
    int ready=0,seen=0,pending=0,attempts=0;
    int64_t start=now(),last=start,next=start,gap=interval();
    unsigned long records=0;
    while (!stopping && records<REKEY_RECORDS && now()-start<REKEY_MS) {
        int64_t t=now();
        if (ready && rotate && role==CLIENT) break;
        if (!ready && t-start>=OPEN_TIMEOUT) {
            fprintf(stderr,"path check timeout, verify both UDP directions and 1280-byte IPv4 MTU\n");
            return 0;
        }
        if (!server && !ready && t>=next) {
            if (!send_path(s,seen?CONFIRM:HELLO,proof)) return 0;
            next=t+1000; records++; attempts++;
        }
        if (ready && t-last>35000) return 0;
        if (ready && !proof[0] && t-last>=gap && t>=next) {
            if (RAND_bytes(outstanding,8)!=1 || !send_frame(s,PING,outstanding,8)) return 0;
            pending=1; gap=interval(); next=t+gap; records++;
        }
        struct pollfd f[2]={{fd,POLLIN,0},{ready&&!proof[0]?tun:-1,POLLIN,0}};
        int buffered=SSL_pending(s)>0;
        int r=poll(f,2,buffered?0:200);
        if (r<0) { if (errno==EINTR) continue; return 0; }
        if ((f[0].revents|f[1].revents)&(POLLERR|POLLHUP|POLLNVAL)) return 0;
        if (buffered || (f[0].revents&POLLIN)) {
            int n=0,kind=read_frame(s,buf,&n);
            if (kind<0) return 0;
            if (kind>0) {
                records++;
                if (kind==BYE && !n) return ready;
                if (server && kind==HELLO && n==PROBE_SIZE) {
                    if (data[0]>1 || (role==ECHO && data[0]!=1) ||
                        data[1]!=(MTU>>8) || data[2]!=(MTU&255) ||
                        (seen && CRYPTO_memcmp(data,proof,CLIENT_PART))) return 0;
                    memcpy(proof,data,CLIENT_PART); seen=1;
                    if (!send_path(s,READY,proof)) return 0;
                    records++;
                } else if (!server && kind==READY && n==PROBE_SIZE) {
                    if (CRYPTO_memcmp(data,proof,seen?TOKEN:CLIENT_PART)) return 0;
                    memcpy(proof,data,TOKEN);
                    if (!seen) { seen=1; next=now(); }
                } else if (seen && n==TOKEN &&
                          ((server && kind==CONFIRM) || (!server && kind==ACCEPTED))) {
                    if (CRYPTO_memcmp(data,proof,TOKEN)) return 0;
                    if (server) {
                        if (!send_path(s,ACCEPTED,proof)) return 0;
                        records++;
                    }
                    if (role==CHECK) {
                        printf("OK LQ/3 %s %s peer-pinned, UDP=%d both directions, "
                               "path-check=%lld ms (%d sends), no route changed\n",
                               SSL_get_version(s),SSL_get_cipher_name(s),WIRE,
                               (long long)(now()-start),attempts);
                        send_frame(s,BYE,NULL,0); return 1;
                    }
                    if (!ready) {
                        ready=1;
                        fprintf(stderr,"LQ/3 %s ready, pinned DTLS peer, inner MTU %d\n",
                                proof[0]?"probe":"tunnel",MTU);
                    }
                } else if (!ready || proof[0]) continue;
                else if (kind==PING && n==8) {
                    if (!send_frame(s,PONG,data,8)) return 0;
                    records++;
                } else if (kind==PONG && n==8 && pending &&
                           !CRYPTO_memcmp(data,outstanding,8)) {
                    pending=0;
                } else if (kind==IP && valid_ip(data,n,server)) {
                    ssize_t written=write(tun,data,(size_t)n);
                    if (written!=n && (written>=0 || (errno!=EAGAIN &&
                        errno!=EWOULDBLOCK && errno!=ENOBUFS && errno!=EINTR))) return 0;
                } else continue;
                last=now();
            }
        }
        if (ready && proof[0] && now()-last>3500) return 1;
        if (f[1].revents&POLLIN) {
            int n=(int)read(tun,pkt,sizeof pkt);
            if (n<0 && errno!=EAGAIN && errno!=EINTR) return 0;
            if (n>0 && valid_ip(pkt,n,!server)) {
                if (!send_frame(s,IP,pkt,n)) return 0;
                records++;
            }
        }
    }
    if (ready) send_frame(s,BYE,NULL,0);
    return ready;
}
static int run(SSL_CTX *c,struct sockaddr_in addr,int tun,enum role role) {
    int server=role==SERVER || role==ECHO;
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd<0) die("UDP socket");
    int df=IP_PMTUDISC_DO;
    if (setsockopt(fd,IPPROTO_IP,IP_MTU_DISCOVER,&df,sizeof df)<0) die("IP_MTU_DISCOVER");
    if (server && bind(fd,(struct sockaddr *)&addr,sizeof addr)<0) die("bind UDP");
    SSL *s=SSL_new(c);
    BIO *bio=BIO_new_dgram(fd,BIO_NOCLOSE);
    if (!s || !bio) die("DTLS allocation");
    BIO *outer=BIO_new(filter);
    if (!outer || !BIO_push(outer,bio)) die("datagram filter");
    SSL_set_bio(s,outer,outer);
    reset_session_keys();
    rotate=0;
    int ok=handshake(s,fd,server,addr);
    if (ok) ok=session(s,fd,tun,role);
    if (!ok && !stopping) {
        fprintf(stderr,"LQ/3 session ended or failed. Check UDP, pins and clocks.\n");
        ERR_print_errors_fp(stderr);
    }
    SSL_free(s); reset_session_keys(); close(fd); ERR_clear_error();
    return ok;
}
int main(int argc,char **argv) {
    enum role role;
    int inspect=argc==4 && !strcmp(argv[1],"verify");
    if (inspect) {
        if (strcmp(argv[2],"client") && strcmp(argv[2],"server")) goto usage;
        if (chdir(argv[3])) die("keys directory");
        role=!strcmp(argv[2],"server")?SERVER:CLIENT;
    } else if (argc<5 || argc>6) goto usage;
    struct sockaddr_in addr={.sin_family=AF_INET};
    if (!inspect) {
        if (!strcmp(argv[1],"server")) role=SERVER;
        else if (!strcmp(argv[1],"client")) role=CLIENT;
        else if (!strcmp(argv[1],"check")) role=CHECK;
        else if (!strcmp(argv[1],"echo")) role=ECHO;
        else goto usage;
        char *end;
        long port=strtol(argv[3],&end,10);
        if (!*argv[3] || *end || port<1 || port>65535 ||
            inet_pton(AF_INET,argv[2],&addr.sin_addr)!=1) goto usage;
        addr.sin_port=htons((unsigned short)port);
        if (role==CHECK || role==ECHO) {
            if (argc!=5) goto usage;
        }
        if (chdir(argv[4])) die("keys directory");
    }
    int server=role==SERVER || role==ECHO;
#ifdef LQ_STATIC
    /* Ignore foreign shared-provider settings in router firmware. */
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)!=1) die("OpenSSL init");
#endif
    check_directory();
    struct rlimit no_core={0,0};
    if (setrlimit(RLIMIT_CORE,&no_core)!=0) die("disable core dumps");
    setup_envelope(server);
    SSL_CTX *c=context(server);
    if (inspect) {
        unsigned char own[32];
        digest(SSL_CTX_get0_certificate(c),own);
        printf("OK LQ/3 local %s credentials; no network access\n",server?"server":"client");
        for (int i=0;i<2;i++) {
            printf("%s SHA256 ",i?"peer":"own ");
            for (int j=0;j<32;j++) printf("%02X",(i?peer_digest:own)[j]);
            puts("");
        }
        SSL_CTX_free(c); cleanup_envelope(); return 0;
    }
    int tun=(role==CLIENT || role==SERVER)?tun_open(argc==6?argv[5]:"lq0"):-1;
    signal(SIGTERM,stop); signal(SIGINT,stop); signal(SIGPIPE,SIG_IGN);
    if (role==CLIENT) signal(SIGUSR1,request_rekey);
    unsigned backoff=1;
    do {
        int64_t start=now();
        int ok=run(c,addr,tun,role);
        if (role==CHECK) { SSL_CTX_free(c); cleanup_envelope(); return ok?0:1; }
        if (!server && !stopping) {
            if (ok) { backoff=1; poll(NULL,0,200); continue; }
            if (now()-start>40000) backoff=1;
            sleep(backoff);
            if (backoff<16) backoff*=2;
        }
    } while (!stopping);
    if (tun>=0) close(tun);
    SSL_CTX_free(c); cleanup_envelope();
    return 0;
usage:
    fprintf(stderr,"lq verify server|client KEY_DIR\n"
                   "lq server|echo BIND_IPV4 PORT KEY_DIR [TUN]\n"
                   "lq client|check VPS_IPV4 PORT KEY_DIR [TUN]\n");
    return 2;
}
__END_LANQIAO_SOURCE_0__
cat > "$dir/credentials.h" <<'__END_LANQIAO_SOURCE_1__'
/* All credentials must come from the current user's private key directory. */
static void check_directory(void) {
    struct stat st;
    if (stat(".",&st)<0) die("stat keys directory");
    if (!S_ISDIR(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&077)) {
        errno=0; die("credentials directory must be owned by the service user, chmod 700");
    }
}
static int credential_fd(const char *path,int secret) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    struct stat st;
    if (fd<0 || fstat(fd,&st)<0) die(path);
    if (!S_ISREG(st.st_mode) || st.st_uid!=geteuid() ||
        (st.st_mode&(secret?077:022)) || st.st_size<1 || st.st_size>65536 ||
        (secret && st.st_nlink!=1)) {
        fprintf(stderr,"Invalid owner, mode, size or type for %s\n",path);
        exit(1);
    }
    return fd;
}
static BIO *credential_bio(const char *path,int secret) {
    BIO *f=BIO_new_fd(credential_fd(path,secret),BIO_CLOSE);
    if (!f) die("credential BIO");
    return f;
}
static int no_prompt(char *b,int n,int rw,void *ctx) {
    (void)b; (void)n; (void)rw; (void)ctx; return 0;
}
static X509 *read_cert(const char *path,int server) {
    BIO *file=credential_bio(path,0);
    X509 *cert=PEM_read_bio_X509(file,NULL,NULL,NULL);
    BIO_free(file);
    int purpose=server ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT;
    if (!cert || X509_cmp_current_time(X509_get0_notBefore(cert))>=0 ||
        X509_cmp_current_time(X509_get0_notAfter(cert))<=0 ||
        X509_check_ca(cert)!=0 || X509_check_purpose(cert,purpose,0)!=1) {
        fprintf(stderr,"%s: missing, malformed, wrong purpose, expired, or clock incorrect\n",path);
        exit(1);
    }
    return cert;
}
static void identity(SSL_CTX *c,int server) {
    X509 *own=read_cert("me.pem",server);
    X509 *peer=read_cert("peer.pem",!server);
    BIO *file=credential_bio("key.pem",1);
    EVP_PKEY *key=PEM_read_bio_PrivateKey(file,NULL,no_prompt,NULL);
    BIO_free(file);
    if (!key || EVP_PKEY_eq(X509_get0_pubkey(peer),X509_get0_pubkey(own))!=0 ||
        SSL_CTX_use_certificate(c,own)!=1 || SSL_CTX_use_PrivateKey(c,key)!=1 ||
        SSL_CTX_check_private_key(c)!=1 ||
        !X509_STORE_add_cert(SSL_CTX_get_cert_store(c),peer) ||
        !X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(c),X509_V_FLAG_PARTIAL_CHAIN))
        die("invalid credentials: distinct endpoint keys and matching certificate required");
    digest(peer,peer_digest);
    EVP_PKEY_free(key); X509_free(own); X509_free(peer);
}
__END_LANQIAO_SOURCE_1__
cat > "$dir/envelope.h" <<'__END_LANQIAO_SOURCE_2__'
/* LQ/3 datagram envelope, placed between OpenSSL's DTLS and datagram BIOs.
 * Single peer, single threaded. No user-defined cipher or key exchange. */
#if defined(__has_include) && __has_include(<sodium.h>)
# include <sodium.h>
#else
/* Public libsodium ABI for minimal test images with runtime library only. */
int sodium_init(void);
int crypto_kdf_derive_from_key(unsigned char *,size_t,uint64_t,const char [8],const unsigned char *);
int crypto_aead_xchacha20poly1305_ietf_encrypt(unsigned char *,unsigned long long *,
    const unsigned char *,unsigned long long,const unsigned char *,unsigned long long,
    const unsigned char *,const unsigned char *,const unsigned char *);
int crypto_aead_xchacha20poly1305_ietf_decrypt(unsigned char *,unsigned long long *,
    unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,
    unsigned long long,const unsigned char *,const unsigned char *);
#endif

#define WIRE 1252
#define OUTER 46 /* nonce 24 + time 4 + length 2 + tag 16 */
#define MAX_RAW (WIRE-OUTER)
#define WINDOW 90
struct wrap_state {
    unsigned char initial_tx[32],initial_rx[32];
    unsigned char session_tx[32],session_rx[32];
    int keyed;
    unsigned int credit,step,shift;
    int64_t refresh;
};
static struct wrap_state env;
static BIO_METHOD *filter;
static const unsigned char ad[]="LQ/3";
struct seen { unsigned char nonce[24]; int64_t expires; };
/* Only cache authenticated handshake packets, not bulk traffic. Keep across sessions. */
static struct seen history[1024];
static int new_handshake_packet(const unsigned char *nonce) {
    struct seen *vacant=NULL;
    int64_t t=now();
    for (size_t i=0;i<sizeof history/sizeof history[0];i++) {
        if (history[i].expires<=t) { if (!vacant) vacant=&history[i]; }
        else if (CRYPTO_memcmp(nonce,history[i].nonce,24)==0) return 0;
    }
    if (!vacant) return 0;
    memcpy(vacant->nonce,nonce,24);
    vacant->expires=t+(2*WINDOW+1)*1000;
    return 1;
}
static int padding(int len,const unsigned char *randbuf) {
    /* Short messages spend first. Large packets replenish an allowance.
     * Unused credit is capped, never borrowed against future data. */
    int64_t t=now();
    if (t>=env.refresh) {
        env.step=96+randbuf[0]%97;
        env.shift=randbuf[1]%env.step;
        env.refresh=t+45000+(randbuf[2]*200);
    }
    unsigned int credit=env.credit+(unsigned int)len/16;
    if (credit>2048) credit=2048;
    unsigned int size=OUTER+(unsigned int)len;
    unsigned int want=(env.step-((size+env.shift)%env.step))%env.step;
    if (len>900) want=randbuf[3]%24;
    if (want>WIRE-size) want=WIRE-size;
    if (want>credit) want=credit;
    env.credit=credit-want;
    return (int)want;
}
/* The transient direction keys exist only for the current authenticated association.
 * DTLS's last handshake flight can be retransmitted after the server is keyed.
 * No application record, including one later in a coalesced datagram, is ever
 * accepted with a long-lived bootstrap key. Reject mixed record classes. */
static void reset_session_keys(void) {
    env.keyed=0;
    OPENSSL_cleanse(env.session_tx,32);
    OPENSSL_cleanse(env.session_rx,32);
}
static int derive_session_keys(SSL *s,int server) {
    static const char label[]="EXPERIMENTAL-LQ3-v1-outer";
    unsigned char keys[64]={0};
    int ok=SSL_get_extms_support(s)==1 && SSL_session_reused(s)==0 &&
        SSL_export_keying_material(s,keys,sizeof keys,label,sizeof label-1,NULL,0,0)==1;
    if (ok) {
        memcpy(env.session_tx,keys+(server?32:0),32);
        memcpy(env.session_rx,keys+(server?0:32),32);
        env.keyed=1;
    }
    OPENSSL_cleanse(keys,sizeof keys);
    return ok;
}
static int record_class(const unsigned char *p,int n) {
    int kind=-1;
    while(n) {
        if (n<13 || p[1]!=0xfe || (p[2]!=0xfd && p[2]!=0xff) ||
            p[0]<20 || p[0]>23) return -1;
        int k=p[0]==23;
        if (kind>=0 && k!=kind) return -1;
        if (k && (p[3]!=0 || p[4]!=1)) return -1;
        int len=13+p[11]*256+p[12];
        if (len>n) return -1;
        n-=len; p+=len; kind=k;
    }
    return kind;
}
static int wrap_write(BIO *b,const char *in,int n) {
    BIO_clear_retry_flags(b);
    if (!in || n<=0 || n>MAX_RAW) return -1;
    int app=record_class((const unsigned char *)in,n);
    if (app<0 || (app && !env.keyed)) return -1;
    const unsigned char *key=app ? env.session_tx : env.initial_tx;
    unsigned char pkt[WIRE], clear[WIRE]={0}, salt[4];
    if (RAND_bytes(pkt,24)!=1 || RAND_bytes(salt,sizeof salt)!=1) return -1;
    int pad=padding(n,salt);
    uint32_t stamp=htonl((uint32_t)time(NULL));
    memcpy(clear,&stamp,4);
    clear[4]=(unsigned char)(n>>8); clear[5]=(unsigned char)n;
    memcpy(clear+6,in,(size_t)n);
    unsigned long long clen=0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(pkt+24,&clen,clear,
        (unsigned long long)(6+n+pad),ad,sizeof ad-1,NULL,pkt,key)!=0) return -1;
    int size=(int)clen+24;
    int r=BIO_write(BIO_next(b),pkt,size);
    BIO_copy_next_retry(b);
    return r==size ? n : -1;
}
static int wrap_read(BIO *b,char *out,int max) {
    unsigned char pkt[WIRE+1], clear[WIRE];
    BIO_clear_retry_flags(b);
    int r=BIO_read(BIO_next(b),pkt,sizeof pkt);
    if (r<0) { BIO_copy_next_retry(b); return r; }
    if (r<=OUTER || r>WIRE) goto reject;
    unsigned long long len=0;
    int app=env.keyed && !crypto_aead_xchacha20poly1305_ietf_decrypt(clear,&len,NULL,pkt+24,
        (unsigned long long)(r-24),ad,sizeof ad-1,pkt,env.session_rx);
    if (!app && crypto_aead_xchacha20poly1305_ietf_decrypt(clear,&len,NULL,pkt+24,
        (unsigned long long)(r-24),ad,sizeof ad-1,pkt,env.initial_rx)!=0) goto reject;
    if (len<7) goto reject;
    uint32_t stamp;
    memcpy(&stamp,clear,4);
    int64_t age=(int64_t)time(NULL)-(int64_t)ntohl(stamp);
    int n=clear[4]*256+clear[5];
    if (age < -WINDOW || age>WINDOW || n<=0 || n>max || n>MAX_RAW ||
        len<(unsigned int)(6+n)) goto reject;
    if (record_class(clear+6,n)!=app) goto reject;
    if (!app && clear[6]==22 &&
        !new_handshake_packet(pkt)) goto reject;
    memcpy(out,clear+6,(size_t)n);
    return n;
reject:
    BIO_set_retry_read(b);
    errno=EAGAIN;
    return -1;
}
static long wrap_ctrl(BIO *b,int cmd,long num,void *ptr) {
    BIO *d=BIO_next(b);
    return d ? BIO_ctrl(d,cmd,num,ptr) : 0;
}
static int wrap_create(BIO *b) { BIO_set_init(b,1); return 1; }
static void setup_envelope(int server) {
    unsigned char master[32];
    struct stat st;
    if (sodium_init()<0) die("libsodium init");
    int fd=credential_fd("pair.key",1);
    if (fd<0 || fstat(fd,&st)<0 || !S_ISREG(st.st_mode) || st.st_size!=32 ||
        (st.st_mode&077) || read(fd,master,sizeof master)!=sizeof master)
        die("pair.key must be a private file containing 32 random bytes");
    close(fd);
    if (crypto_kdf_derive_from_key(env.initial_tx,32,server?2:1,"LQ3-PAIR",master)!=0 ||
        crypto_kdf_derive_from_key(env.initial_rx,32,server?1:2,"LQ3-PAIR",master)!=0)
        die("key derivation");
    OPENSSL_cleanse(master,sizeof master);
    env.credit=384;
    filter=BIO_meth_new(BIO_TYPE_FILTER|BIO_get_new_index(),"LQ3 datagrams");
    if (!filter || !BIO_meth_set_create(filter,wrap_create) ||
        !BIO_meth_set_read(filter,wrap_read) || !BIO_meth_set_write(filter,wrap_write) ||
        !BIO_meth_set_ctrl(filter,wrap_ctrl)) die("BIO setup");
}
static void cleanup_envelope(void) {
    BIO_meth_free(filter);
    OPENSSL_cleanse(&env,sizeof env);
}
__END_LANQIAO_SOURCE_2__
cat > "$dir/keygen.sh" <<'__END_LANQIAO_SOURCE_3__'
#!/bin/sh
set -eu
umask 077
case "$1" in
 server) use=serverAuth;;
 client) use=clientAuth;;
 *) echo 'Usage: sh keygen.sh server|client NEW_DIR' >&2; exit 2;;
esac
dir=$2
mkdir -m 700 "$dir"  # refuse to reuse a directory
printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$dir/req.cnf"
openssl req -config "$dir/req.cnf" -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -x509 -sha256 -nodes -days 365 -subj "/CN=lq-$1" \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext "extendedKeyUsage=$use" -addext 'keyUsage=critical,digitalSignature' \
  -keyout "$dir/key.pem" -out "$dir/me.pem"
rm "$dir/req.cnf"
openssl x509 -in "$dir/me.pem" -noout -fingerprint -sha256 -enddate
echo "Copy only $dir/me.pem to the other end as peer.pem via a trusted channel."
__END_LANQIAO_SOURCE_3__
cat > "$dir/vps/net.sh" <<'__END_LANQIAO_SOURCE_4__'
#!/bin/sh
# Dedicated VPS, Debian/Ubuntu, root. Does not modify unrelated nftables tables.
set -eu
dev=lq0
name=lqudp
state=/run/lqudp.network
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
case "$1" in
down)
    [ -e "$state" ] || exit 0
    if nft list table ip lqudp >/dev/null 2>&1; then nft delete table ip lqudp; fi
    if ip link show "$dev" >/dev/null 2>&1; then ip tuntap del dev "$dev" mode tun; fi
    rm -f "$state"
    exit 0;;
up) ;;
*) echo "usage: net.sh up WAN | down" >&2; exit 2;;
esac
wan=$2
case "$wan" in ''|*[!a-zA-Z0-9_.-]*) echo 'invalid egress interface' >&2; exit 2;; esac
ip link show dev "$wan" >/dev/null
id "$name" >/dev/null
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || { echo 'IPv4 forwarding is off. See README.' >&2; exit 1; }
[ ! -e "$state" ] || { echo "stop first" >&2; exit 1; }
if ip link show dev "$dev" >/dev/null 2>&1 || nft list table ip lqudp >/dev/null 2>&1; then
    echo "lq0 or table lqudp already exists, refusing to overwrite" >&2; exit 1
fi
ip tuntap add dev "$dev" mode tun user "$name"
trap 'ip tuntap del dev lq0 mode tun >/dev/null 2>&1 || true' EXIT
ip addr add 10.77.39.1/30 dev "$dev"
ip link set dev "$dev" mtu 1160 up
nft -f - <<RULES
table ip lqudp {
    chain inbound {
        type filter hook input priority -5; policy accept;
        iifname "lq0" ip saddr 10.77.39.2 ip daddr 10.77.39.1 icmp type echo-request accept
        iifname "lq0" drop
    }
    chain transit {
        type filter hook forward priority -5; policy accept;
        iifname "lq0" ip saddr != 10.77.39.2 drop
        iifname "lq0" oifname != "$wan" drop
        iifname "lq0" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } drop
        oifname "lq0" ct state established,related accept
        oifname "lq0" drop
    }
    chain natout {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "$wan" ip saddr 10.77.39.2 masquerade
    }
}
RULES
touch "$state"
trap - EXIT
__END_LANQIAO_SOURCE_4__
cat > "$dir/vps/lqudp.service" <<'__END_LANQIAO_SOURCE_5__'
[Unit]
Description=LanQiao LQ/3 single-router tunnel
Wants=network-online.target
After=network-online.target nftables.service

[Service]
Type=simple
EnvironmentFile=/etc/lqudp/vps.conf
User=lqudp
Group=lqudp
ExecStartPre=/usr/local/bin/lq verify server /etc/lqudp/keys
ExecStartPre=+/usr/local/libexec/lq-net up $WAN
ExecStart=/usr/local/bin/lq server 0.0.0.0 41178 /etc/lqudp/keys lq0
ExecStopPost=+/usr/local/libexec/lq-net down
Restart=on-failure
RestartSec=6
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
UMask=0077
LimitCORE=0

[Install]
WantedBy=multi-user.target
__END_LANQIAO_SOURCE_5__
cat > "$dir/vps/install.sh" <<'__END_LANQIAO_SOURCE_6__'
#!/usr/bin/env bash
# Fresh LQ/3 VPS installation. No VCS token, remote firewall reset or secret output.
set -Eeuo pipefail
umask 077
src=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
mode=install
client_cert=
case "${1:-}" in
  '') ;;
  --self-test|--status) mode=$1 ;;
  --client-cert) [[ $# == 2 && -s $2 ]] || { echo 'Expected a client X.509 certificate path' >&2; exit 2; }
                 client_cert=$(realpath -- "$2") ;;
  *) echo "Usage: bash vps/install.sh [--self-test | --status | --client-cert FILE]" >&2; exit 2 ;;
esac
[[ $# -le 1 || -n $client_cert ]] || exit 2
fail() { echo "LQ/3: $*" >&2; exit 1; }
log() { printf '\n[LQ/3] %s\n' "$*"; }
base=/etc/lqudp
unit=/etc/systemd/system/lqudp.service
bin=/usr/local/bin/lq
net=/usr/local/libexec/lq-net
forward=/etc/sysctl.d/90-lqudp.conf
mark=$base/installed-by-lq3
archive=$base/export/router.tar
tundir=/dev/net/tun
user=lqudp
port=41178
probe_pid=
stage=
rollback=no
created_user=no
changed_forward=no
created_forward=no
starting=no
cleanup() {
    rc=$?
    trap - EXIT INT TERM HUP
    set +e
    if [[ -n $probe_pid ]]; then
        kill "$probe_pid" 2>/dev/null
        wait "$probe_pid" 2>/dev/null
    fi
    if [[ $rollback == yes ]]; then
        echo 'Install failed. Rolling back files created by this run.' >&2
        if [[ $starting == yes ]]; then
            systemctl disable --now lqudp.service >/dev/null 2>&1
            if systemctl is-active --quiet lqudp.service; then
                echo 'Service is still running. Preserved service files for manual recovery.' >&2
                [[ -z $stage ]] || rm -rf -- "$stage"
                exit 1
            fi
            [[ ! -e /run/lqudp.network ]] || "$net" down
        fi
        if [[ $created_forward == yes ]]; then rm -f -- "$forward"; fi
        if [[ $changed_forward == yes ]]; then sysctl -q -w net.ipv4.ip_forward=0; fi
        rm -f -- "$unit" "$bin" "$net"
        systemctl daemon-reload >/dev/null 2>&1
        # Only the private directories made by this invocation are eligible.
        rm -rf -- "$base/keys" "$base/export"
        rm -f -- "$base/vps.conf" "$mark"
        rmdir "$base" 2>/dev/null || :
        if [[ $created_user == yes ]]; then userdel "$user" || echo 'Check residual service account.' >&2; fi
    fi
    [[ -z $stage ]] || rm -rf -- "$stage"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
runcheck() {
    runuser -u "$user" -- "$bin" verify server "$base/keys" >/dev/null &&
    systemctl is-enabled --quiet lqudp.service &&
    systemctl is-active --quiet lqudp.service &&
    [[ $(sysctl -n net.ipv4.ip_forward) == 1 ]] &&
    ip -o -4 addr show dev lq0 | grep -Fq '10.77.39.1/30' &&
    nft list table ip lqudp >/dev/null || return 1
    local pid sockets
    pid=$(systemctl show -p MainPID --value lqudp.service) || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    sockets=$(ss -H -ulnp "sport = :$port") || return 1
    [[ $sockets == *"pid=$pid,"* ]]
}
report() {
    log "Service active. UDP $port, tunnel 10.77.39.1/30, WAN $(cat "$base/vps.conf")."
    if [[ -f $archive ]]; then
        echo "Private pairing archive: $archive (root only). Transfer over verified SSH and delete the VPS copy after import."
    else
        echo 'No export archive present. Existing endpoint keys have not been changed.'
    fi
    echo "Check cloud and host ingress for UDP $port. The service check cannot verify public reachability."
}
if [[ $mode != --self-test ]]; then
    [[ $EUID == 0 ]] || fail 'Run with sudo or as root.'
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    unset CC CFLAGS LDFLAGS CPPFLAGS MAKEFLAGS SODIUM BASH_ENV OPENSSL_CONF OPENSSL_MODULES LD_PRELOAD LD_LIBRARY_PATH
    [[ -d /run/systemd/system && -c $tundir ]] || fail 'Requires systemd and /dev/net/tun. No installation performed.'
    . /etc/os-release
    case "$ID-$VERSION_ID" in debian-12|debian-13|ubuntu-22.04|ubuntu-24.04) ;;
      *) fail 'Supported VPS images: Debian 12/13, Ubuntu 22.04/24.04.';; esac
    exec 9>/run/lq3-installer.lock
    flock -n 9 || fail 'Installer already running.'
    if [[ -f $mark ]]; then
        [[ -z $client_cert ]] || fail 'Existing pairing preserved. A second client cannot be added with install.'
        runcheck || fail 'Existing install unhealthy. Inspect systemctl status lqudp and journalctl -u lqudp. No overwrite.'
        report; exit 0
    fi
    [[ $mode != --status ]] || fail 'No managed installation.'
    for dest in "$base" "$bin" "$net" "$unit" "$forward" /run/lqudp.network /etc/systemd/system/lqudp.service.d; do
        [[ ! -e $dest && ! -L $dest ]] || fail "Refusing to overwrite $dest"
    done
    if id "$user" >/dev/null 2>&1 || getent group "$user" >/dev/null; then fail 'Existing lqudp account/group.'; fi
    if systemctl cat lqudp.service >/dev/null 2>&1; then fail 'Existing systemd unit.'; fi
    log 'Installing build and runtime packages'
    export DEBIAN_FRONTEND=noninteractive
    umask 022
    apt-get update
    apt-get -y --no-install-recommends install build-essential libssl-dev libsodium-dev openssl iproute2 nftables procps util-linux passwd tar python3
    umask 077
    wan=$(ip -4 route get 1.1.1.1 | awk 'NR==1 {for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}')
    [[ $wan =~ ^[a-zA-Z0-9_.-]+$ && $wan != lo && $wan != lq0 ]] || fail 'Cannot determine IPv4 uplink.'
    ip link show dev "$wan" >/dev/null
    if ip link show dev lq0 >/dev/null 2>&1; then fail 'lq0 already exists.'; fi
    routes=$(ip -4 route show table all)
    printf '%s\n' "$routes" | python3 -c '
import ipaddress,sys
target=ipaddress.ip_network("10.77.39.0/30")
for row in sys.stdin:
    parts=row.split()
    if not parts: continue
    dst=parts[1] if parts[0] in ("local","broadcast","unreachable","blackhole","prohibit","throw") else parts[0]
    try: prefix=ipaddress.ip_network(dst,strict=False)
    except ValueError: continue
    if prefix.prefixlen and target.overlaps(prefix): sys.exit("Existing route overlaps 10.77.39.0/30")
'
    tables=$(nft list tables)
    if grep -Fxq 'table ip lqudp' <<< "$tables"; then fail 'nftables table already exists.'; fi
    sockets=$(ss -H -uan "sport = :$port")
    [[ -z $sockets ]] || fail "UDP $port is busy."
    previous=$(sysctl -n net.ipv4.ip_forward)
    [[ $previous == 0 || $previous == 1 ]] || fail 'Unknown forwarding state.'
fi

stage=$(mktemp -d)
log 'Building LQ/3 from source'
for f in lq.c credentials.h envelope.h; do cp -- "$src/$f" "$stage/$f"; done
sodium=-lsodium
if [[ $mode == --self-test ]] && [[ $(cc -print-file-name=libsodium.so) == libsodium.so ]]; then
    sodium=-l:libsodium.so.23
fi
cc -std=c11 -Wall -Wextra -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now \
    "$stage/lq.c" -o "$stage/lq" -lssl -lcrypto "$sodium" -ldl -pthread
# Generate independent, disposable credentials for the local loopback proof.
pair() {
    local path=$1 existing=$2
    mkdir -m 700 "$path"
    sh "$src/keygen.sh" server "$path/server" >/dev/null 2>&1
    if [[ -n $existing ]]; then
        mkdir -m 700 "$path/client"
        # Extract exactly the public X.509 object. Never copy trailing private material.
        openssl x509 -in "$existing" -out "$path/server/peer.pem"
    else
        sh "$src/keygen.sh" client "$path/client" >/dev/null 2>&1
        cp "$path/client/me.pem" "$path/server/peer.pem"
    fi
    openssl rand -out "$path/server/pair.key" 32
    cp "$path/server/pair.key" "$path/client/pair.key"
    cp "$path/server/me.pem" "$path/client/peer.pem"
    "$stage/lq" verify server "$path/server" >/dev/null
    if [[ -z $existing ]]; then "$stage/lq" verify client "$path/client" >/dev/null; fi
}
pair "$stage/test" ''
probe_port=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"$stage/lq" echo 127.0.0.1 "$probe_port" "$stage/test/server" >"$stage/probe.log" 2>&1 &
probe_pid=$!
sleep 0.4
kill -0 "$probe_pid"
timeout 27 "$stage/lq" check 127.0.0.1 "$probe_port" "$stage/test/client"
kill "$probe_pid"; wait "$probe_pid"; probe_pid=
pair "$stage/live" "$client_cert"
files=(peer.pem pair.key)
if [[ -z $client_cert ]]; then files+=(me.pem key.pem); fi
tar -cf "$stage/router.tar" -C "$stage/live/client" "${files[@]}"
mkdir "$stage/roundtrip"
tar --no-same-owner -xf "$stage/router.tar" -C "$stage/roundtrip"
if [[ -z $client_cert ]]; then "$stage/lq" verify client "$stage/roundtrip" >/dev/null; fi
if [[ $mode == --self-test ]]; then
    log 'PASS compile, credential generation, mutual authentication, 1252-byte path check and client archive. No system changes.'
    exit 0
fi

log "Setting up dedicated service on $wan and enabling host IPv4 forwarding"
mkdir -m 700 "$base"
rollback=yes
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
created_user=yes
chgrp "$user" "$base"; chmod 750 "$base"
install -d -m 700 -o "$user" -g "$user" "$base/keys"
for f in key.pem me.pem peer.pem pair.key; do
    install -m 600 -o "$user" -g "$user" "$stage/live/server/$f" "$base/keys/$f"
done
install -d -m 700 "$base/export"
install -m 600 "$stage/router.tar" "$archive"
printf 'WAN=%s\n' "$wan" > "$base/vps.conf"
install -D -m 755 "$stage/lq" "$bin"
install -D -m 755 "$src/vps/net.sh" "$net"
install -D -m 644 "$src/vps/lqudp.service" "$unit"
runuser -u "$user" -- "$bin" verify server "$base/keys" >/dev/null
if [[ $previous == 0 ]]; then
    created_forward=yes
    printf 'net.ipv4.ip_forward=1\n' > "$forward"
    changed_forward=yes
    sysctl -q -w net.ipv4.ip_forward=1
fi
systemctl daemon-reload
starting=yes
systemctl enable --now lqudp.service
ok=no
for attempt in {1..10}; do
    sleep 1
    if runcheck; then ok=yes; break; fi
done
[[ $ok == yes ]] || fail 'Post-install health check failed. See journalctl -u lqudp.'
printf 'version=3\nprevious_forward=%s\n' "$previous" > "$mark"
rollback=no
report
__END_LANQIAO_SOURCE_6__
bash "$dir/vps/install.sh" "$@"
