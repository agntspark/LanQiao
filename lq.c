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
