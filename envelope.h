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
