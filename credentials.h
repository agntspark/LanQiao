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
