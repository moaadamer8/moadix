/*
 * moadix-signer: countersigns MOADIX ledger lines with a P-256 key only it can read
 * (docs/DESIGN-0.11-safety.md item 4, decision D7).
 *
 * Why: a ledger line's HMAC can be checked only with the Keychain key of the Mac that wrote it. If that Mac (or its
 * login keychain) is lost, the ledger restored from a backup could not be verified at all. A countersignature can be
 * verified anywhere, with the public key alone (/usr/bin/openssl, or `verify` below).
 *
 * Keychain item (generic password, account "operator"):
 *   moadix-ledger-sig   the P-256 private key, SecKeyCopyExternalRepresentation form (04 || X || Y || K)
 * created by `init` with the checker's self-only ACL: only this binary's cdhash can read it.
 *
 * Same threat model as the checker (checker/moadix-checker.c): READ is enforced by the Keychain, WRITE and DELETE are
 * not. So the public key is pinned: MOADIX_SIGPUB in the root-owned managed-settings file is the first 32 hex digits
 * of sha256(SubjectPublicKeyInfo DER). A swapped key fails the pin, and the signer refuses (fail closed). A refusal
 * never blocks recording: the gate records the line and shows it as not yet countersigned.
 *
 * Nothing is signed that the ledger does not already prove: `countersign` asks the checker beside this binary
 * (`moadix-checker verify`) about every line's HMAC first and signs only lines the checker made. Running the signer
 * therefore gives nobody a signature over a line of their own.
 *
 *   init                 create the key (refused if one exists); print "OK pin=<32 hex>" and the public key (PEM)
 *   pubkey               print the public key (PEM), after the pin check
 *   countersign          stdin: lines "<body hex> <hmac hex>"; stdout per line: "ok <base64 DER signature>" or "bad".
 *                        The signed message is "moadix-ledger-sig-v1 <sha256 hex of the body>".
 *   verify --pub <pem>   stdin: lines "<sha256 hex> <base64 signature>"; stdout per line: ok or bad. No secret used.
 *
 * Build flags as the checker's: MOADIX_KEYCHAIN, MOADIX_PINFILE, MOADIX_TEST (no root-ownership check on the pin
 * file). Nothing at run time changes which keychain, pin file or checker is used.
 *
 * Finding F8: the hook refuses agent commands that NAME this program, but a name is built at run time as easily
 * (a variable, a string join, a script, a symlink, a copy, a glob). So `init` and `countersign` refuse to run inside
 * a sandbox: the agent's commands always are (Claude Code's Seatbelt profile; allowUnsandboxedCommands false), and
 * the gate's hooks and the installer never are. The check is on the process, not on how it was named.
 */
#include <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <ctype.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <libgen.h>
#include <readpassphrase.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#define SVC_SIG "moadix-ledger-sig"
#define ACCT "operator"
#define MAGIC "moadix-ledger-sig-v1 "
#ifndef MOADIX_PINFILE
#define MOADIX_PINFILE "/Library/Application Support/ClaudeCode/managed-settings.json"
#endif

extern char **environ;
static SecKeychainRef g_kc;

/* libsystem_sandbox: nonzero when the process runs under any Seatbelt profile (F8). */
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
static int sandboxed(void) { return sandbox_check(getpid(), NULL, 0) != 0; }

static void die(int rc, const char *msg) { printf("ERR %s\n", msg); exit(rc); }

static void hex(const unsigned char *b, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
    out[2 * n] = 0;
}

static int unhex(const char *s, size_t l, unsigned char *out, size_t max, size_t *n) {
    if (l % 2 || l / 2 > max) return 0;
    for (size_t i = 0; i < l / 2; i++) {
        unsigned int v;
        if (!isxdigit((unsigned char)s[2 * i]) || !isxdigit((unsigned char)s[2 * i + 1])) return 0;
        sscanf(s + 2 * i, "%2x", &v); out[i] = (unsigned char)v;
    }
    *n = l / 2; return 1;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void b64enc(const unsigned char *in, size_t n, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned int v = (unsigned int)in[i] << 16 | (i + 1 < n ? (unsigned int)in[i + 1] << 8 : 0) |
                         (i + 2 < n ? in[i + 2] : 0);
        out[o++] = B64[(v >> 18) & 63]; out[o++] = B64[(v >> 12) & 63];
        out[o++] = i + 1 < n ? B64[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? B64[v & 63] : '=';
    }
    out[o] = 0;
}

static int b64dec(const char *s, unsigned char *out, size_t max, size_t *n) {
    unsigned int v = 0; int bits = 0; size_t o = 0;
    for (; *s && *s != '='; s++) {
        const char *p = strchr(B64, *s);
        if (!p || !*s) { if (isspace((unsigned char)*s)) continue; return 0; }
        v = (v << 6) | (unsigned int)(p - B64); bits += 6;
        if (bits >= 8) { if (o >= max) return 0; out[o++] = (unsigned char)(v >> (bits - 8)); bits -= 8; }
    }
    *n = o; return 1;
}

static void open_kc(void) {
#ifdef MOADIX_KEYCHAIN
    if (SecKeychainOpen(MOADIX_KEYCHAIN, &g_kc) != errSecSuccess) die(10, "keychain-open");
#else
    if (SecKeychainCopyDefault(&g_kc) != errSecSuccess) die(10, "keychain-open");
#endif
}

/* The checker's ACL: decrypt (and, for intent, encrypt/delete) name only this binary. */
static OSStatus kc_create(const char *svc, const char *acct, const void *data, UInt32 len) {
    SecTrustedApplicationRef self = NULL;
    OSStatus s = SecTrustedApplicationCreateFromPath(NULL, &self);
    if (s) return s;
    CFArrayRef apps = CFArrayCreate(NULL, (const void **)&self, 1, &kCFTypeArrayCallBacks);
    CFStringRef label = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
    SecAccessRef access = NULL;
    s = SecAccessCreate(label, apps, &access);
    if (!s) {
        CFArrayRef acls = NULL;
        s = SecAccessCopyACLList(access, &acls);
        for (CFIndex i = 0; !s && acls && i < CFArrayGetCount(acls); i++) {
            SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
            CFArrayRef auths = SecACLCopyAuthorizations(acl);
            int enc = auths && CFArrayContainsValue(auths, CFRangeMake(0, CFArrayGetCount(auths)), kSecACLAuthorizationEncrypt);
            if (auths) CFRelease(auths);
            if (!enc) continue;
            const void *want[] = {kSecACLAuthorizationEncrypt, kSecACLAuthorizationDelete};
            CFArrayRef na = CFArrayCreate(NULL, want, 2, &kCFTypeArrayCallBacks);
            s = SecACLUpdateAuthorizations(acl, na);
            CFRelease(na);
            if (!s) s = SecACLSetContents(acl, apps, label, kSecKeychainPromptRequirePassphase);
        }
        if (acls) CFRelease(acls);
    }
    if (!s) {
        SecKeychainAttribute attrs[] = {
            {kSecServiceItemAttr, (UInt32)strlen(svc), (void *)svc},
            {kSecAccountItemAttr, (UInt32)strlen(acct), (void *)acct},
            {kSecLabelItemAttr, (UInt32)strlen(svc), (void *)svc},
        };
        SecKeychainAttributeList list = {3, attrs};
        s = SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass, &list, len, data, g_kc, access, NULL);
    }
    if (access) CFRelease(access);
    CFRelease(label); CFRelease(apps); CFRelease(self);
    return s;
}

static OSStatus kc_get(const char *svc, const char *acct, unsigned char *out, size_t max, size_t *outlen) {
    void *data = NULL; UInt32 len = 0;
    OSStatus s = SecKeychainFindGenericPassword(g_kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, &len, &data, NULL);
    if (s == errSecSuccess) {
        if (len > max) { memset(data, 0, len); SecKeychainItemFreeContent(NULL, data); return errSecDecode; }
        memcpy(out, data, len); *outlen = len;
        memset(data, 0, len); SecKeychainItemFreeContent(NULL, data);
    }
    return s;
}

/* 0.11 (F11): the stack's secret (the dotenvx private key), held in an item only this program reads.
 * `security add-generic-password` makes an item whose access list trusts /usr/bin/security, so any process that runs
 * /usr/bin/security (or a copy of it) reads it without a prompt. Items made here trust only this program's code
 * signature, like the signing key; secret-get and secret-put refuse inside a sandbox, so the agent's commands cannot
 * use them however they name this program. Services are limited to moadix-stack* and moadix-github-readonly (the
 * gate's read-only GitHub token, made the same way before 0.11), so the signing key is never served. */
static int secret_names_ok(const char *svc, const char *acct) {
    size_t ls = strlen(svc), la = strlen(acct);
    if ((strncmp(svc, "moadix-stack", 12) && strcmp(svc, "moadix-github-readonly")) || ls > 64 || la == 0 || la > 64)
        return 0;
    for (size_t i = 0; i < ls; i++) if (!(islower((unsigned char)svc[i]) || isdigit((unsigned char)svc[i]) || svc[i] == '-')) return 0;
    for (size_t i = 0; i < la; i++)
        if (!(isalnum((unsigned char)acct[i]) || acct[i] == '-' || acct[i] == '_' || acct[i] == '.')) return 0;
    return 1;
}

static int cmd_secret_get(const char *svc, const char *acct, int print) {
    static unsigned char v[8192]; size_t n = 0;
    OSStatus s = kc_get(svc, acct, v, sizeof v - 1, &n);
    if (s == errSecItemNotFound) die(44, "not-found");
    if (s) die(45, "not-readable");  /* an item made by `security`: run managed/stack_secret_migrate.py */
    if (print) { fwrite(v, 1, n, stdout); fputc('\n', stdout); } else printf("OK\n");
    memset(v, 0, sizeof v);
    return 0;
}

static int cmd_secret_put(const char *svc, const char *acct) {
    static char v[8192];
    unsigned char probe[16]; size_t pn = 0;
    OSStatus e = kc_get(svc, acct, probe, sizeof probe, &pn);
    if (e != errSecItemNotFound) die(46, "exists");  /* readable or not, an item is there: never overwritten */
    if (!readpassphrase("value (not shown): ", v, sizeof v, isatty(0) ? RPP_REQUIRE_TTY : RPP_STDIN)) die(2, "no-value");
    size_t n = strlen(v);
    while (n && (v[n - 1] == '\n' || v[n - 1] == '\r')) v[--n] = 0;
    if (!n) die(2, "empty-value");
    OSStatus s = kc_create(svc, acct, v, (UInt32)n);
    memset(v, 0, sizeof v);
    if (s) die(47, "create-failed");
    printf("OK\n");
    return 0;
}

/* "MOADIX_SIGPUB": "<32 hex>" from the root-owned pin file (the checker's rules). */
static int read_pin(char out[33]) {
    const char *path = MOADIX_PINFILE;
#ifndef MOADIX_TEST
    struct stat st; char dir[1024];
    if (stat(path, &st) || st.st_uid != 0 || (st.st_mode & 022)) return 0;
    strncpy(dir, path, sizeof dir - 1); dir[sizeof dir - 1] = 0;
    if (stat(dirname(dir), &st) || st.st_uid != 0 || (st.st_mode & 022)) return 0;
#endif
    FILE *f = fopen(path, "r"); if (!f) return 0;
    static char buf[262144]; size_t n = fread(buf, 1, sizeof buf - 1, f); fclose(f); buf[n] = 0;
    char *p = strstr(buf, "\"MOADIX_SIGPUB\""); if (!p) return 0;
    p = strchr(p + 15, ':'); if (!p) return 0;
    p = strchr(p, '"'); if (!p) return 0; p++;
    for (int i = 0; i < 32; i++) if (!isxdigit((unsigned char)p[i])) return 0;
    if (p[32] != '"') return 0;
    for (int i = 0; i < 32; i++) out[i] = (char)tolower((unsigned char)p[i]);
    out[32] = 0;
    return 1;
}

/* SubjectPublicKeyInfo for an uncompressed P-256 point: this fixed header, then the 65-byte point. */
static const unsigned char SPKI_HDR[26] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
                                           0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
                                           0x07, 0x03, 0x42, 0x00};

static void spki_of(SecKeyRef priv, unsigned char der[91]) {
    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    if (!pub) die(41, "public-key");
    CFDataRef rep = SecKeyCopyExternalRepresentation(pub, NULL);
    CFRelease(pub);
    if (!rep || CFDataGetLength(rep) != 65) die(41, "public-key");
    memcpy(der, SPKI_HDR, 26); memcpy(der + 26, CFDataGetBytePtr(rep), 65);
    CFRelease(rep);
}

static void pin_of(const unsigned char der[91], char out[33]) {
    unsigned char d[32]; char h[65];
    CC_SHA256(der, 91, d); hex(d, 32, h);
    memcpy(out, h, 32); out[32] = 0;
}

static void print_pem(const unsigned char der[91]) {
    char b[200]; b64enc(der, 91, b);
    printf("-----BEGIN PUBLIC KEY-----\n%.64s\n%s\n-----END PUBLIC KEY-----\n", b, b + 64);
}

static SecKeyRef key_from(const unsigned char *rep, size_t n, CFStringRef klass) {
    const void *k[] = {kSecAttrKeyType, kSecAttrKeyClass};
    const void *v[] = {kSecAttrKeyTypeECSECPrimeRandom, klass};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDataRef data = CFDataCreate(NULL, rep, (CFIndex)n);
    SecKeyRef key = SecKeyCreateWithData(data, attrs, NULL);
    CFRelease(data); CFRelease(attrs);
    return key;
}

/* The private key, after the pin check. Fail closed on any doubt. */
static SecKeyRef load_key(unsigned char der[91]) {
    unsigned char rep[128]; size_t n = 0;
    OSStatus s = kc_get(SVC_SIG, ACCT, rep, sizeof rep, &n);
    if (s == errSecItemNotFound) die(13, "signer-key-missing");
    if (s != errSecSuccess || n != 97) die(13, "signer-key-unreadable");
    SecKeyRef key = key_from(rep, n, kSecAttrKeyClassPrivate);
    memset(rep, 0, sizeof rep);
    if (!key) die(13, "signer-key-unreadable");
    spki_of(key, der);
    char want[33], have[33];
    if (!read_pin(want)) die(14, "pin-missing");
    pin_of(der, have);
    if (strcmp(want, have)) die(15, "pin-mismatch");
    return key;
}

static int cmd_init(void) {
    unsigned char rep[128]; size_t n = 0;
    if (kc_get(SVC_SIG, ACCT, rep, sizeof rep, &n) != errSecItemNotFound) die(20, "already-initialised");
    int bits = 256;
    CFNumberRef nb = CFNumberCreate(NULL, kCFNumberIntType, &bits);
    const void *k[] = {kSecAttrKeyType, kSecAttrKeySizeInBits};
    const void *v[] = {kSecAttrKeyTypeECSECPrimeRandom, nb};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SecKeyRef key = SecKeyCreateRandomKey(attrs, NULL);   /* not permanent: only the item below holds it */
    CFRelease(attrs); CFRelease(nb);
    if (!key) die(21, "keygen");
    CFDataRef d = SecKeyCopyExternalRepresentation(key, NULL);
    if (!d || CFDataGetLength(d) != 97) die(21, "keygen");
    if (kc_create(SVC_SIG, ACCT, CFDataGetBytePtr(d), 97)) die(22, "keychain-write");
    CFRelease(d);
    unsigned char der[91]; char pin[33];
    spki_of(key, der); pin_of(der, pin); CFRelease(key);
    printf("OK pin=%s\n", pin);
    print_pem(der);
    return 0;
}

static int cmd_pubkey(void) {
    unsigned char der[91];
    SecKeyRef key = load_key(der);
    CFRelease(key);
    print_pem(der);
    return 0;
}

/* The checker beside this binary: <dir of this executable>/moadix-checker. */
static void checker_path(char out[PATH_MAX]) {
    char self[PATH_MAX], real[PATH_MAX]; uint32_t sz = sizeof self;
    if (_NSGetExecutablePath(self, &sz) || !realpath(self, real)) die(42, "self-path");
    snprintf(out, PATH_MAX, "%s/moadix-checker", dirname(real));
}

static int cmd_countersign(void) {
    size_t cap = 0, cnt = 0; char **lines = NULL; char *ln = NULL; size_t lc = 0; ssize_t r;
    while ((r = getline(&ln, &lc, stdin)) > 0) {
        while (r && (ln[r - 1] == '\n' || ln[r - 1] == '\r')) ln[--r] = 0;
        if (!r) continue;
        if (cnt == cap) { cap = cap ? cap * 2 : 64; lines = realloc(lines, cap * sizeof *lines); }
        lines[cnt++] = strdup(ln);
    }
    free(ln);
    if (!cnt) return 0;
    unsigned char der[91];
    SecKeyRef key = load_key(der);
    /* the checker's verdicts: its stdin is an unlinked temp file, its stdout a pipe (no deadlock on long input) */
    char tmpl[] = "/tmp/moadix-signer.XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) die(43, "tempfile");
    unlink(tmpl);
    for (size_t i = 0; i < cnt; i++) {
        if (write(fd, lines[i], strlen(lines[i])) < 0 || write(fd, "\n", 1) < 0) die(43, "tempfile");
    }
    lseek(fd, 0, SEEK_SET);
    int pp[2]; if (pipe(pp)) die(44, "pipe");
    char chk[PATH_MAX]; checker_path(chk);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, fd, 0);
    posix_spawn_file_actions_adddup2(&fa, pp[1], 1);
    posix_spawn_file_actions_addclose(&fa, pp[0]);
    char *argv[] = {chk, "verify", NULL};
    char *envp[] = {NULL};
    pid_t pid;
    if (posix_spawn(&pid, chk, &fa, NULL, argv, envp)) die(45, "checker-not-run");
    posix_spawn_file_actions_destroy(&fa);
    close(pp[1]); close(fd);
    FILE *cf = fdopen(pp[0], "r");
    char verdict[64]; static char body[35000];
    for (size_t i = 0; i < cnt; i++) {
        int ok = fgets(verdict, sizeof verdict, cf) && !strncmp(verdict, "ok", 2) && (verdict[2] == '\n' || !verdict[2]);
        char *sp = strchr(lines[i], ' '); size_t bn = 0;
        if (!ok || !sp || !unhex(lines[i], (size_t)(sp - lines[i]), (unsigned char *)body, sizeof body, &bn)) {
            puts("bad"); continue;
        }
        unsigned char h[32]; char msg[128];
        CC_SHA256(body, (CC_LONG)bn, h);
        strcpy(msg, MAGIC); hex(h, 32, msg + strlen(MAGIC));
        CFDataRef m = CFDataCreate(NULL, (const UInt8 *)msg, (CFIndex)strlen(msg));
        CFDataRef sig = SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, NULL);
        CFRelease(m);
        if (!sig) { puts("bad"); continue; }
        char b[200]; b64enc(CFDataGetBytePtr(sig), (size_t)CFDataGetLength(sig), b);
        CFRelease(sig);
        printf("ok %s\n", b);
    }
    fclose(cf);
    int st = 0; waitpid(pid, &st, 0);
    CFRelease(key);
    for (size_t i = 0; i < cnt; i++) free(lines[i]);
    free(lines);
    return 0;
}

static int cmd_verify(const char *pemfile) {
    FILE *f = fopen(pemfile, "r"); if (!f) die(50, "pem-unreadable");
    char pem[2048]; size_t n = fread(pem, 1, sizeof pem - 1, f); fclose(f); pem[n] = 0;
    char *a = strstr(pem, "-----BEGIN PUBLIC KEY-----"), *z = strstr(pem, "-----END PUBLIC KEY-----");
    if (!a || !z || z < a) die(50, "pem-unreadable");
    *z = 0; a += 26;
    unsigned char der[200]; size_t dn = 0;
    if (!b64dec(a, der, sizeof der, &dn) || dn != 91 || memcmp(der, SPKI_HDR, 26)) die(50, "not-a-p256-key");
    SecKeyRef pub = key_from(der + 26, 65, kSecAttrKeyClassPublic);
    if (!pub) die(50, "not-a-p256-key");
    char *ln = NULL; size_t lc = 0; ssize_t r;
    while ((r = getline(&ln, &lc, stdin)) > 0) {
        while (r && (ln[r - 1] == '\n' || ln[r - 1] == '\r')) ln[--r] = 0;
        char *sp = strchr(ln, ' ');
        unsigned char sig[256]; size_t sn = 0;
        if (!sp || sp - ln != 64 || !b64dec(sp + 1, sig, sizeof sig, &sn)) { puts("bad"); continue; }
        char msg[128]; strcpy(msg, MAGIC); strncat(msg, ln, 64);
        CFDataRef m = CFDataCreate(NULL, (const UInt8 *)msg, (CFIndex)strlen(msg));
        CFDataRef s = CFDataCreate(NULL, sig, (CFIndex)sn);
        int ok = SecKeyVerifySignature(pub, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, s, NULL);
        CFRelease(m); CFRelease(s);
        puts(ok ? "ok" : "bad");
    }
    free(ln); CFRelease(pub);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2) die(2, "usage: init|pubkey|countersign|verify --pub <pem>|secret-put|secret-get|secret-check <svc> <acct>");
    const char *c = argv[1];
    if (!strcmp(c, "verify")) {
        if (argc != 4 || strcmp(argv[2], "--pub")) die(2, "usage: verify --pub <pem>");
        return cmd_verify(argv[3]);
    }
    int secret = !strcmp(c, "secret-put") || !strcmp(c, "secret-get") || !strcmp(c, "secret-check");
    if ((!strcmp(c, "init") || !strcmp(c, "countersign") || secret) && sandboxed()) die(60, "sandboxed");
    if (secret && (argc != 4 || !secret_names_ok(argv[2], argv[3]))) die(2, "usage: secret-* <moadix-stack...|moadix-github-readonly> <account>");
    SecKeychainSetUserInteractionAllowed(false);
    open_kc();
    if (!strcmp(c, "secret-get")) return cmd_secret_get(argv[2], argv[3], 1);
    if (!strcmp(c, "secret-check")) return cmd_secret_get(argv[2], argv[3], 0);
    if (!strcmp(c, "secret-put")) return cmd_secret_put(argv[2], argv[3]);
    if (!strcmp(c, "init")) return cmd_init();
    if (!strcmp(c, "pubkey")) return cmd_pubkey();
    if (!strcmp(c, "countersign")) return cmd_countersign();
    die(2, "unknown-command");
    return 2;
}
