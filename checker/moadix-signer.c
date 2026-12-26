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
 *   secret-put|secret-check|secret-match <svc> <acct>; secret-get moadix-github-readonly <acct> (a stack secret is
 *                        never printed: 0.11 review, point 7)
 *   stack-run, stack-check   start the stack's adopted command with its key, or check the key decrypts its env files
 *                        (below). Every command that reads a secret or the signing key refuses inside a sandbox.
 *
 * The 0.11 review (2026-12-26): point 1, countersign runs the checker at its fixed, root-owned path whose cdhash the
 * pin file names, never one beside this binary; point 2, one checker process per line, strict line format; point 4,
 * private key bytes are wiped after use; point 7, stack secrets stay inside this program.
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
#include <errno.h>
#include <signal.h>
#include <pwd.h>
#include <dirent.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#define SVC_SIG "moadix-ledger-sig"
#define ACCT "operator"
#define MAGIC "moadix-ledger-sig-v1 "
#ifndef MOADIX_PINFILE
#define MOADIX_PINFILE "/Library/Application Support/ClaudeCode/managed-settings.json"
#endif
/* 0.11 review, point 1: the checker countersign asks is at this fixed path, never beside this binary (a copy, a
 * symlink or a hard link of the signer has the same cdhash, so it would otherwise run a checker of the caller's
 * choosing). The file and every directory above it belong to MOADIX_OWNER_UID (root; a test build names the test
 * user, and its parents may also be root's) and are not group or world writable, and its code signature's cdhash is
 * MOADIX_CHECKER_CDHASH in the pin file. */
#ifndef MOADIX_CHECKER
#define MOADIX_CHECKER "/Library/Application Support/ClaudeCode/moadix/bin/moadix-checker"
#endif
#ifndef MOADIX_OWNER_UID
#define MOADIX_OWNER_UID 0
#endif
/* Point 7: stack-run runs Docker's own CLI, checked against Docker's signing team, and the gate's pinned node and
 * dotenvx (MOADIX_STACK_NODE, MOADIX_STACK_DOTENVX in the pin file; root-owned like the checker). */
#ifndef MOADIX_DOCKER
#define MOADIX_DOCKER "/Applications/Docker.app/Contents/Resources/bin/docker"
#endif
#define DOCKER_REQ "anchor apple generic and certificate leaf[subject.OU] = \"9BNSXJN65R\""
#ifndef MOADIX_OPSTATE   /* "" = <home>/.config/moadix, the gate's operator state (its Docker settings) */
#define MOADIX_OPSTATE ""
#endif
/* Point 2: the checker reads a line with fgets into 70000 bytes (line, newline, NUL), so a line here is at most
 * 69997 characters: a body of at most 69932 hex digits, a space and 64. A longer one would reach the checker in pieces
 * and give two verdicts. */
#define MAX_BODY_HEX 69932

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
/* advisor review, point 3: every item this program stores carries this comment, readable without the item's value,
 * so an item an earlier build of this program stored (unreadable after the build changed) is told apart from one made
 * by `security add-generic-password`. */
#define MADE_HERE "made by moadix-signer"

/* Did a build of this program store the item? Reads its comment attribute only (no value, so no access check). */
static int kc_made_here(const char *svc, const char *acct) {
    SecKeychainItemRef item = NULL;
    if (SecKeychainFindGenericPassword(g_kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, NULL, NULL, &item) || !item)
        return 0;
    UInt32 tag = kSecCommentItemAttr, fmt = CSSM_DB_ATTRIBUTE_FORMAT_STRING;
    SecKeychainAttributeInfo info = {1, &tag, &fmt};
    SecKeychainAttributeList *al = NULL;
    int here = 0;
    if (!SecKeychainItemCopyAttributesAndData(item, &info, NULL, &al, NULL, NULL) && al) {
        for (UInt32 i = 0; i < al->count; i++)
            if (al->attr[i].tag == kSecCommentItemAttr && al->attr[i].length == strlen(MADE_HERE) &&
                !memcmp(al->attr[i].data, MADE_HERE, strlen(MADE_HERE))) here = 1;
        SecKeychainItemFreeAttributesAndData(al, NULL);
    }
    CFRelease(item);
    return here;
}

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
            {kSecCommentItemAttr, (UInt32)strlen(MADE_HERE), (void *)MADE_HERE},
        };
        SecKeychainAttributeList list = {4, attrs};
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
        if (len > max) { memset_s(data, len, 0, len); SecKeychainItemFreeContent(NULL, data); return errSecDecode; }
        memcpy(out, data, len); *outlen = len;
        memset_s(data, len, 0, len); SecKeychainItemFreeContent(NULL, data);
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

static int is_stack(const char *svc) { return !strncmp(svc, "moadix-stack", 12); }

/* A stack secret's value: into buf (wiped by the caller), or die. */
static size_t secret_value(const char *svc, const char *acct, unsigned char *buf, size_t max) {
    size_t n = 0;
    OSStatus s = kc_get(svc, acct, buf, max, &n);
    if (s == errSecItemNotFound) die(44, "not-found");
    if (s && kc_made_here(svc, acct)) die(51, "not-readable-other-signer");  /* stored by an earlier build: store it again */
    if (s) die(45, "not-readable");  /* an item made by `security`: run managed/secret_migrate.py */
    return n;
}

/* print: secret-get (the read-only GitHub token only: point 7, a stack secret never leaves this program); else
 * secret-check, which says whether it is there and readable, and nothing about its value. */
static int cmd_secret_get(const char *svc, const char *acct, int print) {
    static unsigned char v[8192];
    if (print && is_stack(svc)) die(48, "stack-secret-not-served (the stack is started by stack-run, which never prints it)");
    size_t n = secret_value(svc, acct, v, sizeof v - 1);
    if (print) { fwrite(v, 1, n, stdout); fputc('\n', stdout); } else printf("OK\n");
    memset_s(v, sizeof v, 0, sizeof v);
    return 0;
}

/* secret-match: stdin holds a candidate value; OK when it is the stored one (compared in constant time), else ERR
 * different. The migration's read-back, without printing the value. */
static int cmd_secret_match(const char *svc, const char *acct) {
    static unsigned char v[8192]; static char c[8192];
    size_t n = secret_value(svc, acct, v, sizeof v - 1);
    size_t m = fread(c, 1, sizeof c - 1, stdin);
    while (m && (c[m - 1] == '\n' || c[m - 1] == '\r')) m--;
    unsigned diff = (unsigned)(m ^ n);
    for (size_t i = 0; i < n && i < m; i++) diff |= (unsigned)(v[i] ^ (unsigned char)c[i]);
    memset_s(v, sizeof v, 0, sizeof v); memset_s(c, sizeof c, 0, sizeof c);
    if (diff) die(49, "different");
    printf("OK\n");
    return 0;
}

static int cmd_secret_put(const char *svc, const char *acct) {
    static char v[8192];
    unsigned char probe[16]; size_t pn = 0;
    OSStatus e = kc_get(svc, acct, probe, sizeof probe, &pn);
    memset_s(probe, sizeof probe, 0, sizeof probe);
    if (e != errSecItemNotFound) die(46, "exists");  /* readable or not, an item is there: never overwritten */
    if (!readpassphrase("value (not shown): ", v, sizeof v, isatty(0) ? RPP_REQUIRE_TTY : RPP_STDIN)) die(2, "no-value");
    size_t n = strlen(v);
    while (n && (v[n - 1] == '\n' || v[n - 1] == '\r')) v[--n] = 0;
    if (!n) die(2, "empty-value");
    OSStatus s = kc_create(svc, acct, v, (UInt32)n);
    memset_s(v, sizeof v, 0, sizeof v);
    if (s) die(47, "create-failed");
    printf("OK\n");
    return 0;
}

/* "<key>": "<value>" from the root-owned pin file (the checker's rules). No escapes: a value with a backslash, or
 * longer than max - 1, is refused. */
static int policy_str(const char *key, char *out, size_t max) {
    const char *path = MOADIX_PINFILE;
#ifndef MOADIX_TEST
    struct stat st; char dir[1024];
    if (stat(path, &st) || st.st_uid != 0 || (st.st_mode & 022)) return 0;
    strncpy(dir, path, sizeof dir - 1); dir[sizeof dir - 1] = 0;
    if (stat(dirname(dir), &st) || st.st_uid != 0 || (st.st_mode & 022)) return 0;
#endif
    FILE *f = fopen(path, "r"); if (!f) return 0;
    static char buf[262144]; size_t n = fread(buf, 1, sizeof buf - 1, f); fclose(f); buf[n] = 0;
    char pat[96]; snprintf(pat, sizeof pat, "\"%s\"", key);
    char *p = strstr(buf, pat); if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p++ != ':') return 0;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p++ != '"') return 0;
    size_t i = 0;
    for (; p[i] && p[i] != '"'; i++) {
        if (p[i] == '\\' || i + 1 >= max) return 0;
        out[i] = p[i];
    }
    if (p[i] != '"') return 0;
    out[i] = 0;
    return 1;
}

/* "MOADIX_SIGPUB": "<32 hex>". */
static int read_pin(char out[33]) {
    char v[64];
    if (!policy_str("MOADIX_SIGPUB", v, sizeof v) || strlen(v) != 32) return 0;
    for (int i = 0; i < 32; i++) {
        if (!isxdigit((unsigned char)v[i])) return 0;
        out[i] = (char)tolower((unsigned char)v[i]);
    }
    out[32] = 0;
    return 1;
}

/* Point 1: owned by MOADIX_OWNER_UID (a parent directory may also be root's) and not group or world writable. */
static int owned_ok(const struct stat *st, int leaf) {
    if (!(st->st_uid == (uid_t)MOADIX_OWNER_UID || (!leaf && st->st_uid == 0))) return 0;
    return !(st->st_mode & 022);
}

/* The real path of a regular file that, with every directory above it, passes owned_ok; else 0. */
static int trusted_file(const char *path, char real[PATH_MAX]) {
    struct stat st;
    if (!realpath(path, real) || lstat(real, &st) || !S_ISREG(st.st_mode) || !owned_ok(&st, 1)) return 0;
    char d[PATH_MAX];
    strlcpy(d, real, sizeof d);
    for (;;) {
        char *slash = strrchr(d, '/');
        if (!slash) return 0;
        if (slash == d) d[1] = 0; else *slash = 0;
        if (lstat(d, &st) || !S_ISDIR(st.st_mode) || !owned_ok(&st, 0)) return 0;
        if (!strcmp(d, "/")) return 1;
    }
}

/* A file's code: valid signature (strict), and, when req is given, that requirement too. cdhash: its 40 hex. */
static int code_check(const char *path, const char *req, char cdhash[41]) {
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, (CFIndex)strlen(path), false);
    SecStaticCodeRef code = NULL; SecRequirementRef r = NULL; int ok = 0;
    if (url && !SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code)) {
        CFStringRef rs = req ? CFStringCreateWithCString(NULL, req, kCFStringEncodingUTF8) : NULL;
        if (!rs || !SecRequirementCreateWithString(rs, kSecCSDefaultFlags, &r)) {
            if (!SecStaticCodeCheckValidity(code, kSecCSStrictValidate, r)) {
                ok = 1;
                if (cdhash) {
                    CFDictionaryRef info = NULL; ok = 0;
                    if (!SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) && info) {
                        CFDataRef u = CFDictionaryGetValue(info, kSecCodeInfoUnique);
                        if (u && CFDataGetLength(u) == 20) { hex(CFDataGetBytePtr(u), 20, cdhash); ok = 1; }
                        CFRelease(info);
                    }
                }
            }
        }
        if (rs) CFRelease(rs);
    }
    if (r) CFRelease(r);
    if (code) CFRelease(code);
    if (url) CFRelease(url);
    return ok;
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
    /* point 4: the copy CFDataCreate made holds the private bytes; wipe it before it is freed */
    memset_s((void *)CFDataGetBytePtr(data), n, 0, n);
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
    memset_s(rep, sizeof rep, 0, sizeof rep);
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
    OSStatus e = kc_get(SVC_SIG, ACCT, rep, sizeof rep, &n);
    memset_s(rep, sizeof rep, 0, sizeof rep);
    if (e != errSecItemNotFound) die(20, "already-initialised");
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
    OSStatus w = kc_create(SVC_SIG, ACCT, CFDataGetBytePtr(d), 97);
    /* point 4: the external representation (04 || X || Y || K) holds the private scalar; wipe it, failure or not */
    memset_s((void *)CFDataGetBytePtr(d), 97, 0, 97);
    CFRelease(d);
    if (w) die(22, "keychain-write");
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

/* Point 1: the checker at its fixed path, trusted by owner, mode and pinned cdhash; else die (fail closed). */
static void checker_path(char out[PATH_MAX]) {
    char want[64], have[41];
    if (!trusted_file(MOADIX_CHECKER, out)) die(42, "checker-not-trusted (owner, mode or path)");
    if (!policy_str("MOADIX_CHECKER_CDHASH", want, sizeof want) || strlen(want) != 40) die(42, "checker-pin-missing");
    for (char *c = want; *c; c++) *c = (char)tolower((unsigned char)*c);
    if (!code_check(out, NULL, have) || strcmp(want, have)) die(42, "checker-pin-mismatch");
}

/* Point 2: "<body hex> <hmac hex>", lower-case hex, an even body of at most MAX_BODY_HEX digits, nothing else. */
static int line_ok(const char *ln, size_t n) {
    const char *sp = memchr(ln, ' ', n);
    if (!sp) return 0;
    size_t bh = (size_t)(sp - ln);
    if (bh == 0 || bh % 2 || bh > MAX_BODY_HEX || n != bh + 65) return 0;
    for (size_t i = 0; i < n; i++) {
        if (i == bh) continue;
        char c = ln[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int write_all(int fd, const char *b, size_t n) {
    size_t o = 0;
    while (o < n) {
        ssize_t w = write(fd, b + o, n - o);
        if (w < 0) { if (errno == EINTR) continue; return 0; }
        o += (size_t)w;
    }
    return 1;
}

/* One checker process for one line: ok only for exactly one verdict "ok\n" and exit 0. One line can therefore never
 * move another line's verdict. */
static int checker_says_ok(const char *chk, const char *ln, size_t n) {
    int in[2], out[2];
    if (pipe(in)) return 0;
    if (pipe(out)) { close(in[0]); close(in[1]); return 0; }
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_addclose(&fa, in[1]);
    posix_spawn_file_actions_addclose(&fa, out[0]);
    char *argv[] = {(char *)chk, "verify", NULL};
    char *envp[] = {NULL};
    pid_t pid;
    int sp = posix_spawn(&pid, chk, &fa, NULL, argv, envp);
    posix_spawn_file_actions_destroy(&fa);
    close(in[0]); close(out[1]);
    if (sp) { close(in[1]); close(out[0]); return 0; }
    int wrote = write_all(in[1], ln, n) && write_all(in[1], "\n", 1);  /* short writes: write_all loops */
    close(in[1]);
    char buf[8]; size_t got = 0; int extra = 0;
    for (;;) {
        char tmp[256];
        ssize_t r = read(out[0], tmp, sizeof tmp);
        if (r < 0) { if (errno == EINTR) continue; extra = 1; break; }
        if (r == 0) break;
        for (ssize_t i = 0; i < r; i++) { if (got < sizeof buf) buf[got] = tmp[i]; got++; }
    }
    close(out[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) { if (errno != EINTR) return 0; }
    return wrote && !extra && got == 3 && !memcmp(buf, "ok\n", 3) && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int cmd_countersign(void) {
    signal(SIGPIPE, SIG_IGN);  /* a checker that dies early: the write fails, the line is bad */
    char chk[PATH_MAX]; checker_path(chk);
    unsigned char der[91]; SecKeyRef key = NULL;
    static unsigned char body[MAX_BODY_HEX / 2];
    char *ln = NULL; size_t lc = 0; ssize_t r;
    /* exactly one output line per input line, in order: the gate pairs them by position */
    while ((r = getline(&ln, &lc, stdin)) > 0) {
        size_t n = (size_t)r;
        if (ln[n - 1] == '\n') n--;  /* one newline ends a line; nothing else is stripped */
        size_t bn = 0;
        if (!line_ok(ln, n) || !checker_says_ok(chk, ln, n) ||
            !unhex(ln, n - 65, body, sizeof body, &bn)) { puts("bad"); continue; }
        if (!key) key = load_key(der);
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
    free(ln);
    if (key) CFRelease(key);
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

/* ---------------------------------------------------------------- point 7: the stack, started here
 * The stack's key (a dotenvx private key) never leaves this program: stack-run starts the adopted command itself,
 * with the key in that one child's environment, and withholds output that holds it. What it runs is fixed:
 *   <MOADIX_STACK_NODE> <MOADIX_STACK_DOTENVX> run (-f F)+ [--no-native] [-q|--quiet] -- <docker> compose
 *       (-p P | -f F | --profile X)* up|stop|start|restart|ps|down ... | exec -T ... | run --rm ...
 * node and dotenvx root-owned (the gate's pinned tools), docker and its Compose plugin Docker-signed or root-owned,
 * the environment built here (PATH, HOME, the gate's own DOCKER_CONFIG, the key; nothing inherited), never inside a
 * sandbox. `down -v` only for a drill's scratch project (<project>-drill). What remains for a caller outside the
 * sandbox (the operator's shell, the gate): it can run these shapes, and a Compose file it writes can pass the key
 * to a container; docs/release-0.11-report.md, "Point 7". */
static const char *META_CH = "$`;|&<>\n\\*?";

static int arg_clean(const char *a) { return a[0] && !strpbrk(a, META_CH) && strlen(a) < 1024; }

static int rel_file(const char *f) {
    if (!arg_clean(f) || f[0] == '/' || f[0] == '-') return 0;
    for (const char *p = f; *p;) {
        const char *e = strchr(p, '/');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == 0 || (l == 2 && p[0] == '.' && p[1] == '.')) return 0;
        p += l;
        if (*p == '/') p++;
    }
    return 1;
}

static int project_ok(const char *p) {
    size_t n = strlen(p);
    if (n < 1 || n > 63 || !(islower((unsigned char)p[0]) || isdigit((unsigned char)p[0]))) return 0;
    for (size_t i = 0; i < n; i++)
        if (!(islower((unsigned char)p[i]) || isdigit((unsigned char)p[i]) || p[i] == '-' || p[i] == '_')) return 0;
    if (!strcmp(p, "moadix") || !strncmp(p, "moadix-", 7) || !strncmp(p, "moadix_", 7)) return 0;
    if (n >= 5 && (!strcmp(p + n - 5, "-test") || !strcmp(p + n - 5, "_test"))) return 0;
    return 1;
}

static int env_name_ok(const char *e) {
    if (strncmp(e, "DOTENV_PRIVATE_KEY", 18)) return 0;
    if (!e[18]) return 1;
    if (e[18] != '_' || !e[19] || strlen(e) > 64) return 0;
    for (const char *p = e + 19; *p; p++) if (!(isupper((unsigned char)*p) || isdigit((unsigned char)*p) || *p == '_')) return 0;
    return 1;
}

static int ends_with(const char *s, const char *t) { size_t a = strlen(s), b = strlen(t); return a >= b && !strcmp(s + a - b, t); }

static int opt_value(int n, char **a, int *i, const char *shortn, const char *longn, const char **val) {
    const char *x = a[*i]; size_t ls = shortn ? strlen(shortn) : 0, ll = strlen(longn);
    if ((shortn && !strcmp(x, shortn)) || !strcmp(x, longn)) {
        if (*i + 1 >= n) die(61, "shape: an option needs a value");
        *val = a[++*i]; return 1;
    }
    if (shortn && !strncmp(x, shortn, ls) && x[ls] == '=') { *val = x + ls + 1; return 1; }
    if (!strncmp(x, longn, ll) && x[ll] == '=') { *val = x + ll + 1; return 1; }
    return 0;
}

/* The command shape; die on anything else. *dash: the index of the "--" after dotenvx's options. */
static void stack_shape(int n, char **a, int *dash) {
    if (n < 2 || strcmp(a[0], "dotenvx") || strcmp(a[1], "run")) die(61, "shape: dotenvx run ... -- docker compose ...");
    int i = 2, files = 0; const char *v;
    for (; i < n && strcmp(a[i], "--"); i++) {
        if (opt_value(n, a, &i, "-f", "--env-file", &v)) { if (!rel_file(v)) die(61, "shape: an env file outside the product"); files++; }
        else if (!strcmp(a[i], "--no-native") || !strcmp(a[i], "-q") || !strcmp(a[i], "--quiet")) {}
        else die(61, "shape: a dotenvx option other than -f, --no-native, --quiet");
    }
    if (i >= n || !files) die(61, "shape: dotenvx run needs -f and --");
    *dash = i++;
    if (n - i < 2 || strcmp(a[i], "docker") || strcmp(a[i + 1], "compose")) die(61, "shape: after -- only docker compose");
    const char *proj = NULL;
    for (i += 2; i < n && a[i][0] == '-'; i++) {
        if (opt_value(n, a, &i, "-p", "--project-name", &v)) { if (!project_ok(v)) die(61, "shape: a project name the stack cannot use"); proj = v; }
        else if (opt_value(n, a, &i, "-f", "--file", &v)) { if (!rel_file(v)) die(61, "shape: a Compose file outside the product"); }
        else if (opt_value(n, a, &i, NULL, "--profile", &v)) { if (!arg_clean(v)) die(61, "shape: a bad profile"); }
        else die(61, "shape: a Compose option other than -p, -f, --profile");
    }
    if (i >= n) die(61, "shape: no Compose subcommand");
    if (!proj) die(61, "shape: no project (-p)");
    const char *sub = a[i++];
    for (int k = i; k < n; k++) if (!arg_clean(a[k])) die(61, "shape: shell syntax in an argument");
    if (!strcmp(sub, "up") || !strcmp(sub, "stop") || !strcmp(sub, "start") || !strcmp(sub, "restart") || !strcmp(sub, "ps")) return;
    if (!strcmp(sub, "down")) {
        for (int k = i; k < n; k++) {
            const char *x = a[k];
            int vol = !strcmp(x, "--volumes") || !strncmp(x, "--volumes=", 10) ||
                      (x[0] == '-' && x[1] != '-' && strchr(x + 1, 'v'));
            if (vol && !ends_with(proj, "-drill")) die(61, "shape: down -v outside a drill's scratch project");
        }
        return;
    }
    if (!strcmp(sub, "exec") || !strcmp(sub, "run")) {
        int ex = !strcmp(sub, "exec"), need = 0, k = i;
        for (; k < n && a[k][0] == '-'; k++) {
            const char *x = a[k];
            if (!strcmp(x, "-T") || !strcmp(x, "--no-TTY")) { if (ex) need = 1; }
            else if (!ex && !strcmp(x, "--rm")) need = 1;
            else if (!ex && !strcmp(x, "--no-deps")) {}
            else die(61, "shape: an exec or run option not allowed");
        }
        if (!need) die(61, ex ? "shape: compose exec needs -T" : "shape: compose run needs --rm");
        if (n - k < 2) die(61, "shape: exec or run names a service and a command");
        return;
    }
    die(61, "shape: a Compose subcommand the stack does not use");
}

/* Docker-signed, or root-owned like the gate's tools (owned_ok). */
static int docker_trusted(const char *path, char real[PATH_MAX]) {
    if (!realpath(path, real)) return 0;
    char tmp[PATH_MAX];
    return code_check(real, DOCKER_REQ, NULL) || trusted_file(real, tmp);
}

static void stack_tools(char node[PATH_MAX], char js[PATH_MAX], char docker[PATH_MAX]) {
    char v[PATH_MAX];
    if (!policy_str("MOADIX_STACK_NODE", v, sizeof v) || !trusted_file(v, node)) die(62, "node-not-trusted");
    if (!policy_str("MOADIX_STACK_DOTENVX", v, sizeof v) || !trusted_file(v, js)) die(62, "dotenvx-not-trusted");
    if (docker && !docker_trusted(MOADIX_DOCKER, docker)) die(62, "docker-not-trusted");
}

/* The gate's own Docker settings: private, an empty config, one trusted Compose plugin and nothing else. */
static void docker_cfg(char out[PATH_MAX]) {
    char base[PATH_MAX];
    if (MOADIX_OPSTATE[0]) strlcpy(base, MOADIX_OPSTATE, sizeof base);
    else {
        struct passwd *pw = getpwuid(getuid());
        if (!pw) die(63, "no-home");
        snprintf(base, sizeof base, "%s/.config/moadix", pw->pw_dir);
    }
    snprintf(out, PATH_MAX, "%s/docker", base);
    struct stat st; char p[PATH_MAX];
    if (lstat(out, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077)) die(63, "docker-config-not-private");
    snprintf(p, sizeof p, "%s/config.json", out);
    FILE *f = (!lstat(p, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid()) ? fopen(p, "r") : NULL;
    if (!f) die(63, "docker-config-missing");
    char buf[64]; size_t n = fread(buf, 1, sizeof buf - 1, f); fclose(f); buf[n] = 0;
    char *s = buf; while (*s && isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s); while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
    if (strcmp(s, "{}")) die(63, "docker-config-not-empty");
    snprintf(p, sizeof p, "%s/cli-plugins", out);
    DIR *d = opendir(p);
    if (!d) die(63, "no-compose-plugin");
    struct dirent *de; int seen = 0;
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char l[PATH_MAX], real[PATH_MAX];
        snprintf(l, sizeof l, "%s/%s", p, de->d_name);
        if (strcmp(de->d_name, "docker-compose") || !docker_trusted(l, real)) { closedir(d); die(63, "compose-plugin-not-trusted"); }
        seen = 1;
    }
    closedir(d);
    if (!seen) die(63, "no-compose-plugin");
}

/* ---------------------------------------------------------------- advisor review, point 1: the env files
 * dotenvx runs `$(...)` found in a value (plain, or encrypted and double-quoted: decrypted, then substituted) with the
 * key in its environment, and expands `$VAR`. Every env file is therefore read HERE, before the key is read, checked
 * against a strict grammar, and copied into a private folder of this run; dotenvx is given only the copy, so the
 * bytes it reads are the bytes that were checked. The grammar, one line at a time, printable ASCII only:
 *   empty | "#" comment (from the first column) | NAME=VALUE, NAME [A-Za-z_][A-Za-z0-9_]* and unique in the file
 *   VALUE: empty; an encrypted value "encrypted:<base64>" unquoted, '...' or "..." (the copy always writes it
 *   single-quoted, which dotenvx neither expands nor substitutes); or a plain value with no $ ` \ ' " -- unquoted
 *   (no space or #), '...' or "...".
 * Refused: export, spaces around =, multi-line values, tabs, CR, anything else. Also refused: names that would steer
 * docker, Compose, dotenvx, node or the loader when dotenvx passes them to docker (DOCKER_*, COMPOSE_*, BUILDX_*,
 * BUILDKIT_*, DOTENVX_*, DOTENV_* but DOTENV_PUBLIC_KEY*, NODE_*, NPM_*, DYLD_*, LD_*, PATH, HOME, TMPDIR, SHELL, ENV,
 * BASH_ENV, IFS). dotenvx's own extras are switched off in its environment: armor (events to dotenvx's service),
 * the native keychain, 1Password and Bitwarden (op:// and bw values run those programs). */
#define ENV_MAX (1u << 20)
#define ENV_FILES 16
static char ENV_DIR[PATH_MAX];
static char *ENV_COPY[ENV_FILES];
static int ENV_N;

static void opstate_base(char base[PATH_MAX]) {
    if (MOADIX_OPSTATE[0]) { strlcpy(base, MOADIX_OPSTATE, PATH_MAX); return; }
    struct passwd *pw = getpwuid(getuid());
    if (!pw) die(63, "no-home");
    snprintf(base, PATH_MAX, "%s/.config/moadix", pw->pw_dir);
}

static void env_clean(void) {
    for (int i = 0; i < ENV_N; i++) {
        if (!ENV_COPY[i]) continue;
        unlink(ENV_COPY[i]);
        char *d = strrchr(ENV_COPY[i], '/');
        if (d) { *d = 0; rmdir(ENV_COPY[i]); }
        free(ENV_COPY[i]); ENV_COPY[i] = NULL;
    }
    if (ENV_DIR[0]) { rmdir(ENV_DIR); ENV_DIR[0] = 0; }
}

static int private_dir(const char *p) {
    struct stat st;
    return !lstat(p, &st) && S_ISDIR(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077);
}

static void env_dir(void) {
    if (ENV_DIR[0]) return;
    char base[PATH_MAX], d[PATH_MAX];
    opstate_base(base);
    snprintf(d, sizeof d, "%s/stackenv", base);
    if (mkdir(d, 0700) && errno != EEXIST) die(65, "env-copy: no private folder");
    if (!private_dir(d)) die(65, "env-copy: the private folder is not private");
    snprintf(ENV_DIR, sizeof ENV_DIR, "%s/run.XXXXXX", d);
    if (!mkdtemp(ENV_DIR)) { ENV_DIR[0] = 0; die(65, "env-copy: no private folder"); }
    atexit(env_clean);
}

/* Open a product-relative path (rel_file already checked) without following a symlink in any component. */
static int open_rel(const char *rel) {
    char buf[PATH_MAX];
    if (strlcpy(buf, rel, sizeof buf) >= sizeof buf) return -1;
    int dfd = open(".", O_RDONLY | O_DIRECTORY);
    char *p = buf;
    for (;;) {
        char *s = strchr(p, '/');
        if (!s) break;
        *s = 0;
        int nd = dfd < 0 ? -1 : openat(dfd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (dfd >= 0) close(dfd);
        dfd = nd;
        p = s + 1;
    }
    if (dfd < 0) return -1;
    int fd = openat(dfd, p, O_RDONLY | O_NOFOLLOW);
    close(dfd);
    return fd;
}

static int b64_char(int c) { return isalnum(c) || c == '+' || c == '/' || c == '='; }

static int env_name_denied(const char *k) {
    static const char *pre[] = {"DOCKER_", "COMPOSE_", "BUILDX_", "BUILDKIT_", "DOTENVX_", "NODE_", "NPM_", "DYLD_", "LD_", NULL};
    static const char *ex[] = {"PATH", "HOME", "TMPDIR", "SHELL", "ENV", "BASH_ENV", "IFS", NULL};
    char u[132]; size_t n = strlen(k);
    for (size_t i = 0; i <= n; i++) u[i] = (char)toupper((unsigned char)k[i]);
    if (!strncmp(u, "DOTENV_", 7))
        return !(!strcmp(u, "DOTENV_PUBLIC_KEY") || !strncmp(u, "DOTENV_PUBLIC_KEY_", 18));
    for (int i = 0; pre[i]; i++) if (!strncmp(u, pre[i], strlen(pre[i]))) return 1;
    for (int i = 0; ex[i]; i++) if (!strcmp(u, ex[i])) return 1;
    return 0;
}

static void env_bad(const char *file, int line, const char *why) {
    char m[PATH_MAX + 200];
    snprintf(m, sizeof m, "env-file %s line %d: %s", file, line, why);
    die(65, m);
}

/* Check one env file; append its normalised form (NAME=VALUE lines only) to out. */
static size_t env_check(const char *file, const char *b, size_t n, char *out) {
    char names[512][129]; int nn = 0, ln = 0; size_t o = 0;
    for (size_t i = 0; i < n;) {
        size_t e = i; while (e < n && b[e] != '\n') e++;
        const char *l = b + i; size_t len = e - i;
        ln++;
        i = e + 1;
        for (size_t k = 0; k < len; k++)
            if ((unsigned char)l[k] < 0x20 || (unsigned char)l[k] > 0x7e) env_bad(file, ln, "a byte that is not printable ASCII (tab, CR, NUL or non-ASCII)");
        if (!len || l[0] == '#') continue;
        size_t k = 0;
        if (!(isalpha((unsigned char)l[0]) || l[0] == '_')) env_bad(file, ln, "not NAME=VALUE (export, spaces and other forms are refused)");
        while (k < len && (isalnum((unsigned char)l[k]) || l[k] == '_')) k++;
        if (k >= len || l[k] != '=' || k > 128) env_bad(file, ln, "not NAME=VALUE (export, spaces and other forms are refused)");
        char name[129]; memcpy(name, l, k); name[k] = 0;
        if (env_name_denied(name)) env_bad(file, ln, "a name that would steer docker, Compose, dotenvx or the loader");
        for (int j = 0; j < nn; j++) if (!strcmp(names[j], name)) env_bad(file, ln, "a name set twice");
        if (nn >= 512) env_bad(file, ln, "more than 512 names");
        strlcpy(names[nn++], name, sizeof names[0]);
        const char *v = l + k + 1; size_t vn = len - k - 1;
        char q = 0;
        if (vn && (v[0] == '\'' || v[0] == '"')) {
            q = v[0];
            if (vn < 2 || v[vn - 1] != q) env_bad(file, ln, "a quote that does not close on its line (multi-line values are refused)");
            v++; vn -= 2;
        }
        int enc = vn >= 10 && !strncmp(v, "encrypted:", 10);
        for (size_t j = 0; j < vn; j++) {
            char c = v[j];
            if (enc && j >= 10) { if (!b64_char((unsigned char)c)) env_bad(file, ln, "an encrypted value that is not base64"); continue; }
            if (c == '$' || c == '`' || c == '\\' || c == '\'' || c == '"') env_bad(file, ln, "a plain value with $ ` \\ or a quote (dotenvx would expand or run it)");
            if (!q && (c == ' ' || c == '#')) env_bad(file, ln, "an unquoted value with a space or #");
        }
        if (enc && vn == 10) env_bad(file, ln, "an empty encrypted value");
        memcpy(out + o, name, k); o += k; out[o++] = '=';
        if (enc) { out[o++] = '\''; memcpy(out + o, v, vn); o += vn; out[o++] = '\''; }
        else if (q) { out[o++] = q; memcpy(out + o, v, vn); o += vn; out[o++] = q; }
        else { memcpy(out + o, v, vn); o += vn; }
        out[o++] = '\n';
    }
    return o;
}

/* Read, check and copy one env file; returns the copy's absolute path (dotenvx reads only that). The copy keeps the
 * file's name, from which dotenvx derives the key's variable name. */
static const char *env_copy(const char *rel) {
    if (ENV_N >= ENV_FILES) die(61, "shape: more than 16 env files");
    int fd = open_rel(rel);
    if (fd < 0) { char m[PATH_MAX + 64]; snprintf(m, sizeof m, "env-file %s: missing, or a symlink on its path", rel); die(65, m); }
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)ENV_MAX) { close(fd); die(65, "env-file: not a regular file of at most 1 MiB"); }
    size_t n = (size_t)st.st_size, got = 0;
    char *b = malloc(n + 1), *out = malloc(2 * n + 16);  /* quotes added to unquoted encrypted values at most double it */
    if (!b || !out) die(64, "memory");
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        got += (size_t)r;
    }
    char extra;
    if (got != n || read(fd, &extra, 1) != 0) { close(fd); die(65, "env-file: changed while it was read"); }
    close(fd);
    size_t on = env_check(rel, b, n, out);
    env_dir();
    char sub[PATH_MAX], path[PATH_MAX];
    snprintf(sub, sizeof sub, "%s/%d", ENV_DIR, ENV_N);
    if (mkdir(sub, 0700)) die(65, "env-copy: cannot write the copy");
    const char *slash = strrchr(rel, '/');
    snprintf(path, sizeof path, "%s/%s", sub, slash ? slash + 1 : rel);
    ENV_COPY[ENV_N++] = strdup(path);
    int wfd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (wfd < 0 || !write_all(wfd, out, on) || close(wfd)) die(65, "env-copy: cannot write the copy");
    memset_s(b, n + 1, 0, n + 1); free(b);
    memset_s(out, on, 0, on); free(out);
    return ENV_COPY[ENV_N - 1];
}

#define OUT_CAP (8u << 20)

/* Run argv with envp. stdio: stdin and stdout are this process's; else stdin is /dev/null and stdout joins stderr.
 * What it writes to the captured stream(s), up to OUT_CAP, is returned in *buf (the caller wipes and frees it). */
static int run_child(char **argv, char **envp, int stdio, char **buf, size_t *len) {
    int pp[2]; if (pipe(pp)) die(64, "pipe");
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    if (!stdio) {
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
        posix_spawn_file_actions_adddup2(&fa, pp[1], 1);
    }
    posix_spawn_file_actions_adddup2(&fa, pp[1], 2);
    posix_spawn_file_actions_addclose(&fa, pp[0]);
    pid_t pid;
    int sp = posix_spawn(&pid, argv[0], &fa, NULL, argv, envp);
    posix_spawn_file_actions_destroy(&fa);
    close(pp[1]);
    if (sp) { close(pp[0]); die(64, "not-run"); }
    size_t cap = 65536, n = 0; char *b = malloc(cap);
    if (!b) die(64, "memory");
    for (;;) {
        char tmp[16384];
        ssize_t r = read(pp[0], tmp, sizeof tmp);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        size_t take = n + (size_t)r > OUT_CAP ? OUT_CAP - n : (size_t)r;
        if (n + take > cap) {
            size_t nc = cap; while (nc < n + take) nc *= 2;
            char *nb = malloc(nc); if (!nb) die(64, "memory");
            memcpy(nb, b, n); memset_s(b, cap, 0, cap); free(b); b = nb; cap = nc;
        }
        memcpy(b + n, tmp, take); n += take;
        memset_s(tmp, sizeof tmp, 0, sizeof tmp);
    }
    close(pp[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) { if (errno != EINTR) { st = 0; break; } }
    *buf = b; *len = n;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
}

/* Does the text hold the key: raw, hex (either case), base64 (padded or not) or base64url? */
static int holds_key(const char *t, size_t tn, const unsigned char *k, size_t kn) {
    if (!kn) return 0;
    size_t cap = 4 * (kn / 3 + 2) + 2 * kn + 8;
    char *f = malloc(cap); if (!f) return 1;
    int hit = memmem(t, tn, k, kn) != NULL;
    hex(k, kn, f);
    if (!hit && memmem(t, tn, f, 2 * kn)) hit = 1;
    for (size_t i = 0; i < 2 * kn; i++) f[i] = (char)toupper((unsigned char)f[i]);
    if (!hit && memmem(t, tn, f, 2 * kn)) hit = 1;
    b64enc(k, kn, f);
    size_t bl = strlen(f);
    if (!hit && memmem(t, tn, f, bl)) hit = 1;
    while (bl && f[bl - 1] == '=') bl--;
    if (!hit && bl && memmem(t, tn, f, bl)) hit = 1;
    for (size_t i = 0; i < bl; i++) { if (f[i] == '+') f[i] = '-'; else if (f[i] == '/') f[i] = '_'; }
    if (!hit && bl && memmem(t, tn, f, bl)) hit = 1;
    memset_s(f, cap, 0, cap); free(f);
    return hit;
}

static char *env_kv(const char *k, const char *v, size_t vn) {
    size_t kl = strlen(k), n = kl + 1 + vn + 1;
    char *e = malloc(n); if (!e) die(64, "memory");
    memcpy(e, k, kl); e[kl] = '='; memcpy(e + kl + 1, v, vn); e[n - 1] = 0;
    return e;
}

/* stack-run <svc> <acct> <ENV> merge|stdio -- dotenvx run ... -- docker compose ...
 * stdout (merge) or stderr (stdio): the child's output, or "output withheld: it contained a secret". Then on stderr
 * the last line "moadix-signer: ran exit=<n> withheld=<0|1>"; the exit code is the child's. A refusal is "ERR ..." on
 * stdout and no such line. */
static int cmd_stack_run(int argc, char **argv) {
    if (argc < 9 || !is_stack(argv[2]) || !env_name_ok(argv[4]) || (strcmp(argv[5], "merge") && strcmp(argv[5], "stdio")) ||
        strcmp(argv[6], "--"))
        die(2, "usage: stack-run <moadix-stack...> <account> <DOTENV_PRIVATE_KEY...> merge|stdio -- dotenvx run ... -- docker compose ...");
    int stdio = !strcmp(argv[5], "stdio"), n = argc - 7, dash = 0;
    char **a = argv + 7;
    stack_shape(n, a, &dash);
    char node[PATH_MAX], js[PATH_MAX], docker[PATH_MAX], cfg[PATH_MAX];
    stack_tools(node, js, docker);
    docker_cfg(cfg);
    /* advisor point 1: every env file checked and copied before the key is read; dotenvx gets only the copies */
    char **ca = calloc((size_t)n * 2 + 4, sizeof *ca);
    if (!ca) die(64, "memory");
    int m = 0;
    ca[m++] = node; ca[m++] = js; ca[m++] = "run";
    for (int i = 2; i < dash; i++) {
        const char *v;
        if (opt_value(n, a, &i, "-f", "--env-file", &v)) { ca[m++] = "-f"; ca[m++] = (char *)env_copy(v); }
        else ca[m++] = a[i];
    }
    ca[m++] = "--"; ca[m++] = docker;
    for (int i = dash + 2; i < n; i++) ca[m++] = a[i];
    ca[m] = NULL;
    static unsigned char key[8192];
    size_t kn = secret_value(argv[2], argv[3], key, sizeof key - 1);
    struct passwd *pw = getpwuid(getuid());
    if (!pw) die(63, "no-home");
    char *envp[] = {env_kv(argv[4], (const char *)key, kn), env_kv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 29),
                    env_kv("HOME", pw->pw_dir, strlen(pw->pw_dir)), env_kv("DOCKER_CONFIG", cfg, strlen(cfg)),
                    "DOTENVX_NO_ARMOR=true", "DOTENVX_NO_NATIVE=true", "DOTENVX_NO_1PASSWORD=true",
                    "DOTENVX_NO_BITWARDEN=true", NULL};
    char *out = NULL; size_t on = 0;
    int rc = run_child(ca, envp, stdio, &out, &on);
    env_clean();
    size_t el = strlen(envp[0]);
    memset_s(envp[0], el, 0, el);
    int withheld = holds_key(out, on, key, kn);
    memset_s(key, sizeof key, 0, sizeof key);
    FILE *dst = stdio ? stderr : stdout;
    if (withheld) fputs("output withheld: it contained a secret\n", dst); else fwrite(out, 1, on, dst);
    fflush(dst);
    memset_s(out, on, 0, on); free(out);
    for (int i = 0; i < 4; i++) free(envp[i]);  /* the DOTENVX_NO_* entries are literals */
    free(ca);
    fprintf(stderr, "moadix-signer: ran exit=%d withheld=%d\n", rc, withheld);
    return rc;
}

/* stack-check <svc> <acct> <ENV> <env file>...: does the key decrypt every file? dotenvx get runs per file; only its
 * exit code and the number of values still marked "encrypted:" are looked at, and its output is wiped unread.
 * Prints OK, or one "BAD <file> exit=<n> encrypted=<n>" line per failing file (exit 1). */
static int cmd_stack_check(int argc, char **argv) {
    if (argc < 6 || !is_stack(argv[2]) || !env_name_ok(argv[4]))
        die(2, "usage: stack-check <moadix-stack...> <account> <DOTENV_PRIVATE_KEY...> <env file>...");
    for (int i = 5; i < argc; i++) if (!rel_file(argv[i])) die(61, "shape: an env file outside the product");
    char node[PATH_MAX], js[PATH_MAX];
    stack_tools(node, js, NULL);
    if (argc - 5 > ENV_FILES) die(61, "shape: more than 16 env files");
    const char *copy[ENV_FILES];
    for (int i = 5; i < argc; i++) copy[i - 5] = env_copy(argv[i]);  /* advisor point 1: before the key is read */
    static unsigned char key[8192];
    size_t kn = secret_value(argv[2], argv[3], key, sizeof key - 1);
    struct passwd *pw = getpwuid(getuid());
    if (!pw) die(63, "no-home");
    char *envp[] = {env_kv(argv[4], (const char *)key, kn), env_kv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 29),
                    env_kv("HOME", pw->pw_dir, strlen(pw->pw_dir)), "DOTENVX_NO_ARMOR=true", "DOTENVX_NO_NATIVE=true",
                    "DOTENVX_NO_1PASSWORD=true", "DOTENVX_NO_BITWARDEN=true", NULL};
    memset_s(key, sizeof key, 0, sizeof key);
    int bad = 0;
    for (int i = 5; i < argc; i++) {
        char *ca[] = {node, js, "get", "-f", (char *)copy[i - 5], NULL};
        char *out = NULL; size_t on = 0;
        int rc = run_child(ca, envp, 0, &out, &on);
        int enc = 0;
        for (const char *p = out; p && (p = memmem(p, on - (size_t)(p - out), "encrypted:", 10)); p += 10) enc++;
        memset_s(out, on, 0, on); free(out);
        if (rc || enc) { printf("BAD %s exit=%d encrypted=%d\n", argv[i], rc, enc); bad = 1; }
    }
    env_clean();
    size_t el = strlen(envp[0]);
    memset_s(envp[0], el, 0, el);
    for (int i = 0; i < 3; i++) free(envp[i]);  /* the DOTENVX_NO_* entries are literals */
    if (!bad) printf("OK\n");
    return bad;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2) die(2, "usage: init|pubkey|countersign|verify --pub <pem>|secret-put|secret-get|secret-check|secret-match <svc> <acct>|stack-run|stack-check");
    const char *c = argv[1];
    if (!strcmp(c, "verify")) {
        if (argc != 4 || strcmp(argv[2], "--pub")) die(2, "usage: verify --pub <pem>");
        return cmd_verify(argv[3]);
    }
    int secret = !strcmp(c, "secret-put") || !strcmp(c, "secret-get") || !strcmp(c, "secret-check") || !strcmp(c, "secret-match");
    int stack = !strcmp(c, "stack-run") || !strcmp(c, "stack-check");
    if ((!strcmp(c, "init") || !strcmp(c, "countersign") || secret || stack) && sandboxed()) die(60, "sandboxed");
    if (secret && (argc != 4 || !secret_names_ok(argv[2], argv[3]))) die(2, "usage: secret-* <moadix-stack...|moadix-github-readonly> <account>");
    if (stack && (argc < 4 || !secret_names_ok(argv[2], argv[3]))) die(2, "usage: stack-* <moadix-stack...> <account> ...");
    SecKeychainSetUserInteractionAllowed(false);
    open_kc();
    if (!strcmp(c, "secret-get")) return cmd_secret_get(argv[2], argv[3], 1);
    if (!strcmp(c, "secret-check")) return cmd_secret_get(argv[2], argv[3], 0);
    if (!strcmp(c, "secret-match")) return cmd_secret_match(argv[2], argv[3]);
    if (!strcmp(c, "secret-put")) return cmd_secret_put(argv[2], argv[3]);
    if (!strcmp(c, "stack-run")) return cmd_stack_run(argc, argv);
    if (!strcmp(c, "stack-check")) return cmd_stack_check(argc, argv);
    if (!strcmp(c, "init")) return cmd_init();
    if (!strcmp(c, "pubkey")) return cmd_pubkey();
    if (!strcmp(c, "countersign")) return cmd_countersign();
    die(2, "unknown-command");
    return 2;
}
