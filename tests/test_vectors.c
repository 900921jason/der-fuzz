/* Edge-case vectors: x509lite must give the expected verdict; OpenSSL's verdict is reported.
 * Usage: test_vectors DIR   (reads DIR/expected.txt, prints a markdown table) */
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/x509lite.h"

static unsigned char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *b = malloc(n ? (size_t)n : 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) exit(2);
    fclose(f);
    *len = (size_t)n;
    return b;
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s DIR\n", argv[0]); return 2; }
    char path[1024], name[512], expect[16];
    snprintf(path, sizeof path, "%s/expected.txt", argv[1]);
    FILE *list = fopen(path, "r");
    if (!list) { perror(path); return 2; }
    int total = 0, wrong = 0, lenient = 0;
    printf("| vector | x509lite | expected | OpenSSL d2i_X509 | OpenSSL EXFLAG_INVALID | OpenSSL time check |\n"
           "|---|---|---|---|---|---|\n");
    while (fscanf(list, "%511s %15s", name, expect) == 2) {
        snprintf(path, sizeof path, "%s/%s", argv[1], name);
        size_t len;
        unsigned char *der = slurp(path, &len);
        x5l_cert c;
        int err = x5l_parse(der, len, &c);
        const unsigned char *p = der;
        ERR_clear_error();
        X509 *x = d2i_X509(NULL, &p, (long)len);
        int ossl_ok = x && p == der + len;
        /* Parsing is only the first gate: OpenSSL also flags certificates whose extensions it
         * finds invalid, and checks the time strings when comparing them. */
        const char *invalid = "-", *timeok = "-";
        if (ossl_ok) {
            invalid = (X509_get_extension_flags(x) & EXFLAG_INVALID) ? "yes" : "no";
            timeok = ASN1_TIME_check(X509_get0_notBefore(x)) && ASN1_TIME_check(X509_get0_notAfter(x))
                         ? "ok" : "invalid";
        }
        char reason[160] = "";
        if (!ossl_ok) ERR_error_string_n(ERR_peek_error(), reason, sizeof reason);
        ERR_clear_error();
        int ok = (err == 0) == (strcmp(expect, "accept") == 0);
        total++;
        wrong += !ok;
        if (ossl_ok && err) lenient++;
        const char *r = strrchr(reason, ':');
        if (ossl_ok)
            printf("| %s | %s%s | %s | accept | %s | %s |\n", name, err ? "reject: " : "accept",
                   err ? x5l_strerror(err) : "", expect, invalid, timeok);
        else
            printf("| %s | %s%s | %s | reject (%s) | - | - |\n", name, err ? "reject: " : "accept",
                   err ? x5l_strerror(err) : "", expect, r ? r + 1 : "trailing data");
        X509_free(x);
        free(der);
    }
    fclose(list);
    printf("\n%d vectors, %d with an unexpected x509lite verdict, OpenSSL accepted %d that strict DER rejects\n",
           total, wrong, lenient);
    return wrong ? 1 : 0;
}
