/* Run x509lite and OpenSSL over every certificate in the given files and report agreement.
 * Files may be DER (one certificate) or PEM (any number of certificates, e.g. a CA bundle).
 * Usage: test_corpus [--expect-agree] FILE...
 * With --expect-agree, any disagreement other than "both reject" fails the run. */
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/oracle.h"

static int total, agree_ok, both_reject, only_ossl, only_lite, mismatch;

static void check(const char *label, const uint8_t *der, size_t len, int verbose) {
    char why[256];
    int err;
    enum diff_kind k = oracle_compare(der, len, &err, why, sizeof why);
    total++;
    switch (k) {
    case DIFF_NONE: agree_ok++; break;
    case DIFF_BOTH_REJECT: both_reject++; if (verbose) printf("  both reject   %s (%s)\n", label, x5l_strerror(err)); break;
    case DIFF_ONLY_OPENSSL_OK: only_ossl++; printf("  ONLY OPENSSL  %s: %s\n", label, why); break;
    case DIFF_ONLY_LITE_OK: only_lite++; printf("  ONLY X509LITE %s: %s\n", label, why); break;
    case DIFF_FIELD_MISMATCH: mismatch++; printf("  MISMATCH      %s: %s\n", label, why); break;
    }
}

static unsigned char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *b = malloc(n ? (size_t)n : 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { perror(path); exit(2); }
    fclose(f);
    *len = (size_t)n;
    return b;
}

int main(int argc, char **argv) {
    int expect_agree = 0, verbose = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--expect-agree")) { expect_agree = 1; continue; }
        if (!strcmp(argv[i], "-v")) { verbose = 1; continue; }
        size_t len;
        unsigned char *data = slurp(argv[i], &len);
        /* PEM bundles may start with comments, so look for the marker anywhere. */
        data = realloc(data, len + 1);
        data[len] = 0;
        if (strstr((char *)data, "-----BEGIN CERTIFICATE-----")) {
            BIO *bio = BIO_new_mem_buf(data, (int)len);
            X509 *x;
            int idx = 0;
            while ((x = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
                unsigned char *der = NULL;
                int n = i2d_X509(x, &der);
                char label[512];
                snprintf(label, sizeof label, "%s#%d", argv[i], idx++);
                check(label, der, (size_t)n, verbose);
                OPENSSL_free(der);
                X509_free(x);
            }
            BIO_free(bio);
        } else {
            check(argv[i], data, len, verbose);
        }
        free(data);
    }
    printf("certificates: %d | both accept, all fields equal: %d | both reject: %d | "
           "only OpenSSL accepts: %d | only x509lite accepts: %d | field mismatch: %d\n",
           total, agree_ok, both_reject, only_ossl, only_lite, mismatch);
    if (only_lite || mismatch) return 1;
    if (expect_agree && only_ossl) return 1;
    return 0;
}
