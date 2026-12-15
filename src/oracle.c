#include "oracle.h"

#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int64_t tm_to_epoch(const struct tm *t) {
    /* Same civil-date algorithm as x509lite, so only parsing can differ. */
    int64_t y = t->tm_year + 1900;
    int m = t->tm_mon + 1, d = t->tm_mday;
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (era * 146097 + doe - 719468) * 86400 + t->tm_hour * 3600 + t->tm_min * 60 + t->tm_sec;
}

#define MISMATCH(...)                                    \
    do {                                                 \
        if (buf) snprintf(buf, buflen, __VA_ARGS__);     \
        kind = DIFF_FIELD_MISMATCH;                      \
        goto done;                                       \
    } while (0)

enum diff_kind oracle_compare(const uint8_t *der, size_t len, int *lite_err, char *buf,
                              size_t buflen) {
    x5l_cert c;
    int err = x5l_parse(der, len, &c);
    if (lite_err) *lite_err = err;
    if (buf && buflen) buf[0] = 0;

    const unsigned char *p = der;
    ERR_clear_error();
    X509 *x = d2i_X509(NULL, &p, (long)len);
    /* Keep the innermost OpenSSL reason (the first error queued) for reports. */
    char ossl_reason[160] = "";
    unsigned long e = ERR_peek_error();
    if (e) ERR_error_string_n(e, ossl_reason, sizeof ossl_reason);
    ERR_clear_error();
    int ossl_ok = x != NULL && p == der + len;
    enum diff_kind kind = DIFF_NONE;
    BASIC_CONSTRAINTS *bc = NULL;
    ASN1_BIT_STRING *ku = NULL;
    GENERAL_NAMES *san = NULL;

    if (!ossl_ok && err) { kind = DIFF_BOTH_REJECT; goto done; }
    if (ossl_ok && err) {
        if (buf) snprintf(buf, buflen, "x509lite: %s", x5l_strerror(err));
        kind = DIFF_ONLY_OPENSSL_OK;
        goto done;
    }
    if (!ossl_ok) {
        if (buf) snprintf(buf, buflen, "OpenSSL d2i_X509 %s %s", x ? "left trailing bytes" : "failed:", ossl_reason);
        kind = DIFF_ONLY_LITE_OK;
        goto done;
    }

    /* Both accepted: compare every field x509lite extracts. */
    if (X509_get_version(x) + 1 != c.version)
        MISMATCH("version %ld vs %d", X509_get_version(x) + 1, c.version);

    const ASN1_INTEGER *sn = X509_get0_serialNumber(x);
    unsigned char *enc = NULL;
    int n = i2d_ASN1_INTEGER((ASN1_INTEGER *)sn, &enc);
    /* i2d gives a whole TLV; compare its content octets (short-form length assumed <= 127). */
    int same = n >= 2 && (size_t)(n - 2) == c.serial.len && memcmp(enc + 2, c.serial.p, c.serial.len) == 0;
    OPENSSL_free(enc);
    if (!same) MISMATCH("serial differs");

    struct tm tb, ta;
    if (!ASN1_TIME_to_tm(X509_get0_notBefore(x), &tb) || !ASN1_TIME_to_tm(X509_get0_notAfter(x), &ta))
        MISMATCH("OpenSSL could not convert validity times that x509lite accepted");
    if (tm_to_epoch(&tb) != c.not_before) MISMATCH("notBefore %lld vs %lld", (long long)tm_to_epoch(&tb), (long long)c.not_before);
    if (tm_to_epoch(&ta) != c.not_after) MISMATCH("notAfter %lld vs %lld", (long long)tm_to_epoch(&ta), (long long)c.not_after);

    const X509_ALGOR *alg;
    const ASN1_OBJECT *obj;
    X509_get0_signature(NULL, &alg, x);
    X509_ALGOR_get0(&obj, NULL, NULL, alg);
    if ((size_t)OBJ_length(obj) != c.sig_oid.len || memcmp(OBJ_get0_data(obj), c.sig_oid.p, c.sig_oid.len))
        MISMATCH("signature algorithm OID differs");

    if (X509_get_ext_count(x) != c.n_ext)
        MISMATCH("extension count %d vs %d", X509_get_ext_count(x), c.n_ext);

    int crit;
    bc = X509_get_ext_d2i(x, NID_basic_constraints, &crit, NULL);
    if ((bc != NULL) != c.has_bc) MISMATCH("basicConstraints presence differs (OpenSSL crit=%d)", crit);
    if (bc) {
        long pl = bc->pathlen ? ASN1_INTEGER_get(bc->pathlen) : -1;
        if ((bc->ca != 0) != c.bc_ca || pl != c.bc_pathlen)
            MISMATCH("basicConstraints ca=%d/%d pathlen=%ld/%d", bc->ca != 0, c.bc_ca, pl, c.bc_pathlen);
    }

    ku = X509_get_ext_d2i(x, NID_key_usage, &crit, NULL);
    if ((ku != NULL) != c.has_ku) MISMATCH("keyUsage presence differs (OpenSSL crit=%d)", crit);
    if (ku) {
        uint16_t bits = 0;
        for (int i = 0; i < 9; i++)
            if (ASN1_BIT_STRING_get_bit(ku, i)) bits |= (uint16_t)(1u << i);
        if (bits != c.ku_bits) MISMATCH("keyUsage bits %03x vs %03x", bits, c.ku_bits);
    }

    san = X509_get_ext_d2i(x, NID_subject_alt_name, &crit, NULL);
    int k = 0;
    if (san) {
        for (int i = 0; i < sk_GENERAL_NAME_num(san); i++) {
            const GENERAL_NAME *g = sk_GENERAL_NAME_value(san, i);
            if (g->type != GEN_DNS) continue;
            const ASN1_IA5STRING *s = g->d.dNSName;
            if (k < c.n_dns && ((size_t)s->length != c.dns[k].len || memcmp(s->data, c.dns[k].p, c.dns[k].len)))
                MISMATCH("dNSName #%d differs", k);
            k++;
        }
    } else if (crit != -1 && c.dns_total > 0) {
        MISMATCH("OpenSSL could not decode a subjectAltName x509lite accepted");
    }
    if (k != c.dns_total) MISMATCH("dNSName count %d vs %d", k, c.dns_total);

done:
    BASIC_CONSTRAINTS_free(bc);
    ASN1_BIT_STRING_free(ku);
    GENERAL_NAMES_free(san);
    X509_free(x);
    return kind;
}
