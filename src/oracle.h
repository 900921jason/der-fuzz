/* Differential oracle: parse the same bytes with OpenSSL and compare with x509lite. */
#ifndef ORACLE_H
#define ORACLE_H
#include <stddef.h>
#include <stdint.h>
#include "x509lite.h"

enum diff_kind {
    DIFF_NONE = 0,
    DIFF_BOTH_REJECT,       /* agreement */
    DIFF_ONLY_OPENSSL_OK,   /* x509lite is stricter: expected for BER leniency, review */
    DIFF_ONLY_LITE_OK,      /* x509lite accepted what OpenSSL refused: likely a bug in x509lite */
    DIFF_FIELD_MISMATCH,    /* both accepted, extracted values differ: a bug somewhere */
};

/* Returns the kind; when buf is non-NULL writes a one-line explanation into it. */
enum diff_kind oracle_compare(const uint8_t *der, size_t len, int *lite_err,
                              char *buf, size_t buflen);
#endif
