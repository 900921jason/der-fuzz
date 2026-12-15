/* x509lite: a strict, allocation-free DER parser for X.509 v3 certificates.
 *
 * Every pointer in x5l_cert points into the caller's buffer; nothing is copied or allocated.
 * The parser enforces DER (not BER): definite minimal lengths, minimal INTEGERs, BOOLEAN
 * 0x00/0xFF only, DEFAULT values omitted, zero padding bits in BIT STRINGs, no trailing data.
 */
#ifndef X509LITE_H
#define X509LITE_H

#include <stddef.h>
#include <stdint.h>

#define X5L_MAX_DNS 16

typedef struct {
    const uint8_t *p;
    size_t len;
} x5l_slice;

typedef struct {
    int version;            /* 1, 2 or 3 */
    x5l_slice serial;       /* INTEGER content octets */
    x5l_slice tbs_sig_oid;  /* OID content octets */
    x5l_slice sig_oid;
    x5l_slice issuer;       /* whole Name TLV */
    x5l_slice subject;
    int64_t not_before;     /* seconds since 1970-01-01T00:00:00Z */
    int64_t not_after;
    x5l_slice spki_oid;
    x5l_slice spki_key;     /* subjectPublicKey BIT STRING without the unused-bits octet */
    x5l_slice signature;    /* signatureValue BIT STRING without the unused-bits octet */
    int n_ext;
    int has_bc, bc_ca, bc_pathlen;   /* bc_pathlen = -1 when absent */
    int has_ku;
    uint16_t ku_bits;       /* bit 0 = digitalSignature ... bit 8 = decipherOnly */
    int n_dns;              /* dNSName entries stored (at most X5L_MAX_DNS) */
    int dns_total;          /* dNSName entries present */
    x5l_slice dns[X5L_MAX_DNS];
} x5l_cert;

enum {
    X5L_OK = 0,
    X5L_ERR_TRUNCATED = -1,      /* length runs past the end of the buffer */
    X5L_ERR_TAG = -2,            /* unexpected tag */
    X5L_ERR_LENGTH = -3,         /* indefinite, non-minimal or oversized length */
    X5L_ERR_INTEGER = -4,        /* empty or non-minimal INTEGER, out of range */
    X5L_ERR_OID = -5,
    X5L_ERR_TIME = -6,
    X5L_ERR_BITSTRING = -7,
    X5L_ERR_BOOLEAN = -8,
    X5L_ERR_NAME = -9,
    X5L_ERR_EXTENSION = -10,     /* malformed or duplicate extension */
    X5L_ERR_TRAILING = -11,      /* bytes left over inside a structure or after the cert */
    X5L_ERR_VERSION = -12,
    X5L_ERR_STRING = -13,
};

int x5l_parse(const uint8_t *der, size_t len, x5l_cert *out);
const char *x5l_strerror(int err);

#endif
