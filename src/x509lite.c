/* x509lite.c - see x509lite.h. RFC 5280 §4.1 structure, X.690 DER rules. */
#include "x509lite.h"

#include <string.h>

/* ------------------------------------------------------------------ DER reader */

typedef struct {
    const uint8_t *p;   /* next unread byte */
    const uint8_t *end; /* one past the last byte */
} cur;

typedef struct {
    uint8_t tag;
    const uint8_t *val; /* content octets */
    size_t len;
    const uint8_t *start; /* first byte of the TLV (the tag) */
} tlv;

#define T_BOOLEAN 0x01
#define T_INTEGER 0x02
#define T_BITSTRING 0x03
#define T_OCTETSTRING 0x04
#define T_NULL 0x05
#define T_OID 0x06
#define T_UTF8STRING 0x0c
#define T_UNIVERSALSTRING 0x1c
#define T_BMPSTRING 0x1e
#define T_UTCTIME 0x17
#define T_GENTIME 0x18
#define T_SEQUENCE 0x30
#define T_SET 0x31
#define T_CTX(n) (0xa0 | (n))      /* [n] constructed (EXPLICIT) */
#define T_CTX_PRIM(n) (0x80 | (n)) /* [n] primitive (IMPLICIT) */

static size_t remaining(const cur *c) { return (size_t)(c->end - c->p); }

/* Read one TLV. Single-octet tags only (X.509 never needs the high-tag form). */
static int der_next(cur *c, tlv *t) {
    if (remaining(c) < 2) return X5L_ERR_TRUNCATED;
    t->start = c->p;
    t->tag = *c->p++;
    if ((t->tag & 0x1f) == 0x1f) return X5L_ERR_TAG;
    if (t->tag == 0x00) return X5L_ERR_TAG; /* end-of-contents: only exists in BER */
    uint8_t first = *c->p++;
    size_t len;
    if (first < 0x80) {
        len = first;
    } else {
        size_t n = first & 0x7f;
        if (n == 0) return X5L_ERR_LENGTH;            /* indefinite length: BER only */
        if (n > 4) return X5L_ERR_LENGTH;             /* > 4 GiB: refuse */
        if (remaining(c) < n) return X5L_ERR_TRUNCATED;
        if (c->p[0] == 0) return X5L_ERR_LENGTH;      /* leading zero octet: not minimal */
        len = 0;
        for (size_t i = 0; i < n; i++) len = (len << 8) | *c->p++;
        if (len < 0x80) return X5L_ERR_LENGTH;        /* should have used the short form */
    }
    if (len > remaining(c)) return X5L_ERR_TRUNCATED;
    t->val = c->p;
    t->len = len;
    c->p += len;
    return X5L_OK;
}

static int der_expect(cur *c, uint8_t tag, tlv *t) {
    int r = der_next(c, t);
    if (r) return r;
    return t->tag == tag ? X5L_OK : X5L_ERR_TAG;
}

static int peek_tag(const cur *c) { return remaining(c) ? *c->p : -1; }

static cur inner(const tlv *t) {
    cur c = {t->val, t->val + t->len};
    return c;
}

#define TRY(x)                \
    do {                      \
        int r_ = (x);         \
        if (r_) return r_;    \
    } while (0)

/* ------------------------------------------------------------------ primitives */

static int check_integer(const tlv *t) {
    if (t->len == 0) return X5L_ERR_INTEGER;
    if (t->len > 1) {
        if (t->val[0] == 0x00 && !(t->val[1] & 0x80)) return X5L_ERR_INTEGER;
        if (t->val[0] == 0xff && (t->val[1] & 0x80)) return X5L_ERR_INTEGER;
    }
    return X5L_OK;
}

/* Small non-negative INTEGER into an int (versions, path lengths). */
static int small_uint(const tlv *t, int max, int *out) {
    TRY(check_integer(t));
    if (t->val[0] & 0x80) return X5L_ERR_INTEGER;
    long v = 0;
    for (size_t i = 0; i < t->len; i++) {
        v = (v << 8) | t->val[i];
        if (v > max) return X5L_ERR_INTEGER;
    }
    *out = (int)v;
    return X5L_OK;
}

static int check_oid(const tlv *t) {
    if (t->tag != T_OID || t->len == 0) return X5L_ERR_OID;
    int start = 1; /* at the first octet of a sub-identifier */
    for (size_t i = 0; i < t->len; i++) {
        if (start && t->val[i] == 0x80) return X5L_ERR_OID; /* non-minimal sub-identifier */
        start = !(t->val[i] & 0x80);
    }
    return start ? X5L_OK : X5L_ERR_OID; /* last octet must end a sub-identifier */
}

static int oid_eq(x5l_slice s, const uint8_t *oid, size_t n) {
    return s.len == n && memcmp(s.p, oid, n) == 0;
}

/* BIT STRING content rules, whatever the tag (IMPLICIT [1]/[2] unique IDs use them too). */
static int bitstring_content(const tlv *t, x5l_slice *out) {
    if (t->len == 0) return X5L_ERR_BITSTRING;
    uint8_t unused = t->val[0];
    if (unused > 7) return X5L_ERR_BITSTRING;
    if (t->len == 1 && unused) return X5L_ERR_BITSTRING;
    if (unused && (t->val[t->len - 1] & ((1u << unused) - 1))) return X5L_ERR_BITSTRING;
    out->p = t->val + 1;
    out->len = t->len - 1;
    return X5L_OK;
}

static int bitstring(const tlv *t, x5l_slice *out) {
    if (t->tag != T_BITSTRING) return X5L_ERR_BITSTRING;
    return bitstring_content(t, out);
}

static int boolean(const tlv *t, int *out) {
    if (t->tag != T_BOOLEAN || t->len != 1) return X5L_ERR_BOOLEAN;
    if (t->val[0] != 0x00 && t->val[0] != 0xff) return X5L_ERR_BOOLEAN;
    *out = t->val[0] == 0xff;
    return X5L_OK;
}

static int time_tlv(const tlv *t, int64_t *out);

/* RFC 3629 UTF-8: no overlong forms, no surrogates, nothing above U+10FFFF. */
static int check_utf8(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t b = s[i];
        size_t extra;
        uint32_t cp, min;
        if (b < 0x80) { i++; continue; }
        else if ((b & 0xe0) == 0xc0) { extra = 1; cp = b & 0x1f; min = 0x80; }
        else if ((b & 0xf0) == 0xe0) { extra = 2; cp = b & 0x0f; min = 0x800; }
        else if ((b & 0xf8) == 0xf0) { extra = 3; cp = b & 0x07; min = 0x10000; }
        else return X5L_ERR_STRING;
        if (n - i - 1 < extra) return X5L_ERR_STRING;
        for (size_t k = 1; k <= extra; k++) {
            if ((s[i + k] & 0xc0) != 0x80) return X5L_ERR_STRING;
            cp = (cp << 6) | (s[i + k] & 0x3f);
        }
        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return X5L_ERR_STRING;
        i += extra + 1;
    }
    return X5L_OK;
}

/* Content checks for a value of type ANY (Name attribute values, algorithm parameters).
 * Found by differential fuzzing: OpenSSL decodes ANY by its universal tag and rejects, e.g.,
 * invalid UTF-8 in a UTF8String, so accepting it here meant the two parsers disagreed about
 * whether a certificate (and its subject name) exists at all. */
static int check_any(const tlv *t) {
    if (t->tag & 0xc0) return X5L_ERR_TAG;                  /* universal class only */
    if ((t->tag & 0x20) && t->tag != T_SEQUENCE && t->tag != T_SET)
        return X5L_ERR_TAG;   /* constructed strings are BER; DER has no constructed forms here */
    if (t->tag == 0x10 || t->tag == 0x11)
        return X5L_ERR_TAG;   /* SEQUENCE / SET are always constructed (X.690 8.9, 8.11) */
    switch (t->tag) {
    case T_BOOLEAN: { int b; return boolean(t, &b); }
    case T_INTEGER: case 0x0a /* ENUMERATED: same content rules */: return check_integer(t);
    case T_NULL: return t->len == 0 ? X5L_OK : X5L_ERR_TAG;
    case T_OID: return check_oid(t);
    case T_BITSTRING: { x5l_slice ignored; return bitstring(t, &ignored); }
    case T_UTF8STRING: return check_utf8(t->val, t->len);
    case T_UTCTIME: case T_GENTIME: { int64_t ignored; return time_tlv(t, &ignored); }
    case T_BMPSTRING: return (t->len % 2) ? X5L_ERR_STRING : X5L_OK;
    case T_UNIVERSALSTRING: /* UCS-4 big-endian: valid code points only */
        if (t->len % 4) return X5L_ERR_STRING;
        for (size_t i = 0; i < t->len; i += 4) {
            uint32_t cp = (uint32_t)t->val[i] << 24 | (uint32_t)t->val[i + 1] << 16 |
                          (uint32_t)t->val[i + 2] << 8 | t->val[i + 3];
            if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return X5L_ERR_STRING;
        }
        return X5L_OK;
    default: return X5L_OK;
    }
}

/* AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL } */
static int algorithm_id(cur *c, x5l_slice *oid) {
    tlv seq, o, params;
    TRY(der_expect(c, T_SEQUENCE, &seq));
    cur in = inner(&seq);
    TRY(der_next(&in, &o));
    TRY(check_oid(&o));
    oid->p = o.val;
    oid->len = o.len;
    if (remaining(&in)) {
        TRY(der_next(&in, &params));
        TRY(check_any(&params));
    }
    return remaining(&in) ? X5L_ERR_TRAILING : X5L_OK;
}

/* ------------------------------------------------------------------ time */

static int digits(const uint8_t *s, int n, int *out) {
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return X5L_ERR_TIME;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return X5L_OK;
}

/* Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant's algorithm). */
static int64_t days_from_civil(int64_t y, int m, int d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static int days_in_month(int y, int m) {
    static const int dm[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    return m == 2 ? 28 + leap : dm[m - 1];
}

/* UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ (RFC 5280 §4.1.2.5). */
static int time_tlv(const tlv *tp, int64_t *out) {
    const tlv t = *tp;
    int y, mo, d, h, mi, s, off;
    if (t.tag == T_UTCTIME) {
        if (t.len != 13) return X5L_ERR_TIME;
        TRY(digits(t.val, 2, &y));
        y += y < 50 ? 2000 : 1900;
        off = 2;
    } else if (t.tag == T_GENTIME) {
        if (t.len != 15) return X5L_ERR_TIME;
        TRY(digits(t.val, 4, &y));
        off = 4;
    } else {
        return X5L_ERR_TAG;
    }
    TRY(digits(t.val + off, 2, &mo));
    TRY(digits(t.val + off + 2, 2, &d));
    TRY(digits(t.val + off + 4, 2, &h));
    TRY(digits(t.val + off + 6, 2, &mi));
    TRY(digits(t.val + off + 8, 2, &s));
    if (t.val[t.len - 1] != 'Z') return X5L_ERR_TIME;
    if (mo < 1 || mo > 12 || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 59)
        return X5L_ERR_TIME;
    *out = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s;
    return X5L_OK;
}

static int parse_time(cur *c, int64_t *out) {
    tlv t;
    TRY(der_next(c, &t));
    return time_tlv(&t, out);
}

/* ------------------------------------------------------------------ names */

/* Attribute value types accepted in a Name: RFC 5280 DirectoryString (Printable, UTF8,
 * Teletex, BMP, Universal) plus IA5String (emailAddress, domainComponent), NumericString,
 * BIT STRING (x500UniqueIdentifier) and SEQUENCE. Found by differential fuzzing: x509lite first
 * accepted any tag, OpenSSL rejects non-universal tags ("mstring not universal") and tags
 * outside its own list ("mstring wrong tag"). This list is a subset of what OpenSSL 3.6
 * accepts (measured with tools/probe_name_tags.py), so x509lite is never more lenient. */
static int name_value_tag_ok(uint8_t tag) {
    switch (tag) {
    case T_BITSTRING: case T_UTF8STRING: case 0x12 /* NumericString */:
    case 0x13 /* PrintableString */: case 0x14 /* T61String */: case 0x16 /* IA5String */:
    case T_UNIVERSALSTRING: case T_BMPSTRING: case T_SEQUENCE:
        return 1;
    default:
        return 0;
    }
}

/* Name ::= SEQUENCE OF RelativeDistinguishedName
 * RDN  ::= SET SIZE (1..MAX) OF AttributeTypeAndValue ::= SEQUENCE { OID, ANY } */
static int name(cur *c, x5l_slice *out) {
    tlv seq;
    TRY(der_expect(c, T_SEQUENCE, &seq));
    out->p = seq.start;
    out->len = (size_t)(seq.val + seq.len - seq.start);
    cur rdns = inner(&seq);
    while (remaining(&rdns)) {
        tlv set;
        if (der_expect(&rdns, T_SET, &set)) return X5L_ERR_NAME;
        if (set.len == 0) return X5L_ERR_NAME;
        cur atvs = inner(&set);
        while (remaining(&atvs)) {
            tlv atv, type, value;
            if (der_expect(&atvs, T_SEQUENCE, &atv)) return X5L_ERR_NAME;
            cur a = inner(&atv);
            if (der_next(&a, &type) || check_oid(&type)) return X5L_ERR_NAME;
            if (der_next(&a, &value) || remaining(&a)) return X5L_ERR_NAME;
            if (!name_value_tag_ok(value.tag)) return X5L_ERR_NAME;
            TRY(check_any(&value));
        }
    }
    return X5L_OK;
}

/* ------------------------------------------------------------------ extensions */

static const uint8_t OID_BC[] = {0x55, 0x1d, 0x13};  /* 2.5.29.19 */
static const uint8_t OID_KU[] = {0x55, 0x1d, 0x0f};  /* 2.5.29.15 */
static const uint8_t OID_SAN[] = {0x55, 0x1d, 0x11}; /* 2.5.29.17 */

static int ext_basic_constraints(const tlv *v, x5l_cert *out) {
    cur c = inner(v);
    tlv seq;
    TRY(der_expect(&c, T_SEQUENCE, &seq));
    if (remaining(&c)) return X5L_ERR_TRAILING;
    cur in = inner(&seq);
    out->has_bc = 1;
    out->bc_ca = 0;
    out->bc_pathlen = -1;
    if (peek_tag(&in) == T_BOOLEAN) {
        tlv b;
        TRY(der_next(&in, &b));
        TRY(boolean(&b, &out->bc_ca));
        if (!out->bc_ca) return X5L_ERR_BOOLEAN; /* DEFAULT FALSE must be omitted in DER */
    }
    if (peek_tag(&in) == T_INTEGER) {
        tlv i;
        TRY(der_next(&in, &i));
        TRY(small_uint(&i, 255, &out->bc_pathlen));
    }
    return remaining(&in) ? X5L_ERR_TRAILING : X5L_OK;
}

static int ext_key_usage(const tlv *v, x5l_cert *out) {
    cur c = inner(v);
    tlv t;
    x5l_slice bits;
    TRY(der_next(&c, &t));
    if (remaining(&c)) return X5L_ERR_TRAILING;
    TRY(bitstring(&t, &bits));
    if (bits.len == 0 || bits.len > 2) return X5L_ERR_BITSTRING;
    uint16_t v16 = 0;
    for (int i = 0; i < 9; i++) {
        size_t byte = (size_t)i / 8;
        if (byte < bits.len && (bits.p[byte] & (0x80 >> (i % 8)))) v16 |= (uint16_t)(1u << i);
    }
    out->has_ku = 1;
    out->ku_bits = v16;
    return X5L_OK;
}

static int ia5(const tlv *t) {
    for (size_t i = 0; i < t->len; i++)
        if (t->val[i] >= 0x80) return X5L_ERR_STRING;
    return X5L_OK;
}

/* [n] EXPLICIT DirectoryString ::= CHOICE { teletex, printable, universal, utf8, bmp } */
static int directory_string(const tlv *wrapper) {
    cur c = inner(wrapper);
    tlv s;
    TRY(der_next(&c, &s));
    if (remaining(&c)) return X5L_ERR_TRAILING;
    switch (s.tag) {
    case 0x14: case 0x13: case T_UNIVERSALSTRING: case T_UTF8STRING: case T_BMPSTRING:
        return check_any(&s);
    default:
        return X5L_ERR_STRING;
    }
}

/* GeneralName ::= CHOICE { otherName [0], rfc822Name [1] IA5String, dNSName [2] IA5String,
 *   x400Address [3], directoryName [4] Name, ediPartyName [5], uniformResourceIdentifier [6]
 *   IA5String, iPAddress [7] OCTET STRING, registeredID [8] OBJECT IDENTIFIER }
 * Found by differential fuzzing: unknown alternatives used to be skipped, so x509lite returned
 * dNSNames from a subjectAltName that OpenSSL refuses to decode at all. */
static int general_name(const tlv *gn) {
    switch (gn->tag) {
    case T_CTX(0): { /* otherName ::= SEQUENCE { type-id OID, value [0] EXPLICIT ANY } (IMPLICIT) */
        cur c = inner(gn);
        tlv oid, val;
        TRY(der_next(&c, &oid));
        TRY(check_oid(&oid));
        TRY(der_expect(&c, T_CTX(0), &val));
        return remaining(&c) ? X5L_ERR_TRAILING : X5L_OK;
    }
    case T_CTX_PRIM(1): case T_CTX_PRIM(2): case T_CTX_PRIM(6):
        return ia5(gn);
    case T_CTX(3):
        return X5L_OK; /* x400Address: not interpreted */
    case T_CTX(5): { /* ediPartyName ::= SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL,
                      *                             partyName [1] DirectoryString }
                      * Found by differential fuzzing (contents used to be skipped). */
        cur c = inner(gn);
        tlv part;
        if (peek_tag(&c) == T_CTX(0)) {
            TRY(der_next(&c, &part));
            TRY(directory_string(&part));
        }
        TRY(der_expect(&c, T_CTX(1), &part));
        TRY(directory_string(&part));
        return remaining(&c) ? X5L_ERR_TRAILING : X5L_OK;
    }
    case T_CTX(4): { /* directoryName: EXPLICIT Name (CHOICE) */
        cur c = inner(gn);
        x5l_slice ignored;
        TRY(name(&c, &ignored));
        return remaining(&c) ? X5L_ERR_TRAILING : X5L_OK;
    }
    case T_CTX_PRIM(7):
        return X5L_OK;
    case T_CTX_PRIM(8): {
        tlv o = *gn;
        o.tag = T_OID;
        return check_oid(&o);
    }
    default:
        return X5L_ERR_EXTENSION;
    }
}

static int ext_san(const tlv *v, x5l_cert *out) {
    cur c = inner(v);
    tlv seq;
    TRY(der_expect(&c, T_SEQUENCE, &seq));
    if (remaining(&c)) return X5L_ERR_TRAILING;
    if (seq.len == 0) return X5L_ERR_EXTENSION; /* SIZE (1..MAX) */
    cur in = inner(&seq);
    while (remaining(&in)) {
        tlv gn;
        TRY(der_next(&in, &gn));
        TRY(general_name(&gn));
        if (gn.tag != T_CTX_PRIM(2)) continue; /* only dNSName [2] is extracted */
        if (out->n_dns < X5L_MAX_DNS) {
            out->dns[out->n_dns].p = gn.val;
            out->dns[out->n_dns].len = gn.len;
            out->n_dns++;
        }
        out->dns_total++;
    }
    return X5L_OK;
}

/* Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension
 * Extension  ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING } */
#define MAX_EXT 64
static int extensions(const tlv *wrapper, x5l_cert *out) {
    cur w = inner(wrapper);
    tlv seq;
    TRY(der_expect(&w, T_SEQUENCE, &seq));
    if (remaining(&w)) return X5L_ERR_TRAILING;
    if (seq.len == 0) return X5L_ERR_EXTENSION;
    x5l_slice seen[MAX_EXT];
    cur exts = inner(&seq);
    while (remaining(&exts)) {
        tlv ext, oid, crit_or_val, val;
        TRY(der_expect(&exts, T_SEQUENCE, &ext));
        cur e = inner(&ext);
        TRY(der_next(&e, &oid));
        TRY(check_oid(&oid));
        TRY(der_next(&e, &crit_or_val));
        if (crit_or_val.tag == T_BOOLEAN) {
            int critical;
            TRY(boolean(&crit_or_val, &critical));
            if (!critical) return X5L_ERR_BOOLEAN; /* DEFAULT FALSE must be omitted */
            TRY(der_expect(&e, T_OCTETSTRING, &val));
        } else if (crit_or_val.tag == T_OCTETSTRING) {
            val = crit_or_val;
        } else {
            return X5L_ERR_TAG;
        }
        if (remaining(&e)) return X5L_ERR_TRAILING;
        if (out->n_ext >= MAX_EXT) return X5L_ERR_EXTENSION;
        x5l_slice id = {oid.val, oid.len};
        for (int i = 0; i < out->n_ext; i++)
            if (oid_eq(seen[i], id.p, id.len)) return X5L_ERR_EXTENSION; /* RFC 5280 §4.2 */
        seen[out->n_ext++] = id;

        if (oid_eq(id, OID_BC, sizeof OID_BC)) TRY(ext_basic_constraints(&val, out));
        else if (oid_eq(id, OID_KU, sizeof OID_KU)) TRY(ext_key_usage(&val, out));
        else if (oid_eq(id, OID_SAN, sizeof OID_SAN)) TRY(ext_san(&val, out));
    }
    return X5L_OK;
}

/* ------------------------------------------------------------------ certificate */

static int tbs_certificate(const tlv *tbs, x5l_cert *out) {
    cur c = inner(tbs);
    tlv t;

    out->version = 1;
    if (peek_tag(&c) == T_CTX(0)) {
        TRY(der_next(&c, &t));
        cur v = inner(&t);
        tlv vi;
        TRY(der_expect(&v, T_INTEGER, &vi));
        if (remaining(&v)) return X5L_ERR_TRAILING;
        int ver;
        TRY(small_uint(&vi, 2, &ver));
        if (ver == 0) return X5L_ERR_VERSION; /* v1 is the DEFAULT: must be omitted */
        out->version = ver + 1;
    }

    TRY(der_expect(&c, T_INTEGER, &t));
    TRY(check_integer(&t));
    if (t.len > 21) return X5L_ERR_INTEGER; /* RFC 5280: at most 20 octets (+1 sign octet) */
    out->serial.p = t.val;
    out->serial.len = t.len;

    TRY(algorithm_id(&c, &out->tbs_sig_oid));
    TRY(name(&c, &out->issuer));

    tlv validity;
    TRY(der_expect(&c, T_SEQUENCE, &validity));
    cur vc = inner(&validity);
    TRY(parse_time(&vc, &out->not_before));
    TRY(parse_time(&vc, &out->not_after));
    if (remaining(&vc)) return X5L_ERR_TRAILING;

    TRY(name(&c, &out->subject));

    tlv spki, key;
    TRY(der_expect(&c, T_SEQUENCE, &spki));
    cur sc = inner(&spki);
    TRY(algorithm_id(&sc, &out->spki_oid));
    TRY(der_next(&sc, &key));
    TRY(bitstring(&key, &out->spki_key));
    if (remaining(&sc)) return X5L_ERR_TRAILING;

    /* issuerUniqueID [1] and subjectUniqueID [2]: v2/v3 only, skipped. */
    for (int n = 1; n <= 2; n++) {
        if (peek_tag(&c) == T_CTX_PRIM(n)) {
            if (out->version < 2) return X5L_ERR_VERSION;
            TRY(der_next(&c, &t));
            x5l_slice uid;
            TRY(bitstring_content(&t, &uid)); /* found by differential fuzzing */
        }
    }
    if (peek_tag(&c) == T_CTX(3)) {
        if (out->version != 3) return X5L_ERR_VERSION;
        TRY(der_next(&c, &t));
        TRY(extensions(&t, out));
    }
    return remaining(&c) ? X5L_ERR_TRAILING : X5L_OK;
}

int x5l_parse(const uint8_t *der, size_t len, x5l_cert *out) {
    memset(out, 0, sizeof *out);
    out->bc_pathlen = -1;
    if (der == NULL) return X5L_ERR_TRUNCATED;
    cur c = {der, der + len};
    tlv cert, tbs, sig;
    TRY(der_expect(&c, T_SEQUENCE, &cert));
    if (remaining(&c)) return X5L_ERR_TRAILING;
    cur in = inner(&cert);
    TRY(der_expect(&in, T_SEQUENCE, &tbs));
    TRY(tbs_certificate(&tbs, out));
    TRY(algorithm_id(&in, &out->sig_oid));
    TRY(der_next(&in, &sig));
    TRY(bitstring(&sig, &out->signature));
    return remaining(&in) ? X5L_ERR_TRAILING : X5L_OK;
}

const char *x5l_strerror(int err) {
    switch (err) {
    case X5L_OK: return "ok";
    case X5L_ERR_TRUNCATED: return "truncated";
    case X5L_ERR_TAG: return "unexpected tag";
    case X5L_ERR_LENGTH: return "bad length encoding";
    case X5L_ERR_INTEGER: return "bad INTEGER";
    case X5L_ERR_OID: return "bad OBJECT IDENTIFIER";
    case X5L_ERR_TIME: return "bad time";
    case X5L_ERR_BITSTRING: return "bad BIT STRING";
    case X5L_ERR_BOOLEAN: return "bad BOOLEAN";
    case X5L_ERR_NAME: return "bad Name";
    case X5L_ERR_EXTENSION: return "bad or duplicate extension";
    case X5L_ERR_TRAILING: return "trailing data";
    case X5L_ERR_VERSION: return "bad version";
    case X5L_ERR_STRING: return "bad string";
    default: return "unknown error";
    }
}
