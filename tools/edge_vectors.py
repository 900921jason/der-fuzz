"""Hand-built DER edge cases: each certificate breaks exactly one DER / RFC 5280 rule.

Writes tests/vectors/NN-name.der and tests/vectors/expected.txt (name -> expected x509lite
verdict). The C test then records what OpenSSL does with the same bytes, which shows where
OpenSSL is more lenient than strict DER. Signatures are dummy bytes: parsers do not verify them.
"""
from pathlib import Path


def length(n, force_long=None):
    if force_long is not None:              # deliberately non-minimal long form
        return bytes([0x80 | force_long]) + n.to_bytes(force_long, "big")
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content, force_long=None):
    return bytes([tag]) + length(len(content), force_long) + content


def seq(*parts, **kw):
    return tlv(0x30, b"".join(parts), **kw)


def oid(dotted):
    nums = [int(x) for x in dotted.split(".")]
    body = bytes([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        enc = [n & 0x7f]
        n >>= 7
        while n:
            enc.append(0x80 | (n & 0x7f))
            n >>= 7
        body += bytes(reversed(enc))
    return tlv(0x06, body)


ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))
CN = oid("2.5.4.3")


def name(cn=b"demo", tag=0x0c):
    return seq(tlv(0x31, seq(CN, tlv(tag, cn))))


def ext(oid_str, value, critical=None):
    parts = [oid(oid_str)]
    if critical is not None:
        parts.append(tlv(0x01, b"\xff" if critical else b"\x00"))
    parts.append(tlv(0x04, value))
    return seq(*parts)


BC_CA = ext("2.5.29.19", seq(tlv(0x01, b"\xff")), critical=True)
SAN = ext("2.5.29.17", seq(tlv(0x82, b"www.example.test")))
SPKI = seq(seq(oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")),
           tlv(0x03, b"\x00\x04" + bytes(range(1, 65))))


def cert(version=b"\xa0\x03\x02\x01\x02", serial=tlv(0x02, b"\x01\x23"), sigalg=ECDSA_SHA256,
         issuer=None, nb=tlv(0x17, b"250101000000Z"), na=tlv(0x17, b"350101000000Z"),
         subject=None, spki=SPKI, exts=(BC_CA, SAN), ext_wrap=True, outer_sigalg=None,
         sig=tlv(0x03, b"\x00" + b"\x30\x06\x02\x01\x01\x02\x01\x01"), tbs_long=None, trailer=b""):
    issuer = issuer if issuer is not None else name(b"Edge Root")
    subject = subject if subject is not None else name(b"edge")
    tbs_parts = [version, serial, sigalg, issuer, seq(nb, na), subject, spki]
    if exts is not None:
        body = seq(*exts)
        tbs_parts.append(tlv(0xa3, body) if ext_wrap else body)
    tbs = seq(*tbs_parts, force_long=tbs_long)
    return seq(tbs, outer_sigalg or sigalg, sig) + trailer


ALL_GENERAL_NAMES = ext("2.5.29.17", seq(
    tlv(0xa0, oid("1.3.6.1.4.1.311.20.2.3") + tlv(0xa0, tlv(0x0c, b"alice@corp.test"))),  # otherName (UPN)
    tlv(0x81, b"alice@example.test"),                                              # rfc822Name
    tlv(0x82, b"www.example.test"),                                                # dNSName
    tlv(0xa3, seq(seq(tlv(0x61, tlv(0x13, b"TW"))))),                               # x400Address
    tlv(0xa4, name(b"Directory Name")),                                            # directoryName
    tlv(0xa5, tlv(0xa0, tlv(0x0c, b"assigner")) + tlv(0xa1, tlv(0x0c, b"party"))), # ediPartyName
    tlv(0x86, b"https://example.test/"),                                           # URI
    tlv(0x87, b"\x0a\x01\x02\x03"),                                              # iPAddress
    tlv(0x88, oid("1.2.3.4")),                                                     # registeredID
))

VECTORS = {
    "san-all-nine-generalname-types": (cert(exts=(BC_CA, ALL_GENERAL_NAMES)), "accept"),
    "san-edipartyname-without-partyname": (cert(exts=(ext("2.5.29.17", seq(tlv(0xa5, tlv(0xa0, tlv(0x0c, b"x"))))),)), "reject"),
    "san-directoryname-trailing-data": (cert(exts=(ext("2.5.29.17", seq(tlv(0xa4, name(b"d") + b"\x05\x00"))),)), "reject"),
    # name: (der, expected x509lite verdict)
    "baseline": (cert(), "accept"),
    "length-non-minimal-long-form": (cert(tbs_long=3), "reject"),
    "length-indefinite": (b"\x30\x80" + cert()[2:] + b"\x00\x00", "reject"),
    "integer-serial-leading-zero": (cert(serial=tlv(0x02, b"\x00\x01\x23")), "reject"),
    "integer-serial-empty": (cert(serial=tlv(0x02, b"")), "reject"),
    "integer-serial-negative": (cert(serial=tlv(0x02, b"\xff\x23")), "accept"),
    "integer-serial-21-bytes": (cert(serial=tlv(0x02, b"\x01" * 21)), "accept"),
    "integer-serial-22-bytes": (cert(serial=tlv(0x02, b"\x01" * 22)), "reject"),
    "version-v1-explicit": (cert(version=b"\xa0\x03\x02\x01\x00", exts=None), "reject"),
    "version-v1-with-extensions": (cert(version=b""), "reject"),
    "version-4": (cert(version=b"\xa0\x03\x02\x01\x03"), "reject"),
    "boolean-critical-false-explicit": (cert(exts=(ext("2.5.29.17", seq(tlv(0x82, b"a.example.test")), critical=False),)), "reject"),
    "boolean-not-0xff": (cert(exts=(seq(oid("2.5.29.19"), tlv(0x01, b"\x01"), tlv(0x04, seq())),)), "reject"),
    "basic-constraints-ca-false-explicit": (cert(exts=(ext("2.5.29.19", seq(tlv(0x01, b"\x00"))),)), "reject"),
    "extensions-duplicate": (cert(exts=(SAN, SAN)), "reject"),
    "extensions-empty-sequence": (cert(exts=()), "reject"),
    "time-feb-29-non-leap-year": (cert(nb=tlv(0x17, b"250229000000Z")), "reject"),
    "time-feb-29-leap-year": (cert(nb=tlv(0x17, b"240229000000Z")), "accept"),
    "time-utctime-without-seconds": (cert(nb=tlv(0x17, b"2501010000Z")), "reject"),
    "time-utctime-with-offset": (cert(nb=tlv(0x17, b"250101000000+0800")), "reject"),
    "time-generalized-fraction": (cert(na=tlv(0x18, b"20350101000000.5Z")), "reject"),
    "time-generalized-2050": (cert(na=tlv(0x18, b"20500101000000Z")), "accept"),
    "time-hour-24": (cert(nb=tlv(0x17, b"250101240000Z")), "reject"),
    "bitstring-unused-bits-8": (cert(sig=tlv(0x03, b"\x08\x30\x00")), "reject"),
    "bitstring-nonzero-padding": (cert(exts=(BC_CA, SAN, ext("2.5.29.15", tlv(0x03, b"\x07\x81"), critical=True))), "reject"),
    "oid-non-minimal-subidentifier": (cert(sigalg=seq(tlv(0x06, b"\x2a\x80\x86\x48\xce\x3d\x04\x03\x02"))), "reject"),
    "oid-truncated-subidentifier": (cert(sigalg=seq(tlv(0x06, b"\x2a\x86"))), "reject"),
    "name-empty-rdn-set": (cert(subject=seq(tlv(0x31, b""))), "reject"),
    "name-invalid-utf8": (cert(subject=name(b"\xc0\xaf")), "reject"),
    "name-utf8-surrogate": (cert(subject=name(b"\xed\xa0\x80")), "reject"),
    "name-printablestring-with-at-sign": (cert(subject=name(b"a@b", tag=0x13)), "accept"),
    "san-dnsname-non-ascii": (cert(exts=(ext("2.5.29.17", seq(tlv(0x82, b"caf\xc3\xa9.test"))),)), "reject"),
    "trailing-byte-after-certificate": (cert(trailer=b"\x00"), "reject"),
    "unknown-extension-value-is-opaque": (cert(exts=(BC_CA, SAN, seq(tlv(0x06, b"\x2a\x03"), tlv(0x04, b"\x1f\x22\x00")))), "accept"),
}

out = Path(__file__).resolve().parent.parent / "tests" / "vectors"
out.mkdir(parents=True, exist_ok=True)
for f in out.glob("*.der"):
    f.unlink()
lines = []
for i, (n, (der, verdict)) in enumerate(VECTORS.items()):
    fname = f"{i:02d}-{n}.der"
    (out / fname).write_bytes(der)
    lines.append(f"{fname} {verdict}")
(out / "expected.txt").write_text("\n".join(lines) + "\n")
print(f"wrote {len(VECTORS)} vectors to {out}")
