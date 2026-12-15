| vector | x509lite | expected | OpenSSL d2i_X509 | OpenSSL EXFLAG_INVALID | OpenSSL time check |
|---|---|---|---|---|---|
| 00-san-all-nine-generalname-types.der | accept | accept | accept | no | ok |
| 01-san-edipartyname-without-partyname.der | reject: truncated | reject | accept | yes | ok |
| 02-san-directoryname-trailing-data.der | reject: trailing data | reject | accept | yes | ok |
| 03-baseline.der | accept | accept | accept | no | ok |
| 04-length-non-minimal-long-form.der | reject: bad length encoding | reject | accept | no | ok |
| 05-length-indefinite.der | reject: bad length encoding | reject | reject (wrong tag) | - | - |
| 06-integer-serial-leading-zero.der | reject: bad INTEGER | reject | reject (illegal padding) | - | - |
| 07-integer-serial-empty.der | reject: bad INTEGER | reject | reject (illegal zero content) | - | - |
| 08-integer-serial-negative.der | accept | accept | accept | no | ok |
| 09-integer-serial-21-bytes.der | accept | accept | accept | no | ok |
| 10-integer-serial-22-bytes.der | reject: bad INTEGER | reject | accept | no | ok |
| 11-version-v1-explicit.der | reject: bad version | reject | accept | no | ok |
| 12-version-v1-with-extensions.der | reject: bad version | reject | accept | no | ok |
| 13-version-4.der | reject: bad INTEGER | reject | accept | no | ok |
| 14-boolean-critical-false-explicit.der | reject: bad BOOLEAN | reject | accept | no | ok |
| 15-boolean-not-0xff.der | reject: bad BOOLEAN | reject | accept | no | ok |
| 16-basic-constraints-ca-false-explicit.der | reject: bad BOOLEAN | reject | accept | no | ok |
| 17-extensions-duplicate.der | reject: bad or duplicate extension | reject | accept | yes | ok |
| 18-extensions-empty-sequence.der | reject: bad or duplicate extension | reject | accept | no | ok |
| 19-time-feb-29-non-leap-year.der | reject: bad time | reject | accept | no | invalid |
| 20-time-feb-29-leap-year.der | accept | accept | accept | no | ok |
| 21-time-utctime-without-seconds.der | reject: bad time | reject | reject (utctime is too short) | - | - |
| 22-time-utctime-with-offset.der | reject: bad time | reject | accept | no | ok |
| 23-time-generalized-fraction.der | reject: bad time | reject | accept | no | ok |
| 24-time-generalized-2050.der | accept | accept | accept | no | ok |
| 25-time-hour-24.der | reject: bad time | reject | accept | no | invalid |
| 26-bitstring-unused-bits-8.der | reject: bad BIT STRING | reject | reject (invalid bit string bits left) | - | - |
| 27-bitstring-nonzero-padding.der | reject: bad BIT STRING | reject | accept | no | ok |
| 28-oid-non-minimal-subidentifier.der | reject: bad OBJECT IDENTIFIER | reject | reject (invalid object encoding) | - | - |
| 29-oid-truncated-subidentifier.der | reject: bad OBJECT IDENTIFIER | reject | reject (invalid object encoding) | - | - |
| 30-name-empty-rdn-set.der | reject: bad Name | reject | accept | no | ok |
| 31-name-invalid-utf8.der | reject: bad string | reject | reject (invalid utf8string) | - | - |
| 32-name-utf8-surrogate.der | reject: bad string | reject | reject (invalid utf8string) | - | - |
| 33-name-printablestring-with-at-sign.der | accept | accept | accept | no | ok |
| 34-san-dnsname-non-ascii.der | reject: bad string | reject | accept | no | ok |
| 35-trailing-byte-after-certificate.der | reject: trailing data | reject | reject (reason(0)) | - | - |
| 36-unknown-extension-value-is-opaque.der | accept | accept | accept | no | ok |

37 vectors, 0 with an unexpected x509lite verdict, OpenSSL accepted 19 that strict DER rejects
