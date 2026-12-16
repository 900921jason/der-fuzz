# der-fuzz

A strict, allocation-free DER / X.509 certificate parser in C (`src/x509lite.c`, ~600 lines),
fuzzed with libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer, and **differentially
fuzzed against OpenSSL 3.6**: any input that x509lite accepts but OpenSSL rejects, or where both
accept but extract different fields, is a finding.

## Results

| | |
|---|---|
| Real certificates | **223/223** (208 system/Homebrew roots + 15 ML-DSA/RSA/ECDSA certs from [pq-mini-ca](https://github.com/900921jason/pq-mini-ca)): both parsers accept, every extracted field equal |
| Differential fuzzing | **12 findings, all fixed**, each kept as a regression input in `tests/regress/` |
| Memory-safety fuzzing | final code: **203,904,619 executions in 25 min (≈136k/s), 0 crashes, 0 sanitizer reports**; an earlier version ran 124M executions with the same result |
| Final differential run | after the 12th fix: **52,628,922 executions in 30 min, 0 new findings** (differential runs are ~5× slower: every input is also parsed by OpenSSL) |
| Edge-case vectors | 37 hand-built certificates; OpenSSL's `d2i_X509` accepts **19** that strict DER rejects — [results/edge_vectors.md](results/edge_vectors.md) |
| Coverage | 92.0% lines, 87.9% branches of `x509lite.c` (corpus + vectors, `llvm-cov`) |

## The 12 differential findings

Every one was a place where my parser was *more lenient* than OpenSSL — the dangerous
direction, because two parsers that disagree about a certificate can disagree about who it
names. Found in this order:

| # | input | OpenSSL said | fix in x509lite |
|---|---|---|---|
| 1 | invalid UTF-8 in a subject UTF8String | `invalid utf8string` | validate UTF-8 (RFC 3629: no overlongs, surrogates, > U+10FFFF) |
| 2 | context-class tag as a Name attribute value | `mstring not universal` | universal class only |
| 3 | universal tag outside the DirectoryString set | `mstring wrong tag` | explicit allow-list, measured to be a subset of OpenSSL's (`tools/probe_name_tags.py`) |
| 4 | EOC (tag 0x00) as algorithm parameters | `unexpected eoc` | reject tag 0 everywhere: it only exists in BER |
| 5 | constructed universal tag 11 as parameters | `too long` | no constructed forms except SEQUENCE/SET |
| 6 | bad unused-bits octet in issuerUniqueID `[1]` | `invalid bit string bits left` | BIT STRING rules for IMPLICIT unique IDs |
| 7 | private-class tag inside subjectAltName | (SAN undecodable) | full GeneralName CHOICE validation |
| 8 | zero-length ENUMERATED as parameters | `illegal zero content` | INTEGER rules for ENUMERATED |
| 9 | UniversalString with code points > U+10FFFF | `illegal characters` | UCS-4 code point validation |
| 10 | 10-character UTCTime inside parameters | `utctime is too short` | same strict time parser for times inside ANY |
| 11 | primitive SEQUENCE as parameters | `type not constructed` | SEQUENCE/SET must be constructed |
| 12 | garbage inside SAN ediPartyName `[5]` | (SAN undecodable) | EDIPartyName structure check |

Findings 7 and 12 are the most security-relevant: OpenSSL could not decode the
subjectAltName at all, while x509lite returned the dNSNames in it. A relying party using one
parser for name-constraint checks and another for hostname checks would see different names
for the same certificate. EDIPartyName and X.400 addresses are also where OpenSSL itself has
had CVEs (CVE-2020-1971, NULL dereference; CVE-2023-0286, type confusion).

## Where OpenSSL is more lenient than DER

`results/edge_vectors.md` lists 37 vectors. Accepted by `d2i_X509` although not DER: non-minimal
long-form length, explicit `version v1`, version 4, explicit `critical FALSE`, BOOLEAN 0x01,
`cA FALSE` encoded explicitly, empty extensions sequence, duplicate extensions, 22-byte serial,
29 February 2025, hour 24, UTCTime with offset, GeneralizedTime with fraction, non-zero BIT
STRING padding, empty RDN, non-ASCII dNSName, two malformed SAN entries.
Parsing is only the first gate: OpenSSL later flags duplicate extensions and the malformed SANs
(`EXFLAG_INVALID`) and the two impossible dates (`ASN1_TIME_check`); the table shows both
columns, so the other 14 pass those checks as well. Whether `openssl verify` rejects them for
another reason was not tested.

## How to run

Needs Homebrew `llvm` (libFuzzer), `lld`, `openssl@3`.

```bash
make                         # fuzzers + tests (clang 23, -Werror, ASan+UBSan)
./tools/make_seeds.sh        # seed corpus (PQC certificates need pq-mini-ca cloned next to this repo)
make test                    # real certs + regressions vs OpenSSL, edge vectors
build/fuzz_parse corpus/parse corpus/seeds -max_len=16384 -max_total_time=600
./tools/diff_round.sh 600    # differential round; prints OpenSSL's reason for a finding
python3 tools/edge_vectors.py && build/test_vectors tests/vectors
```

Build note: Homebrew clang 23 objects are rejected by Apple's ld-1167 (`invalid r_symbolnum`),
and an older `ld` from Anaconda on `PATH` cannot read the SDK stubs, so the Makefile links with
`ld64.lld`. libFuzzer's RSS thread is reported by LeakSanitizer on macOS; runs use
`-rss_limit_mb=0` so leak detection stays on for the code under test.

## Scope

x509lite parses structure and extracts version, serial, algorithms, names, validity, key,
signature, basicConstraints, keyUsage and dNSNames. It does not verify signatures, build
chains or interpret most extensions — that is what pq-mini-ca's validator does.
