"""Triage a differential finding: revert each byte that differs from the nearest seed and see
which change flips OpenSSL's verdict. Usage: python3 tools/triage.py FINDING SEED"""
import subprocess, sys, tempfile, os

OPENSSL = "/opt/homebrew/opt/openssl@3/bin/openssl"

def ossl_ok(data):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
    r = subprocess.run([OPENSSL, "x509", "-inform", "DER", "-in", f.name, "-noout"],
                       capture_output=True, text=True)
    os.unlink(f.name)
    return r.returncode == 0, (r.stderr.strip().splitlines() or [""])[0]

def lite(data):
    with tempfile.NamedTemporaryFile(delete=False, suffix=".der") as f:
        f.write(data)
    r = subprocess.run(["build/test_corpus", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    return r.stdout.strip().splitlines()[-1]

finding, seed = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
diffs = [i for i in range(min(len(finding), len(seed))) if finding[i] != seed[i]]
print("finding: openssl", ossl_ok(finding))
for i in diffs:
    alt = bytearray(finding); alt[i] = seed[i]
    ok, err = ossl_ok(bytes(alt))
    print(f"revert offset {i} ({finding[i]:#04x} -> {seed[i]:#04x}): openssl ok={ok}")
