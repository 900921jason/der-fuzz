"""Empirically map which universal tags OpenSSL accepts for a Name attribute value.
Takes a certificate whose subject CN is 'www' (UTF8String) and rewrites that one tag byte."""
import subprocess, sys, tempfile, os
OPENSSL = "/opt/homebrew/opt/openssl@3/bin/openssl"
der = open(sys.argv[1], "rb").read()
needle = bytes([0x55, 0x04, 0x03, 0x0c, 0x03]) + b"www"   # OID cn, UTF8String len 3, "www"
pos = der.rfind(needle)   # subject comes after issuer; leaf CN is 'www'
assert pos > 0, "CN=www not found"
tag_at = pos + 3
for constructed in (0, 0x20):
    ok = []
    for t in range(1, 31):
        b = bytearray(der); b[tag_at] = t | constructed
        with tempfile.NamedTemporaryFile(delete=False) as f: f.write(b)
        r = subprocess.run([OPENSSL, "x509", "-inform", "DER", "-in", f.name, "-noout"],
                           capture_output=True, text=True)
        os.unlink(f.name)
        reason = "ok" if r.returncode == 0 else ("wrong tag" if "wrong tag" in r.stderr else
                 "not universal" if "not universal" in r.stderr else "other")
        if reason == "ok": ok.append(t)
        elif reason != "wrong tag": print(f"  tag {t | constructed:#04x}: {reason}: "
                                           f"{[l for l in r.stderr.splitlines() if 'error:' in l][:1]}")
    print(("constructed" if constructed else "primitive"), "tags accepted:", ok)
