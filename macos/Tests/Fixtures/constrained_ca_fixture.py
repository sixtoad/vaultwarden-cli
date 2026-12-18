#!/usr/bin/env python3
"""Synthetic name-constrained server CAs for the companion's SecTrust test.

Each CA is built from `constrained-ca/<variant>.cnf`, which the Rust test
`the_macos_constrained_ca_fixtures_are_this_code_s_configuration` pins to the
exact configuration `server_ca_config` writes, with the same openssl argv and
leaf extensions as `vw-access setup tls` / `--setup-provider-tls`. For each
variant it writes the provider leaf for the CA's own names and leaves the same
CA key signs for other names (a leaked key), plus `manifest.json`:
`[{"variant", "ca", "leaf", "host", "accepted"}]` (DER file names). No
production key is involved.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent / "constrained-ca"
LEAF_EXTENSIONS = (
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
    "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    "subjectAltName={}\n"
)
# variant: (provider SANs, [(host, accepted)] for the provider leaf,
#           [(foreign SAN, host, accepted)] signed by the same CA key)
VARIANTS = {
    "loopback": (
        ["IP:127.0.0.1"],
        [("127.0.0.1", True)],
        [
            ("IP:127.0.0.2", "127.0.0.2", False),
            ("IP:::1", "::1", False),
            ("IP:10.0.0.1", "10.0.0.1", False),
            ("DNS:localhost", "localhost", False),
            ("DNS:example.com", "example.com", False),
        ],
    ),
    "dns": (
        ["DNS:mac.local"],
        [("mac.local", True)],
        [
            ("DNS:other.local", "other.local", False),
            ("DNS:example.com", "example.com", False),
            ("IP:127.0.0.1", "127.0.0.1", False),
            ("IP:192.168.1.20", "192.168.1.20", False),
            # Inside the permitted DNS subtree (RFC 5280).
            ("DNS:vault.mac.local", "vault.mac.local", True),
        ],
    ),
    "companion": (
        ["IP:192.168.1.20", "IP:fd7a:115c:a1e0::1", "DNS:pop-os.lan"],
        [("192.168.1.20", True), ("fd7a:115c:a1e0::1", True), ("pop-os.lan", True)],
        [
            ("IP:192.168.1.21", "192.168.1.21", False),
            ("IP:10.0.0.1", "10.0.0.1", False),
            ("IP:fd7a:115c:a1e0::2", "fd7a:115c:a1e0::2", False),
            ("DNS:other.lan", "other.lan", False),
            ("DNS:pop-os.lan.example.com", "pop-os.lan.example.com", False),
        ],
    ),
}


def provision(root):
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    # The provider's default openssl (LibreSSL on macOS).
    openssl = os.environ.get("OPENSSL", "/usr/bin/openssl")

    def run(*args):
        subprocess.run([openssl, *map(str, args)], cwd=root, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    manifest = []
    serial = 1000
    for variant, (sans, own, foreign) in VARIANTS.items():
        ca = f"{variant}-ca"
        (root / f"{ca}.cnf").write_text((HERE / f"{variant}.cnf").read_text())
        run("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256", "-days", "3650",
            "-config", f"{ca}.cnf", "-keyout", f"{ca}.key", "-out", f"{ca}.pem")
        run("x509", "-in", f"{ca}.pem", "-outform", "DER", "-out", f"{ca}.der")
        leaves = [(f"{variant}-provider", ",".join(sans), own)]
        leaves += [(f"{variant}-foreign-{i}", san, [(host, ok)])
                   for i, (san, host, ok) in enumerate(foreign)]
        for leaf, san, hosts in leaves:
            serial += 1
            (root / f"{leaf}.ext").write_text(LEAF_EXTENSIONS.format(san))
            run("req", "-new", "-newkey", "rsa:3072", "-nodes", "-sha256",
                "-subj", "/CN=vaultwarden-accessd provider",
                "-keyout", f"{leaf}.key", "-out", f"{leaf}.csr")
            run("x509", "-req", "-sha256", "-in", f"{leaf}.csr", "-CA", f"{ca}.pem",
                "-CAkey", f"{ca}.key", "-set_serial", serial, "-days", "30",
                "-extfile", f"{leaf}.ext", "-out", f"{leaf}.pem")
            run("x509", "-in", f"{leaf}.pem", "-outform", "DER", "-out", f"{leaf}.der")
            for host, ok in hosts:
                manifest.append({"variant": variant, "ca": f"{ca}.der", "leaf": f"{leaf}.der",
                                 "san": san, "host": host, "accepted": ok})
    (root / "manifest.json").write_text(json.dumps(manifest))
    for path in root.iterdir():
        os.chmod(path, 0o600)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: constrained_ca_fixture.py DIRECTORY")
    provision(Path(sys.argv[1]))
