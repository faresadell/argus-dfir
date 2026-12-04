"""One-shot, runs as root before the stack starts (compose service `prepare`).

1. Internal TLS: creates a private CA and server certificates for `db` and `api` (once; kept in the `tls` volume). Keys never leave the
   volume and are readable only by the service that uses them (postgres uid 999, argus uid 10001), mode 0400.
2. Secrets: reads the operator's secret files from /in (deploy/docker/secrets, created by init-secrets.sh) and gives each service ONLY
   what it needs, in its own volume, owned by its user, mode 0400:
     api        db_url (argus_api_svc)
     runner     db_url (argus_runner_svc: argus_worker + argus_runner), runner_password
     bootstrap  db_url (argus_api_svc), admin_password, runner_password
     migrate    db_owner_password, db_api_password, db_worker_password, db_runner_password
Nothing is printed except file names.
"""
import datetime
import ipaddress
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ARGUS_UID, PG_UID = 10001, 999
IN, TLS, OUT = Path("/in"), Path("/tls"), Path("/out")


def write(path: Path, data: bytes, uid: int, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chown(tmp, uid, uid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    print(f"prepare: wrote {path}")


def key_pem(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def issue(ca_key, ca_cert, cn: str, sans: list, days: int):
    k = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    alt = [x509.DNSName(s) for s in sans] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(ca_cert.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName(alt), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False, data_encipherment=False,
                                      key_agreement=True, key_cert_sign=False, crl_sign=False, encipher_only=False,
                                      decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
         .sign(ca_key, hashes.SHA256()))
    return k, c


def tls() -> None:
    if (TLS / "ca.crt").exists() and (TLS / "api.key").exists() and (TLS / "db.key").exists():
        print("prepare: internal TLS material exists; kept")
        return
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ARGUS internal CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    write(TLS / "ca.crt", ca.public_bytes(serialization.Encoding.PEM), 0, 0o444)
    for svc, uid in (("api", ARGUS_UID), ("db", PG_UID)):
        k, c = issue(ca_key, ca, svc, [svc, "localhost"], 825)
        write(TLS / f"{svc}.crt", c.public_bytes(serialization.Encoding.PEM), 0, 0o444)
        write(TLS / f"{svc}.key", key_pem(k), uid, 0o400)
    # The CA key is not needed after issuance and is not kept: re-issuing means a new CA (delete the volume).


def secret(name: str) -> str:
    p = IN / name
    if not p.is_file():
        sys.exit(f"prepare: missing secret file {name}: run deploy/docker/init-secrets.sh first")
    v = p.read_text().strip()
    if len(v) < 16:
        sys.exit(f"prepare: secret {name} is shorter than 16 characters")
    return v


def url(role: str, pw: str) -> bytes:
    return f"postgresql://{role}:{pw}@db:5432/argus?sslmode=verify-full&sslrootcert=/run/argus-tls/ca.crt\n".encode()


def main() -> None:
    tls()
    api_pw, rn_pw = secret("db_api_password"), secret("db_runner_password")
    write(OUT / "api" / "db_url", url("argus_api_svc", api_pw), ARGUS_UID, 0o400)
    write(OUT / "runner" / "db_url", url("argus_runner_svc", rn_pw), ARGUS_UID, 0o400)
    write(OUT / "runner" / "runner_password", secret("runner_password").encode() + b"\n", ARGUS_UID, 0o400)
    write(OUT / "bootstrap" / "db_url", url("argus_api_svc", api_pw), ARGUS_UID, 0o400)
    write(OUT / "bootstrap" / "admin_password", secret("admin_password").encode() + b"\n", ARGUS_UID, 0o400)
    write(OUT / "bootstrap" / "runner_password", secret("runner_password").encode() + b"\n", ARGUS_UID, 0o400)
    for n in ("db_owner_password", "db_api_password", "db_worker_password", "db_runner_password"):
        write(OUT / "migrate" / n, secret(n).encode() + b"\n", 0, 0o400)
    write(OUT / "db" / "db_owner_password", secret("db_owner_password").encode() + b"\n", PG_UID, 0o400)
    for d in ("api", "runner", "bootstrap"):
        os.chown(OUT / d, ARGUS_UID, ARGUS_UID); os.chmod(OUT / d, 0o500)
    os.chown(OUT / "db", PG_UID, PG_UID); os.chmod(OUT / "db", 0o500)
    os.chmod(OUT / "migrate", 0o500)


if __name__ == "__main__":
    main()
