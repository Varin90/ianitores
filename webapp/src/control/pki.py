"""Per-instance issuing CA and server/device identities; no external commands."""

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def pem(value):
    return value.public_bytes(serialization.Encoding.PEM).decode()


def private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def subject_name(name, metadata=None):
    oids = {'organization': NameOID.ORGANIZATION_NAME, 'organizational_unit': NameOID.ORGANIZATIONAL_UNIT_NAME,
            'country': NameOID.COUNTRY_NAME, 'state': NameOID.STATE_OR_PROVINCE_NAME, 'locality': NameOID.LOCALITY_NAME}
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)] +
                     [x509.NameAttribute(oids[k], v) for k, v in sorted((metadata or {}).items())])


def issue(ca, ca_key, name, server=False, *, days=365, subject=None):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(subject_name(name, subject))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(min(now + timedelta(days=days), ca.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return cert, key


def create(instance_id):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Ianitores {instance_id}")])
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
          .sign(key, hashes.SHA256()))
    cert, server_key = issue(ca, key, "server-" + str(instance_id), server=True)
    return {"ca_cert": pem(ca), "ca_key": private(key), "server_cert": pem(cert), "server_key": private(server_key)}


def load(material):
    return (x509.load_pem_x509_certificate(material["ca_cert"].encode()),
            serialization.load_pem_private_key(material["ca_key"].encode(), password=None))


def crl(material, revoked, number, *, days=7):
    ca, key = load(material)
    now = datetime.now(timezone.utc)
    expires = min(now + timedelta(days=days), ca.not_valid_after_utc)
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now - timedelta(seconds=1))
               .next_update(expires).add_extension(x509.CRLNumber(number), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False))
    for item in revoked:
        serial, when = item[:2]
        entry = x509.RevokedCertificateBuilder().serial_number(int(serial, 16)).revocation_date(when)
        if len(item) > 2 and item[2]:
            entry = entry.add_extension(x509.CRLReason(getattr(x509.ReasonFlags, item[2])), False)
        builder = builder.add_revoked_certificate(entry.build())
    return pem(builder.sign(key, hashes.SHA256())), expires
