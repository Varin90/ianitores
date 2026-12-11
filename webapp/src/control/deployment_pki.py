"""Browser and control authorities with explicit TLS purpose and SAN identities."""
import ipaddress
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .pki import pem, private, load, subject_name


def authority(name):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256()))
    return {'ca_cert': pem(cert), 'ca_key': private(key)}


def issue(material, names, *, server=True, days=90, subject=None):
    ca, issuer = load(material)
    names = sorted(set(names))
    if not names:
        raise ValueError('TLS identity requires names')
    sans = []
    for name in names:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            sans.append(x509.DNSName(name))
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
        .subject_name(subject_name(names[0], subject))
        .issuer_name(ca.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(min(now + timedelta(days=days), ca.not_valid_after_utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server
                                           else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(issuer, hashes.SHA256()))
    return {'cert': pem(cert), 'key': private(key)}


def initial_credentials(hostname):
    browser = authority('Ianitores browser authority')
    control = authority('Ianitores control authority')
    return {'browser_ca': browser, 'control_ca': control,
            'browser': issue(browser, [hostname, 'webapp', 'localhost']),
            'controller': issue(control, ['ianitores-webapp'], server=False)}


def validate_credentials(credentials, hostname):
    now = datetime.now(timezone.utc)
    for purpose, authority_name, name, server in (
            ('browser', 'browser_ca', hostname, True),
            ('controller', 'control_ca', 'ianitores-webapp', False)):
        if purpose == 'browser' and credentials.get('browser_trust'):
            from .browser_source import validate
            validate(credentials['browser']['cert'].encode(), credentials['browser']['key'].encode(), names=[hostname])
            continue
        ca = x509.load_pem_x509_certificate(credentials[authority_name]['ca_cert'].encode())
        cert = x509.load_pem_x509_certificate(credentials[purpose]['cert'].encode())
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_private_key(credentials[purpose]['key'].encode(), password=None)
        cert.verify_directly_issued_by(ca)
        public = lambda value: value.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if public(cert.public_key()) != public(key.public_key()):
            raise ValueError('Credential key mismatch')
        for item in (cert, ca):
            if not item.not_valid_before_utc <= now < item.not_valid_after_utc:
                raise ValueError('Deployment TLS requires renewal')
        usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        if usage not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError('Wrong deployment TLS purpose')
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        try:
            matches = ipaddress.ip_address(name) in sans.get_values_for_type(x509.IPAddress)
        except ValueError:
            matches = name in sans.get_values_for_type(x509.DNSName)
        if not matches:
            raise ValueError('Configured hostname requires explicit certificate replacement')
