"""Disposable PKI generated in memory; no private fixtures in the repository."""

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class PKI:
    def __init__(self, name='Disposable test CA'):
        self.now = datetime.now(timezone.utc)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.crl_number = 0
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.ca = (x509.CertificateBuilder().subject_name(self.name).issuer_name(self.name)
                   .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(self.now - timedelta(minutes=5)).not_valid_after(self.now + timedelta(days=2))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                   .sign(self.key, hashes.SHA256()))

    def issue(self, name, server=False):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(self.name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(self.now - timedelta(minutes=5)).not_valid_after(self.now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
                .sign(self.key, hashes.SHA256()))
        return cert, key

    def crl(self, revoked=(), expired=False):
        self.crl_number += 1
        builder = (x509.CertificateRevocationListBuilder().issuer_name(self.name)
                   .last_update(self.now - (timedelta(days=2) if expired else timedelta(minutes=2)))
                   .next_update(self.now + timedelta(days=-1 if expired else 1))
                   .add_extension(x509.CRLNumber(self.crl_number), False))
        for serial in revoked:
            builder = builder.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(serial)
                                                      .revocation_date(self.now - timedelta(minutes=1)).build())
        return builder.sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

    @staticmethod
    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    @staticmethod
    def private(key):
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()

    def material(self):
        cert, key = self.issue("vpn-server", server=True)
        return {"ca_cert": self.pem(self.ca), "server_cert": self.pem(cert),
                "server_key": self.private(key), "crl": self.crl()}


def desired(material, revision=1, state="running", port=1194, subnet="10.88.0.0/24"):
    return {"revision": revision, "desired_state": state, "config": {
        "port": port, "subnet": subnet, "allowed_destinations": [], "dns_servers": [],
        "max_clients": 32, "keepalive": {"interval": 5, "timeout": 15}, "pki": material}}


def bundle(ident, body, runtime):
    import hashlib
    from ianitores_daemon.openvpn import permitted_config
    config = body.get("config", {})
    material = config.get("pki", {})
    files = {} if body["desired_state"] == "deleted" else {
        "server.conf": permitted_config(ident, config, runtime), "ca.crt": material["ca_cert"],
        "server.crt": material["server_cert"], "server.key": material["server_key"], "crl.pem": material["crl"]}
    if files and config.get('dh_param_bits', 0):
        files['dh.pem'] = material['dh_params']
    if files and config.get('hash_algorithm', 'default') != 'default':
        files['tls-auth.key'] = material['tls_auth']
    return {"manifest": {"bundle_version": 1, "instance_id": ident, "revision": body["revision"],
        "desired_state": body["desired_state"], "restart_id": body.get("restart_id"),
        "network_policy": {k: v for k, v in config.items() if k != "pki"},
        "files": [{"name": n, "bytes": len(v.encode()), "sha256": hashlib.sha256(v.encode()).hexdigest(),
                   "mode": "0600", "private": n.endswith(".key")} for n, v in files.items()]}, "files": files}


async def deliver(supervisor, ident, body):
    from uuid import UUID
    entries = {i: bundle(i, b, supervisor.settings.runtime) for i, b in supervisor.desired.items()}
    entries[ident] = bundle(ident, body, supervisor.settings.runtime)
    return await supervisor.accept_snapshot({"boot_id": supervisor.boot_id, "controller_id": supervisor.controller_id or str(UUID(int=1)),
        "sequence": supervisor.sequence + 1, "instances": list(entries.values())})
