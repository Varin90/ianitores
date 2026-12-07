"""Validate the single issuing CA, leaf and signed, current full CRL."""

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from .config import Invalid


def check(material, previous=None, require_current=True):
    try:
        ca = x509.load_pem_x509_certificate(material["ca_cert"].encode())
        cert = x509.load_pem_x509_certificate(material["server_cert"].encode())
        key = serialization.load_pem_private_key(material["server_key"].encode(), password=None)
        crl = x509.load_pem_x509_crl(material["crl"].encode())
        now = datetime.now(timezone.utc)
        ca.verify_directly_issued_by(ca)
        cert.verify_directly_issued_by(ca)
        if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError()
        usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.key_cert_sign or not usage.crl_sign:
            raise ValueError()
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError()
        if ExtendedKeyUsageOID.SERVER_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError()
        for item in (ca, cert):
            if now < item.not_valid_before_utc or (require_current and now >= item.not_valid_after_utc):
                raise ValueError()
        if crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
            raise ValueError()
        if crl.next_update_utc is None or now < crl.last_update_utc or (require_current and now >= crl.next_update_utc):
            raise ValueError()
        if any(isinstance(ext.value, (x509.DeltaCRLIndicator, x509.IssuingDistributionPoint)) for ext in crl.extensions):
            raise ValueError()
        for ext in crl.extensions:
            if ext.critical and not isinstance(ext.value, (x509.AuthorityKeyIdentifier, x509.CRLNumber)):
                raise ValueError()
        for revoked in crl:
            for ext in revoked.extensions:
                if not isinstance(ext.value, (x509.CRLReason, x509.InvalidityDate)):
                    raise ValueError()
                if isinstance(ext.value, x509.CRLReason) and ext.value.reason == x509.ReasonFlags.remove_from_crl:
                    raise ValueError()
        public = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if public(key.public_key()) != public(cert.public_key()) or crl.get_revoked_certificate_by_serial_number(cert.serial_number):
            raise ValueError()
        if previous:
            old_ca = x509.load_pem_x509_certificate(previous["ca_cert"].encode())
            old_crl = x509.load_pem_x509_crl(previous["crl"].encode())
            if old_ca.public_bytes(serialization.Encoding.DER) != ca.public_bytes(serialization.Encoding.DER):
                raise ValueError()
            if crl.last_update_utc < old_crl.last_update_utc:
                raise ValueError()
            if not {r.serial_number for r in old_crl}.issubset({r.serial_number for r in crl}):
                raise ValueError()
    except Exception:
        # Library errors can contain input fragments; never expose or log them.
        raise Invalid("Invalid, expired, revoked or regressing PKI material") from None
