"""Validate the single issuing CA, leaf and signed, current full CRL."""

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.x509.oid import ExtendedKeyUsageOID

from .config import Invalid


def check(material, previous=None, require_current=True, allowed=None):
    try:
        from .credentials import certs, crls, fingerprint, issued
        authorities = certs(material['ca_cert'])
        if len({ca.subject.rfc4514_string() for ca in authorities}) != len(authorities):
            raise ValueError('OpenVPN requires distinct issuing names for distinct trust entries')
        cert = x509.load_pem_x509_certificate(material["server_cert"].encode())
        key = serialization.load_pem_private_key(material["server_key"].encode(), password=None)
        lists = crls(material['crl'])
        now = datetime.now(timezone.utc)
        issuers = [ca for ca in authorities if issued(cert, ca)]
        if len(issuers) != 1:
            raise ValueError()
        ca = issuers[0]
        for root in authorities:
            root.verify_directly_issued_by(root)
        if allowed is not None and {fingerprint(c) for c in authorities} != allowed:
            raise ValueError()
        if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError()
        usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.key_cert_sign or not usage.crl_sign:
            raise ValueError()
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError()
        if ExtendedKeyUsageOID.SERVER_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError()
        for item in (*authorities, cert):
            if now < item.not_valid_before_utc or (require_current and now >= item.not_valid_after_utc):
                raise ValueError()
        if len(lists) != len(authorities):
            raise ValueError()
        for root in authorities:
            matching = [c for c in lists if c.issuer == root.subject and c.is_signature_valid(root.public_key())]
            if len(matching) != 1:
                raise ValueError()
        for crl in lists:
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
        if public(key.public_key()) != public(cert.public_key()) or any(c.get_revoked_certificate_by_serial_number(cert.serial_number) for c in lists):
            raise ValueError()
        if previous:
            old_authorities = certs(previous['ca_cert'])
            old_lists = crls(previous['crl'])
            if {fingerprint(c) for c in old_authorities} != {fingerprint(c) for c in authorities} and allowed is None:
                raise ValueError()
            if not {r.serial_number for c in old_lists for r in c}.issubset({r.serial_number for c in lists for r in c}):
                raise ValueError()
            for root in authorities:
                for old_crl in old_lists:
                    if old_crl.is_signature_valid(root.public_key()):
                        current = next(c for c in lists if c.is_signature_valid(root.public_key()))
                        if current.last_update_utc < old_crl.last_update_utc:
                            raise ValueError()
                        old_number = old_crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
                        number = current.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
                        if number < old_number or number == old_number and current.fingerprint(hashes.SHA256()) != old_crl.fingerprint(hashes.SHA256()):
                            raise ValueError()
    except Exception:
        # Library errors can contain input fragments; never expose or log them.
        raise Invalid("Invalid, expired, revoked or regressing PKI material") from None
