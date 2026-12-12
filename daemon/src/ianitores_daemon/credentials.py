"""Owner-bound durable TLS generations and bounded trust transitions."""
import asyncio
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
import re
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from .config import Conflict, Invalid, fields, integer, instance_id
from .state import atomic_write, canonical


def certs(pem):
    values = x509.load_pem_x509_certificates(pem.encode())
    if not 1 <= len(values) <= 2 or len({fingerprint(v) for v in values}) != len(values):
        raise ValueError('Bounded unique trust required')
    return values


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def crls(pem):
    return [x509.load_pem_x509_crl(block.encode()) for block in
            re.findall(r'-----BEGIN X509 CRL-----[\s\S]*?-----END X509 CRL-----', pem)]


def check_crls(roots, pem, previous=''):
    parsed, old = crls(pem), crls(previous)
    if len(parsed) != len(roots):
        raise ValueError('One full CRL per issuer required')
    now = datetime.now(timezone.utc)
    for ca in roots:
        matching = [c for c in parsed if c.issuer == ca.subject and c.is_signature_valid(ca.public_key())]
        if len(matching) != 1:
            raise ValueError('Invalid CRL issuer')
        c = matching[0]
        number = c.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        if not c.next_update_utc or not c.last_update_utc <= now < c.next_update_utc:
            raise ValueError('Expired CRL')
        for item in c:
            for ext in item.extensions:
                if isinstance(ext.value, x509.CRLReason) and ext.value.reason == x509.ReasonFlags.remove_from_crl:
                    raise ValueError('Revocation removal forbidden')
        for prior in old:
            if prior.issuer == ca.subject and prior.is_signature_valid(ca.public_key()):
                old_number = prior.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
                if (number < old_number or c.last_update_utc < prior.last_update_utc or
                        number == old_number and c.fingerprint(hashes.SHA256()) != prior.fingerprint(hashes.SHA256()) or
                        not {i.serial_number for i in prior}.issubset({i.serial_number for i in c})):
                    raise ValueError('Regressing CRL')
    return parsed


def issued(cert, ca):
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except Exception:
        return False


class Credentials:
    def token_report(self):
        return {'generation': self.owner.get('token_rotation', {}).get('generation', 1),
                'boot_id': self.supervisor.boot_id}

    def token_allowed(self, authorization):
        if hmac.compare_digest(authorization.encode(), ('Bearer ' + self.owner['token']).encode()):
            return True
        rotation = self.owner.get('token_rotation')
        return bool(rotation and datetime.now(timezone.utc) < datetime.fromisoformat(rotation['deadline']) and
                    hmac.compare_digest(authorization.encode(), ('Bearer ' + rotation['previous']).encode()))

    async def accept_token(self, body):
        fields(body, ('boot_id', 'generation', 'token', 'deadline'))
        integer(body['generation'], 2, 2**53 - 1)
        if not isinstance(body['token'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', body['token']):
            raise ValueError('Invalid token')
        deadline = datetime.fromisoformat(body['deadline'])
        async with self.lock, self.supervisor.lock:
            if getattr(self.supervisor, 'package_commit', False):
                raise Conflict('Package commit in progress')
            if self.supervisor.revoked or self.supervisor.closing or body['boot_id'] != self.supervisor.boot_id:
                raise Conflict('Owner boot unavailable')
            prior = self.owner.get('token_rotation', {})
            generation = prior.get('generation', 1)
            if body['generation'] == generation:
                if body['token'] != self.owner['token'] or body['deadline'] != prior['deadline']:
                    raise Conflict('Changed token retry')
                return
            remaining = (deadline - datetime.now(timezone.utc)).total_seconds()
            if body['generation'] != generation + 1 or not 0 < remaining <= 86400:
                raise Conflict('Stale token generation or deadline')
            if prior and datetime.now(timezone.utc) < datetime.fromisoformat(prior['deadline']):
                raise Conflict('Previous overlap remains')
            owner = {**self.owner, 'token': body['token'],
                     'state_token': self.owner.get('state_token', self.owner['token']),
                     'token_rotation': {'generation': body['generation'], 'deadline': body['deadline'], 'previous': self.owner['token']}}
            try:
                atomic_write(self.path, canonical(owner))
            except Exception:
                self.supervisor.closing = True
                raise Invalid('Token storage unavailable', 'storage_unavailable') from None
            self.owner.clear()
            self.owner.update(owner)
            self.supervisor.settings = replace(self.supervisor.settings, peer_token=body['token'])

    def __init__(self, owner, supervisor, path):
        self.owner, self.supervisor, self.path = owner, supervisor, Path(path)
        self.reload = None
        self.lock = asyncio.Lock()
        self.state = owner.get('lifecycle')
        if self.state:
            self.validate(self.state, loading=True)
        supervisor.credentials = self

    def report(self):
        return {'revision': self.state['revision'] if self.state else 0,
                'digest': self.state['digest'] if self.state else '',
                'server_fingerprint': fingerprint(x509.load_pem_x509_certificate(self.owner['cert'].encode())),
                'management_url': self.owner['webapp_url']}

    def validate(self, value, previous=None, loading=False):
        fields(value, ('revision', 'controller_id', 'daemon_id', 'cert', 'key', 'control_ca', 'control_crl',
                       'webapp_ca', 'webapp_url', 'webapp_fingerprint', 'trust_deadline', 'retiring_control', 'retiring_browser', 'instances', 'digest'))
        integer(value['revision'], 1, 2**53 - 1)
        instance_id(value['controller_id'])
        if value['daemon_id'] != self.owner['daemon_id']:
            raise ValueError('Wrong owner registration')
        from .enrollment import origin
        if value['webapp_url']:
            origin(value['webapp_url'])
        if not re.fullmatch('[0-9a-f]{64}', value['webapp_fingerprint']):
            raise ValueError('Invalid management certificate pin')
        for name in ('cert', 'key', 'control_ca', 'control_crl', 'webapp_ca'):
            if not isinstance(value[name], str) or len(value[name]) > 65536:
                raise ValueError('Invalid credential size')
        expected = hashlib.sha256(canonical({k: v for k, v in value.items() if k != 'digest'})).hexdigest()
        if value['digest'] != expected:
            raise ValueError('Credential digest mismatch')
        roots = certs(value['control_ca'])
        browser = certs(value['webapp_ca']) if value['webapp_ca'] else []
        for root in [*roots, *browser]:
            root.verify_directly_issued_by(root)
            if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError('Invalid authority')
        cert = x509.load_pem_x509_certificate(value['cert'].encode())
        key = serialization.load_pem_private_key(value['key'].encode(), password=None)
        public = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if public(cert.public_key()) != public(key.public_key()):
            raise ValueError('Server key mismatch')
        if ExtendedKeyUsageOID.SERVER_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError('Wrong TLS purpose')
        old_cert = x509.load_pem_x509_certificate(self.owner['cert'].encode())
        if cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value != old_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value:
            raise ValueError('Approved daemon endpoint names changed')
        if not any(issued(cert, ca) for ca in roots):
            raise ValueError('Untrusted server certificate')
        if not loading:
            now = datetime.now(timezone.utc)
            if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
                raise ValueError('Expired server certificate')
            values = check_crls(roots, value['control_crl'], previous['control_crl'] if previous else '')
            if any(c.get_revoked_certificate_by_serial_number(cert.serial_number) for c in values if c.issuer == cert.issuer):
                raise ValueError('Revoked server certificate')
        deadline = datetime.fromisoformat(value['trust_deadline']) if value['trust_deadline'] else None
        for name, trusted in (('retiring_control', roots), ('retiring_browser', browser)):
            if (not isinstance(value[name], list) or len(value[name]) > 1 or
                    not set(value[name]).issubset({fingerprint(c) for c in trusted})):
                raise ValueError('Invalid retiring trust')
        if (value['retiring_control'] or value['retiring_browser']) and deadline is None:
            raise ValueError('Retiring trust requires deadline')
        if not isinstance(value['instances'], dict) or len(value['instances']) > 256:
            raise ValueError('Unbounded instance trust')
        for ident, transition in value['instances'].items():
            instance_id(ident)
            fields(transition, ('authorities', 'retiring', 'deadline'))
            allowed = transition['authorities']
            if (not isinstance(allowed, list) or not 1 <= len(allowed) <= 2 or len(set(allowed)) != len(allowed) or
                    any(not re.fullmatch('[0-9a-f]{64}', c) for c in allowed) or
                    not isinstance(transition['retiring'], list) or not set(transition['retiring']).issubset(allowed)):
                raise ValueError('Invalid instance trust transition')
            if transition['deadline']:
                datetime.fromisoformat(transition['deadline'])
            elif transition['retiring']:
                raise ValueError('Missing trust deadline')
        if previous:
            if value['controller_id'] != previous['controller_id'] or set(previous['instances']) - set(value['instances']):
                raise ValueError('Owner or instance trust history removed')

    def current_roots(self, kind):
        pem = self.state['control_ca' if kind == 'control' else 'webapp_ca'] if self.state else self.owner['ca' if kind == 'control' else 'webapp_ca']
        roots = certs(pem) if pem else []
        if self.state and self.state['trust_deadline'] and datetime.now(timezone.utc) >= datetime.fromisoformat(self.state['trust_deadline']):
            retiring = set(self.state['retiring_control' if kind == 'control' else 'retiring_browser'])
            roots = [c for c in roots if fingerprint(c) not in retiring]
        return roots

    def peer_allowed(self, der):
        cert = x509.load_der_x509_certificate(der)
        now = datetime.now(timezone.utc)
        roots = self.current_roots('control')
        if (not cert.not_valid_before_utc <= now < cert.not_valid_after_utc or
                not any(issued(cert, c) and c.not_valid_before_utc <= now < c.not_valid_after_utc for c in roots)):
            return False
        if self.state:
            values = [c for c in crls(self.state['control_crl']) if any(c.is_signature_valid(root.public_key()) for root in roots)]
            check_crls(roots, '\n'.join(c.public_bytes(serialization.Encoding.PEM).decode() for c in values))
            if any(c.get_revoked_certificate_by_serial_number(cert.serial_number) for c in values if c.issuer == cert.issuer):
                return False
        return True

    def tls(self):
        from .api import tls_context
        for name, value in (('server.crt', self.owner['cert']), ('server.key', self.owner['key']), ('control-ca.crt', self.owner['ca'])):
            atomic_write(self.path.parent / name, value.encode())
        settings = self.supervisor.settings
        if self.state:
            roots = self.current_roots('control')
            path = self.path.parent / 'control-trust.pem'
            active_crls = [c for c in crls(self.state['control_crl']) if any(c.is_signature_valid(ca.public_key()) for ca in roots)]
            atomic_write(path, (''.join(c.public_bytes(serialization.Encoding.PEM).decode() for c in roots) +
                               ''.join(c.public_bytes(serialization.Encoding.PEM).decode() for c in active_crls)).encode())
            settings = replace(settings, ca=str(path))
            if not roots:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version, context.verify_mode = ssl.TLSVersion.TLSv1_2, ssl.CERT_REQUIRED
                context.load_cert_chain(settings.cert, settings.key)
                return context
        context = tls_context(settings)
        if self.state:
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
        return context

    async def run(self):
        expired = None
        while not self.supervisor.closing:
            if self.state and self.state['trust_deadline'] and self.state['digest'] != expired:
                if datetime.now(timezone.utc) >= datetime.fromisoformat(self.state['trust_deadline']):
                    if self.reload:
                        await self.reload(self.tls())
                    expired = self.state['digest']
            await asyncio.sleep(.5)

    async def accept(self, body):
        fields(body, ('boot_id', 'credentials'))
        value = body['credentials']
        async with self.lock, self.supervisor.lock:
            if getattr(self.supervisor, 'package_commit', False):
                raise Conflict('Package commit in progress')
            if self.supervisor.revoked or self.supervisor.closing:
                raise Conflict('Owner registration is not available')
            if body['boot_id'] != self.supervisor.boot_id:
                raise Conflict('Stale credential delivery boot')
            self.validate(value, self.state)
            if self.supervisor.controller_id not in (None, value['controller_id']):
                raise Conflict('Controller identity changed')
            old_revision = self.state['revision'] if self.state else 0
            if value['revision'] < old_revision or value['revision'] == old_revision and value['digest'] != self.state['digest']:
                raise Conflict('Stale or changed credential retry')
            if value['revision'] != old_revision:
                if value['webapp_url'] and value['webapp_url'] != self.owner['webapp_url']:
                    await self.verify_origin(value)
                owner = {**self.owner, 'cert': value['cert'], 'key': value['key'], 'ca': value['control_ca'],
                         'webapp_ca': value['webapp_ca'], 'webapp_url': value['webapp_url'] or self.owner['webapp_url'],
                         'trust_generation': value['revision'] + 1, 'lifecycle': value}
                try:
                    atomic_write(self.path, canonical(owner))
                except Exception:
                    self.supervisor.closing = True
                    raise Invalid('Credential storage unavailable', 'storage_unavailable') from None
                self.owner.clear()
                self.owner.update(owner)
                self.state = value
                self.supervisor.settings = replace(self.supervisor.settings, trust_generation=value['revision'] + 1)
            if self.reload:
                await self.reload(self.tls())
            else:
                self.tls()
            return self.report()

    async def verify_origin(self, value):
        from urllib.parse import urlsplit
        parsed = urlsplit(value['webapp_url'])
        context = ssl.create_default_context(cadata=value['webapp_ca'] or None)
        async with asyncio.timeout(5):
            reader, writer = await asyncio.open_connection(parsed.hostname, parsed.port or 443,
                ssl=context, server_hostname=parsed.hostname)
            try:
                peer = writer.get_extra_info('ssl_object').getpeercert(binary_form=True)
                if hashlib.sha256(peer).hexdigest() != value['webapp_fingerprint']:
                    raise ValueError('Management endpoint key is not the approved owner')
                writer.write(('GET /login/ HTTP/1.1\r\nHost: ' + parsed.netloc + '\r\nConnection: close\r\n\r\n').encode())
                await writer.drain()
                status = await reader.readline()
                if not status.startswith((b'HTTP/1.1 200 ', b'HTTP/1.0 200 ')):
                    raise ValueError('Replacement management interface unavailable')
            finally:
                writer.close()
                await writer.wait_closed()

    def instance_trust(self, ident, historical=False):
        value = self.state['instances'].get(ident) if self.state else None
        if value is None:
            return None
        allowed = set(value['authorities'])
        if not historical and value['deadline'] and datetime.now(timezone.utc) >= datetime.fromisoformat(value['deadline']):
            allowed -= set(value['retiring'])
        return allowed
