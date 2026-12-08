"""Validate complete bundles before any privileged side effects."""

import hashlib
import re
from .options import DEFAULTS

from .config import Invalid, fields, instance_id, validate
from .openvpn import permitted_config

NAMES = {"server.conf", "ca.crt", "server.crt", "server.key", "crl.pem"}


def unpack(value, settings):
    fields(value, ("manifest", "files"))
    m, files = value["manifest"], value["files"]
    fields(m, ("bundle_version", "instance_id", "revision", "desired_state", "restart_id", "network_policy", "files"))
    if type(m["bundle_version"]) is not int or m["bundle_version"] != 1:
        raise Invalid("Unsupported bundle version")
    ident = instance_id(m["instance_id"])
    body = {"revision": m["revision"], "desired_state": m["desired_state"]}
    if not isinstance(m['network_policy'], dict):
        raise Invalid('Invalid network policy')
    names = set() if m["desired_state"] == "deleted" else NAMES
    if names and m['network_policy'].get('dh_param_bits', 0):
        names = names | {'dh.pem'}
    if names and m['network_policy'].get('hash_algorithm', 'default') != 'default':
        names = names | {'tls-auth.key'}
    if not isinstance(files, dict) or set(files) != names or not isinstance(m["files"], list) or len(m["files"]) != len(names):
        raise Invalid("Unexpected bundle files")
    seen = set()
    for entry in m["files"]:
        fields(entry, ("name", "bytes", "sha256", "mode", "private"))
        name = entry["name"]
        if not isinstance(name, str) or name not in names or name in seen:
            raise Invalid("Invalid or repeated filename")
        seen.add(name)
        content = files[name]
        if not isinstance(content, str) or not 1 <= len(content.encode()) <= 65536:
            raise Invalid("Invalid file size")
        if (type(entry["bytes"]) is not int or entry["bytes"] != len(content.encode()) or
                entry["sha256"] != hashlib.sha256(content.encode()).hexdigest() or entry["mode"] != "0600" or
                type(entry["private"]) is not bool or entry["private"] != name.endswith(".key")):
            raise Invalid("Manifest mismatch")
    if names:
        if not isinstance(m["network_policy"], dict):
            raise Invalid("Invalid network policy")
        fields(m["network_policy"], ("port", "subnet", "allowed_destinations", "dns_servers", "max_clients", "keepalive"), (*DEFAULTS, 'devices'))
        body["config"] = {**m["network_policy"], "pki": {
            "ca_cert": files["ca.crt"], "server_cert": files["server.crt"],
            "server_key": files["server.key"], "crl": files["crl.pem"]}}
        if 'dh.pem' in files:
            from cryptography.hazmat.primitives import serialization
            try:
                params = serialization.load_pem_parameters(files['dh.pem'].encode())
                numbers = params.parameter_numbers()
                if numbers.p.bit_length() != m['network_policy']['dh_param_bits'] or numbers.g != 2:
                    raise ValueError()
            except Exception:
                raise Invalid('DH parameters do not match configured size') from None
            body['config']['pki']['dh_params'] = files['dh.pem']
        if 'tls-auth.key' in files:
            if not re.fullmatch(r'-----BEGIN OpenVPN Static key V1-----\n(?:[0-9a-f]{32}\n){16}-----END OpenVPN Static key V1-----\n', files['tls-auth.key']):
                raise Invalid('Invalid control authentication key')
            body['config']['pki']['tls_auth'] = files['tls-auth.key']
        if m["restart_id"] is not None:
            body["restart_id"] = m["restart_id"]
    elif m["restart_id"] is not None:
        raise Invalid("Deletion cannot restart")
    validate(body, settings.ports)
    if names and files["server.conf"] != permitted_config(ident, body["config"], settings.runtime):
        raise Invalid("Unsupported configuration or policy mismatch")
    return ident, body
