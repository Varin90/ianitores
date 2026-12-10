"""Validated future issuance policy, independent of signed validity metadata."""
import ipaddress
import re

from django.core.exceptions import ValidationError

POLICY_FIELDS = ('ca_days', 'deployment_days', 'server_days', 'device_days', 'crl_days',
                 'rollout_seconds', 'overlap_seconds', 'subject', 'approved_sans')


def canonical_name(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValidationError('Enter an IP address or DNS hostname.')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    name = value.lower()
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in name.split('.')):
        raise ValidationError('Use DNS hostnames without wildcards, URLs or ports.')
    return name


def validate_policy(policy):
    errors = {}
    for field, low, high in [('ca_days', 30, 36500), ('deployment_days', 1, 3650),
                             ('server_days', 1, 3650), ('device_days', 1, 3650),
                             ('crl_days', 1, 365), ('rollout_seconds', 60, 604800),
                             ('overlap_seconds', 60, 604800)]:
        value = getattr(policy, field)
        if type(value) is not int or not low <= value <= high:
            errors[field] = f'Enter an integer from {low} through {high}.'
    if not errors:
        leaves = [policy.deployment_days] if policy.authority.scope != 'instance' else [policy.server_days, policy.device_days]
        if max(*leaves, policy.crl_days) * 86400 + policy.rollout_seconds + policy.overlap_seconds + 660 > policy.ca_days * 86400:
            errors['ca_days'] = 'CA validity must cover leaf/CRL validity plus rollout, overlap and clock margin.'
        # Reserve five minutes of skew at each end and at least one scheduler tick.
        shortest = min(policy.ca_days, policy.crl_days, *leaves) * 86400
        if policy.rollout_seconds + policy.overlap_seconds + 660 > shortest / 4:
            errors['overlap_seconds'] = 'Rollout, overlap and clock margin must fit inside the final quarter of validity.'
    subject = policy.subject
    allowed = {'organization', 'organizational_unit', 'country', 'state', 'locality'}
    if (not isinstance(subject, dict) or set(subject) - allowed or any(
            not isinstance(v, str) or not 1 <= len(v) <= 64 or any(ord(c) < 32 for c in v)
            for v in subject.values()) or ('country' in subject and not re.fullmatch('[A-Z]{2}', subject['country']))):
        errors['subject'] = 'Use supported subject fields; country must be two uppercase letters. Identity names are fixed.'
    if not isinstance(policy.approved_sans, list) or len(policy.approved_sans) > 32:
        errors['approved_sans'] = 'Use at most 32 approved DNS/IP names.'
    else:
        try:
            names = [canonical_name(v) for v in policy.approved_sans]
            if names != policy.approved_sans or len(set(names)) != len(names):
                raise ValidationError('Use unique canonical DNS/IP names.')
            if policy.authority.scope != 'browser' and names:
                raise ValidationError('Control and VPN names are bound to their registered identities.')
        except ValidationError as exc:
            errors['approved_sans'] = exc.messages
    if errors:
        raise ValidationError(errors)
