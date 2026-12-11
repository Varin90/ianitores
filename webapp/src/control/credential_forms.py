from django import forms

from .credential_policy import POLICY_FIELDS, canonical_name
from .models import CredentialPolicy
from .credential_lifecycle import REASONS


class BrowserSourceForm(forms.Form):
    mode = forms.ChoiceField(choices=[('internal', 'Internally managed'), ('upload', 'Upload bundle'), ('path', 'Configured path')])
    bundle = forms.FileField(required=False, label='PEM certificate / full chain or combined bundle')
    private_key = forms.FileField(required=False, label='Separate PEM private key (optional)')
    certificate_path = forms.CharField(max_length=512, required=False,
        help_text='Absolute file below /etc/ianitores/https-import, mounted read-only.')
    key_path = forms.CharField(max_length=512, required=False)

    def clean(self):
        data = super().clean()
        for name in ('bundle', 'private_key'):
            if data.get(name) and data[name].size > 256 * 1024:
                self.add_error(name, 'Maximum input size is 256 KiB.')
        if data.get('mode') == 'upload' and not data.get('bundle'):
            self.add_error('bundle', 'Supply a PEM bundle.')
        if data.get('mode') == 'path' and not data.get('certificate_path'):
            self.add_error('certificate_path', 'Supply a mounted certificate path.')
        return data


class CAPolicyForm(forms.ModelForm):
    expected_revision = forms.IntegerField(widget=forms.HiddenInput)
    approved_sans = forms.CharField(required=False, widget=forms.Textarea(attrs={'rows': 3}),
        help_text='One DNS hostname or IP address per line. Existing names require staged replacement to remove.')
    subject = forms.JSONField(required=False, initial=dict,
        help_text='Optional JSON fields: organization, organizational_unit, country, state, locality. Identity names remain fixed.')

    class Meta:
        model = CredentialPolicy
        fields = POLICY_FIELDS
        labels = {'ca_days': 'CA validity (days)', 'deployment_days': 'Browser / control leaf validity (days)',
                  'server_days': 'VPN server validity (days)', 'device_days': 'VPN device validity (days)',
                  'crl_days': 'CRL validity (days)', 'rollout_seconds': 'Rollout window (seconds)',
                  'overlap_seconds': 'Trust overlap (seconds)', 'approved_sans': 'Approved browser SANs'}

    def __init__(self, *args, authority, **kwargs):
        self.authority = authority
        policy = authority.policy
        initial = {f: getattr(policy, f) for f in POLICY_FIELDS}
        initial.update(expected_revision=policy.revision, approved_sans='\n'.join(policy.approved_sans))
        kwargs['initial'] = initial
        # A fresh unsaved policy avoids modifying the existing issuance snapshot.
        kwargs['instance'] = CredentialPolicy(authority=authority, revision=policy.revision + 1)
        super().__init__(*args, **kwargs)
        irrelevant = ('deployment_days',) if authority.scope == 'instance' else ('server_days', 'device_days')
        if authority.scope != 'browser':
            irrelevant += ('approved_sans',)
        for field in irrelevant:
            self.fields[field].disabled = True
            self.fields[field].widget = forms.HiddenInput()

    def clean_approved_sans(self):
        return sorted(set(canonical_name(v.strip()) for v in self.cleaned_data['approved_sans'].splitlines() if v.strip()))

    def clean_subject(self):
        return self.cleaned_data['subject'] or {}


class CredentialActionForm(forms.Form):
    request_id = forms.UUIDField(widget=forms.HiddenInput)
    expected_generation = forms.IntegerField(widget=forms.HiddenInput)
    expected_policy = forms.IntegerField(widget=forms.HiddenInput)
    reason = forms.ChoiceField(required=False, choices=[('', 'Select if revoking'),
        *[(reason, reason.replace('_', ' ').title()) for reason in REASONS]])
    confirm = forms.BooleanField(label='I confirm the affected consumers and trust/profile changes shown above.')
