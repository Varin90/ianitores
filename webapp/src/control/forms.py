import ipaddress
import re

from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model, password_validation
from django.core.exceptions import ValidationError

from .models import Instance, VPNGroup, VPNUser, Daemon
from .options import DEFAULTS, CIPHERS, options, validate_options, pools, overlaps


def network(value):
    try:
        result = ipaddress.IPv4Network(value, strict=True)
        if str(result) != value:
            raise ValueError()
        return result
    except (ValueError, TypeError):
        raise ValidationError("Enter a canonical IPv4 network, such as 10.88.0.0/24.", code='subnet') from None


def validate_configuration(config):
    try:
        validate_options(config)
    except ValueError as exc:
        raise ValidationError(str(exc), code=getattr(exc, 'field', None)) from None
    subnet = network(config["subnet"])
    if not any(subnet.subnet_of(ipaddress.IPv4Network(n)) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) or not 16 <= subnet.prefixlen <= 28:
        raise ValidationError("VPN subnet must be RFC 1918 private IPv4, /16 through /28.", code='subnet')
    low, high = map(int, settings.ALLOWED_UDP_PORTS.split("-"))
    if not low <= config["port"] <= high:
        raise ValidationError(f"Port must be in the published range {low}-{high}; publish the selected protocol in Docker.", code='port')
    if not 1 <= config["max_clients"] <= min(1024, subnet.num_addresses - 3):
        raise ValidationError("Client limit exceeds subnet capacity.", code='max_clients')
    if len(config["allowed_destinations"]) > 32 or len(config["dns_servers"]) > 4:
        raise ValidationError("Use at most 32 destinations and four DNS servers.",
                              code='allowed_destinations' if len(config['allowed_destinations']) > 32 else 'dns_servers')
    for dest in config["allowed_destinations"]:
        try:
            route = ipaddress.ip_network(dest, strict=True)
        except (ValueError, TypeError):
            raise ValidationError('Enter a canonical destination network.', code='allowed_destinations') from None
        if str(route) != dest or (route.version == 6 and not config.get('enable_ipv6', False)):
            raise ValidationError('IPv6 destinations require Enable IPv6.', code='enable_ipv6')
        if route.prefixlen == 0 or any(overlaps(route, p) for p in pools(config)) or any(overlaps(route, ipaddress.ip_network(n)) for n in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", '::/128', '::1/128', 'fe80::/10', 'ff00::/8')):
            raise ValidationError("Destinations must exclude the VPN subnet, default route and special-use ranges.", code='allowed_destinations')
    for dns in config["dns_servers"]:
        try:
            addr = ipaddress.ip_address(dns)
        except ValueError:
            raise ValidationError("DNS servers must be IPv4 addresses.", code='dns_servers') from None
        if str(addr) != dns or not any(addr.version == ipaddress.ip_network(n).version and addr in ipaddress.ip_network(n) for n in config["allowed_destinations"]):
            raise ValidationError("DNS servers must lie within an approved destination.", code='dns_servers')
    keepalive = config["keepalive"]
    if not 5 <= keepalive["interval"] <= 120 or not 15 <= keepalive["timeout"] <= 600 or keepalive["timeout"] < 3 * keepalive["interval"]:
        raise ValidationError("Keepalive timeout must be at least three intervals (5-120s interval, 15-600s timeout).", code='keepalive_timeout')


class ActivityFilterForm(forms.Form):
    actor = forms.CharField(max_length=150, required=False)
    resource = forms.CharField(max_length=160, required=False)
    action = forms.CharField(max_length=80, required=False)
    date = forms.DateField(label='Date (UTC)', required=False, input_formats=['%Y-%m-%d'],
                           widget=forms.DateInput(format='%Y-%m-%d', attrs={'type': 'date'}))


class InstanceForm(forms.Form):
    # Layout is independent of the wire defaults and partial-update semantics.
    sections = (
        ('General', ('name', 'daemon', 'description'), ()),
        ('Network', ('endpoint', 'subnet', 'protocol', 'port'), ('bind_address', 'enable_ipv6', 'multihome')),
        ('Routing and access', ('allowed_destinations', 'max_clients'),
         ('allow_multiple_devices', 'max_devices', 'inter_client_routing', 'allow_attached_network_routing')),
        ('DNS', ('dns_servers',), ('dns_search_domain', 'block_outside_dns')),
        ('Authentication and encryption', (), ('encryption_cipher', 'dh_param_bits', 'hash_algorithm')),
        ('Performance', ('keepalive_interval', 'keepalive_timeout'),
         ('tunnel_mtu', 'mss_mtu', 'fragment_mtu', 'debug_output')),
    )

    daemon = forms.ModelChoiceField(queryset=Daemon.objects.none(), help_text='Host assignment is fixed after creation. Retire and recreate to use a different host.')
    name = forms.CharField(max_length=80)
    description = forms.CharField(max_length=240, required=False)
    endpoint = forms.CharField(max_length=253, help_text="Public hostname or IPv4 address used by VPN clients.")
    port = forms.IntegerField(min_value=1024, max_value=65535, initial=1194)
    subnet = forms.CharField(initial="10.88.0.0/24")
    allowed_destinations = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 3}), help_text="One destination CIDR per line. Empty means no forwarded access. IPv6 requires Enable IPv6.")
    dns_servers = forms.CharField(label='DNS servers', required=False, help_text="Addresses separated by spaces, within approved destinations.")
    max_clients = forms.IntegerField(min_value=1, max_value=1024, initial=32)
    keepalive_interval = forms.IntegerField(label='Keepalive interval (seconds)', min_value=5, max_value=120, initial=10)
    keepalive_timeout = forms.IntegerField(label='Keepalive timeout (seconds)', min_value=15, max_value=600, initial=60)
    protocol = forms.ChoiceField(choices=[('udp', 'UDP'), ('tcp', 'TCP')], initial='udp', help_text='Publish this protocol and port on the Docker host. Existing profiles may need reimporting.')
    bind_address = forms.GenericIPAddressField(protocol='IPv4', required=False, help_text='Local address inside the daemon container; empty listens on all IPv4 interfaces.')
    enable_ipv6 = forms.BooleanField(label='Enable IPv6', required=False, help_text='Uses a stable private /64 derived from the IPv4 pool. Configure IPv6 forwarding and reachable destinations on the host.')
    dh_param_bits = forms.TypedChoiceField(coerce=int, initial=0, choices=[(0, 'Automatic (ECDHE)'), (2048, '2048'), (3072, '3072'), (4096, '4096')], help_text='Finite-field TLS group size. Changing this requires updated client profiles.')
    encryption_cipher = forms.ChoiceField(initial='default', choices=[('default', 'Automatic negotiation'), *[(c, c) for c in CIPHERS]])
    hash_algorithm = forms.ChoiceField(initial='default', choices=[('default', 'Default'), ('SHA256', 'SHA-256'), ('SHA384', 'SHA-384'), ('SHA512', 'SHA-512')], help_text='Enables control-channel tls-auth with this digest. Changing it requires new profiles; GCM authenticates data independently.')
    dns_search_domain = forms.CharField(label='DNS search domain', max_length=253, required=False)
    tunnel_mtu = forms.IntegerField(min_value=576, max_value=1500, required=False, label='Tunnel MTU')
    mss_mtu = forms.IntegerField(min_value=576, max_value=1500, required=False, label='MSS MTU', help_text='TCP payload segment adjustment; requires UDP transport.')
    fragment_mtu = forms.IntegerField(min_value=576, max_value=1500, required=False, label='Fragment MTU', help_text='Requires UDP transport.')
    allow_multiple_devices = forms.BooleanField(required=False, initial=True)
    max_devices = forms.IntegerField(min_value=1, max_value=1024, required=False, help_text='Simultaneous devices per VPN user; empty means no additional limit.')
    debug_output = forms.BooleanField(required=False, label='Enable Debugging Output', help_text='Raises OpenVPN verbosity from 3 to 5 and enables diagnostic counters. Administrators and operators can view unredacted logs at either level for up to seven days. High volume can shorten retention.')
    block_outside_dns = forms.BooleanField(required=False, label='Block Outside DNS', help_text='Windows OpenVPN clients only; configured DNS must be reachable through the VPN.')
    inter_client_routing = forms.BooleanField(required=False)
    multihome = forms.BooleanField(required=False, help_text='UDP only.')
    allow_attached_network_routing = forms.BooleanField(required=False, label='Allow Attached Network Routing', help_text='Permit approved destinations on networks directly attached to the daemon. Off by default.')

    def __init__(self, data=None, *args, **kwargs):
        initial = kwargs.get('initial', {})
        eligible = Daemon.objects.filter(revoked=False)
        if data is not None:
            data = data.copy()
            if 'daemon' not in data:
                selected = initial.get('daemon')
                if selected is None and eligible.count() == 1:
                    selected = eligible.first().pk
                if selected is not None:
                    data['daemon'] = str(selected)
            complete = data.get('_advanced_present') == '1'
            for name, default in DEFAULTS.items():
                if name not in data and not (complete and type(default) is bool):
                    value = initial.get(name, default)
                    if value is not None:
                        data[name] = value
        super().__init__(data, *args, **kwargs)
        self.fields['daemon'].queryset = eligible
        if not initial.get('daemon') and eligible.count() == 1:
            self.fields['daemon'].initial = eligible.first().pk

    @property
    def field_sections(self):
        return [{'title': title, 'common': [self[name] for name in common],
                 'advanced': [self[name] for name in advanced],
                 'open': any(name in self.errors for name in advanced) or bool(self.non_field_errors())}
                for title, common, advanced in self.sections]

    @property
    def basic_fields(self):
        return [self[name] for name in self.fields if name not in DEFAULTS]

    @property
    def advanced_fields(self):
        return [self[name] for name in DEFAULTS]

    @property
    def advanced_errors(self):
        return any(name in self.errors for name in DEFAULTS) or bool(self.non_field_errors())

    def clean_endpoint(self):
        value = self.cleaned_data["endpoint"]
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", value) or any(not part or len(part) > 63 or part.startswith("-") or part.endswith("-") for part in value.split(".")):
            raise ValidationError("Enter a hostname or IPv4 address without a scheme, port or path.")
        return value.lower()

    def clean(self):
        data = super().clean()
        required = ("port", "subnet", "max_clients", "keepalive_interval", "keepalive_timeout", *DEFAULTS)
        if all(k in data for k in required):
            config = {"port": data["port"], "subnet": data["subnet"], "max_clients": data["max_clients"],
                      "allowed_destinations": list(dict.fromkeys(re.split(r"[\s,]+", data.get("allowed_destinations", "").strip()))) if data.get("allowed_destinations") else [],
                      "dns_servers": list(dict.fromkeys(re.split(r"[\s,]+", data.get("dns_servers", "").strip()))) if data.get("dns_servers") else [],
                      "keepalive": {"interval": data["keepalive_interval"], "timeout": data["keepalive_timeout"]},
                      **{name: data[name] for name in DEFAULTS}}
            try:
                validate_configuration(config)
            except ValidationError as exc:
                self.add_error(exc.code if exc.code in self.fields else None, exc)
            else:
                data["configuration"] = config
        return data

    @classmethod
    def for_instance(cls, instance, data=None):
        c = instance.configuration
        return cls(data=data, initial={"name": instance.name, "description": instance.description, "endpoint": instance.endpoint,
                   'daemon': instance.daemon_id,
                   **c, **options(c), "allowed_destinations": "\n".join(c["allowed_destinations"]), "dns_servers": " ".join(c["dns_servers"]),
                   "keepalive_interval": c["keepalive"]["interval"], "keepalive_timeout": c["keepalive"]["timeout"]})


class DaemonForm(forms.Form):
    name = forms.CharField(max_length=80)
    origin = forms.CharField(max_length=200, help_text='Approved HTTPS origin, for example https://openvpn:9443. Certificate names follow this hostname.')
    externally_fenced = forms.BooleanField(required=False, label='I have stopped or isolated the old daemon externally',
        help_text='Replacement only: declare this only after preventing the old host from serving VPN clients. Unreachability is insufficient.')

    def clean_origin(self):
        from .destinations import approved_origin
        try:
            return approved_origin(self.cleaned_data['origin'])
        except ValueError as exc:
            raise ValidationError(str(exc)) from None


class VPNUserForm(forms.ModelForm):
    def clean_name(self):
        name = self.cleaned_data['name']
        if VPNUser.all_objects.filter(name=name, deleted_at__isnull=False).exists():
            raise ValidationError('This name belongs to a deleted VPN user and is retained for certificate history. Choose another name.')
        return name

    class Meta:
        model = VPNUser
        fields = ["name", "email", "enabled"]


class VPNGroupForm(forms.ModelForm):
    class Meta:
        model = VPNGroup
        fields = ["name", "members", "instances"]
        widgets = {"members": forms.CheckboxSelectMultiple, "instances": forms.CheckboxSelectMultiple}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["instances"].queryset = Instance.objects.exclude(desired_state="deleted")


class DeviceForm(forms.Form):
    user = forms.ModelChoiceField(queryset=VPNUser.objects.filter(enabled=True))
    label = forms.CharField(max_length=80, help_text="A device name, such as Work laptop.")


class AccountForm(forms.Form):
    username = forms.CharField(max_length=150)
    role = forms.ChoiceField(choices=[("viewer", "Viewer"), ("operator", "Operator"), ("admin", "Administrator")])
    enabled = forms.BooleanField(required=False, initial=True)
    password = forms.CharField(required=False, widget=forms.PasswordInput, help_text="At least 12 characters. Required for new accounts.")

    def __init__(self, *args, account=None, **kwargs):
        self.account = account
        super().__init__(*args, **kwargs)

    def clean_username(self):
        name = self.cleaned_data["username"]
        get_user_model()._meta.get_field("username").run_validators(name)
        if get_user_model().objects.filter(username=name).exclude(pk=self.account.pk if self.account else None).exists():
            raise ValidationError("An account with this username already exists.")
        return name

    def clean(self):
        data = super().clean()
        password = data.get("password")
        if not self.account and not password:
            self.add_error("password", "A password is required.")
        if password:
            try:
                password_validation.validate_password(password, get_user_model()(username=data.get("username", "")))
            except ValidationError as exc:
                self.add_error("password", exc)
        return data
