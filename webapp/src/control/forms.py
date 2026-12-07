import ipaddress
import re

from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model, password_validation
from django.core.exceptions import ValidationError

from .models import Instance, VPNGroup, VPNUser


def network(value):
    try:
        result = ipaddress.IPv4Network(value, strict=True)
        if str(result) != value:
            raise ValueError()
        return result
    except (ValueError, TypeError):
        raise ValidationError("Enter a canonical IPv4 network, such as 10.88.0.0/24.") from None


def validate_configuration(config):
    subnet = network(config["subnet"])
    if not any(subnet.subnet_of(ipaddress.IPv4Network(n)) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) or not 16 <= subnet.prefixlen <= 28:
        raise ValidationError("VPN subnet must be RFC 1918 private IPv4, /16 through /28.")
    low, high = map(int, settings.ALLOWED_UDP_PORTS.split("-"))
    if not low <= config["port"] <= high:
        raise ValidationError(f"UDP port must be in the published range {low}-{high}.")
    if not 1 <= config["max_clients"] <= min(1024, subnet.num_addresses - 3):
        raise ValidationError("Client limit exceeds subnet capacity.")
    if len(config["allowed_destinations"]) > 32 or len(config["dns_servers"]) > 4:
        raise ValidationError("Use at most 32 destinations and four DNS servers.")
    for dest in config["allowed_destinations"]:
        route = network(dest)
        if route.prefixlen == 0 or route.overlaps(subnet) or any(route.overlaps(ipaddress.IPv4Network(n)) for n in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3")):
            raise ValidationError("Destinations must exclude the VPN subnet, default route and special-use ranges.")
    for dns in config["dns_servers"]:
        try:
            addr = ipaddress.IPv4Address(dns)
        except ValueError:
            raise ValidationError("DNS servers must be IPv4 addresses.") from None
        if str(addr) != dns or not any(addr in network(n) for n in config["allowed_destinations"]):
            raise ValidationError("DNS servers must lie within an approved destination.")
    keepalive = config["keepalive"]
    if not 5 <= keepalive["interval"] <= 120 or not 15 <= keepalive["timeout"] <= 600 or keepalive["timeout"] < 3 * keepalive["interval"]:
        raise ValidationError("Keepalive timeout must be at least three intervals (5-120s interval, 15-600s timeout).")


class InstanceForm(forms.Form):
    name = forms.CharField(max_length=80)
    description = forms.CharField(max_length=240, required=False)
    endpoint = forms.CharField(max_length=253, help_text="Public hostname or IPv4 address used by VPN clients.")
    port = forms.IntegerField(min_value=1024, max_value=65535, initial=1194)
    subnet = forms.CharField(initial="10.88.0.0/24")
    allowed_destinations = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 3}), help_text="One IPv4 CIDR per line. Empty means no forwarded access.")
    dns_servers = forms.CharField(required=False, help_text="IPv4 addresses, separated by spaces. Must be within approved destinations.")
    max_clients = forms.IntegerField(min_value=1, max_value=1024, initial=32)
    keepalive_interval = forms.IntegerField(min_value=5, max_value=120, initial=10)
    keepalive_timeout = forms.IntegerField(min_value=15, max_value=600, initial=60)

    def clean_endpoint(self):
        value = self.cleaned_data["endpoint"]
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", value) or any(not part or len(part) > 63 or part.startswith("-") or part.endswith("-") for part in value.split(".")):
            raise ValidationError("Enter a hostname or IPv4 address without a scheme, port or path.")
        return value.lower()

    def clean(self):
        data = super().clean()
        required = ("port", "subnet", "max_clients", "keepalive_interval", "keepalive_timeout")
        if all(k in data for k in required):
            config = {"port": data["port"], "subnet": data["subnet"], "max_clients": data["max_clients"],
                      "allowed_destinations": list(dict.fromkeys(re.split(r"[\s,]+", data.get("allowed_destinations", "").strip()))) if data.get("allowed_destinations") else [],
                      "dns_servers": list(dict.fromkeys(re.split(r"[\s,]+", data.get("dns_servers", "").strip()))) if data.get("dns_servers") else [],
                      "keepalive": {"interval": data["keepalive_interval"], "timeout": data["keepalive_timeout"]}}
            validate_configuration(config)
            data["configuration"] = config
        return data

    @classmethod
    def for_instance(cls, instance, data=None):
        c = instance.configuration
        return cls(data=data, initial={"name": instance.name, "description": instance.description, "endpoint": instance.endpoint,
                   **c, "allowed_destinations": "\n".join(c["allowed_destinations"]), "dns_servers": " ".join(c["dns_servers"]),
                   "keepalive_interval": c["keepalive"]["interval"], "keepalive_timeout": c["keepalive"]["timeout"]})


class VPNUserForm(forms.ModelForm):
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
