class ApprovedBrowserHosts:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from urllib.parse import urlsplit
        from django.conf import settings
        from django.http import HttpResponseBadRequest
        try:
            name = urlsplit('https://' + request.get_host()).hostname
            names = set(settings.INSTALLATION_HOSTS) | {v for v in settings.ALLOWED_HOSTS if v != '*'}
            if name not in names:
                from cryptography import x509
                from .models import CredentialGeneration
                from django.db.models import Q
                for generation in CredentialGeneration.objects.filter(credential__purpose='browser', revoked_at=None).filter(
                        Q(state__in=('current', 'retiring')) | Q(state='staged', credentialjob__state__in=(
                            'pending', 'staged', 'delivering', 'awaiting-confirmation', 'failed'))).distinct():
                    cert = x509.load_pem_x509_certificate(generation.public_pem.encode())
                    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    names.update(str(v.value) for v in san)
            if name not in names:
                raise ValueError()
        except Exception:
            return HttpResponseBadRequest('Unapproved management hostname')
        return self.get_response(request)


class ManagementStateGate:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path != '/health/':
            from django.http import HttpResponse
            from .models import CertificateAuthority
            try:
                from django.utils import timezone
                from .models import BrowserCertificateSource
                if request.path == '/administration/https-source/' and request.method == 'POST':
                    if int(request.META.get('CONTENT_LENGTH') or 0) > 320 * 1024:
                        return HttpResponse('HTTPS import exceeds the request size limit.', status=413)
                if BrowserCertificateSource.objects.filter(pk=1).exists():
                    from cryptography import x509
                    from .credential_runtime import load
                    chain = x509.load_pem_x509_certificates(load()['browser']['cert'].encode())
                    if any(not c.not_valid_before_utc <= timezone.now() < c.not_valid_after_utc for c in chain):
                        return HttpResponse('HTTPS certificate expired or not yet valid. Explicit offline certificate source recovery is required.', status=503)
                if CertificateAuthority.objects.filter(scope='browser', blocked_reason='retire').exists():
                    return HttpResponse('Management CA retired. Explicit operator recovery and browser trust removal are required.', status=503)
                from .models import CredentialRollout
                from django.utils import timezone
                if CredentialRollout.objects.filter(job__credential__authority__scope='browser', job__credential__purpose='ca',
                        job__deadline__lte=timezone.now(), job__emergency=False, phase__in=('trust', 'switch'),
                        job__state__in=('pending', 'staged', 'delivering', 'awaiting-confirmation', 'failed')).exists():
                    return HttpResponse('Management trust rollout expired. Explicit offline recovery is required.', status=503)
            except Exception:
                return HttpResponse('Management database unavailable', status=503)
        return self.get_response(request)


class PrivateResponses:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response["Cache-Control"] = "no-store"
        return response
