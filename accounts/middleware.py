from datetime import timedelta

from django.conf import settings
from django.contrib.auth import logout
from django.core.exceptions import DisallowedHost
from django.utils import timezone
from django.utils.cache import add_never_cache_headers

from .models import DeviceSession


class SiteHeaders:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Enforce the exact authority on every application route, including safe GETs.
        if request.get_host().lower() != settings.ORIGIN.split("//", 1)[1]:
            raise DisallowedHost("Use the configured Keyhaven origin.")
        response = self.get_response(request)
        add_never_cache_headers(response)
        cf = " https://challenges.cloudflare.com" if settings.PRODUCTION else ""
        frame_source = "https://challenges.cloudflare.com" if settings.PRODUCTION else "'none'"
        response["Content-Security-Policy"] = (
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
            f"script-src 'self'{cf}; style-src 'self'; img-src 'self' data:; font-src 'self'; "
            f"connect-src 'self'{cf}; frame-src {frame_source}"
        )
        response["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)"
        )
        return response


class SessionGuard:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.device_session = None
        if request.user.is_authenticated:
            now = timezone.now()
            current = DeviceSession.objects.filter(
                key=request.session.session_key,
                member=request.user,
                seen__gt=now - timedelta(minutes=30),
                created__gt=now - timedelta(hours=12),
            ).first()
            if current is None:
                logout(request)
            else:
                request.device_session = current
                if (now - current.seen).total_seconds() > 45:
                    DeviceSession.objects.filter(pk=current.pk).update(seen=now)
        return self.get_response(request)
