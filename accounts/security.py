import hashlib
import hmac
import secrets
import time
import unicodedata
import uuid
from datetime import timedelta

import pyotp
from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.hashers import Argon2PasswordHasher
from django.contrib.auth.password_validation import validate_password
from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from .models import DeviceSession, Event, Flow, RecoveryCode, Throttle


class KeyhavenArgon2(Argon2PasswordHasher):
    memory_cost = 65536
    time_cost = 3
    parallelism = 1


class ContextPasswordValidator:
    def validate(self, password, user=None):
        common = {
            "keyhaven",
            "keyhavenpassword",
            "keyhavenpassword123",
            "passwordpassword",
            "passwordpassword1",
            "password123456789",
            "letmeinletmeinletmein",
            "qwertyuiopasdfghjkl",
        }
        if user:
            for name in (user.username, user.email.split("@")[0]):
                if name:
                    common.update((name, name + "123", name + "password", name * 2))
        if password.casefold() in {word.casefold() for word in common}:
            raise ValidationError("Choose a passphrase that is harder to guess.")

    def get_help_text(self):
        return "Choose a password unrelated to your user ID or this service."


def new_password(value, member):
    value = unicodedata.normalize("NFC", value)
    if len(value) > 128:
        raise ValidationError("Use up to 128 characters.")
    validate_password(value, member)
    return value


def digest(purpose, value):
    return hmac.new(
        settings.SECRET_KEY.encode(), (purpose + "\0" + value).encode(), hashlib.sha256
    ).hexdigest()


def seal(value):
    return Fernet(settings.FACTOR_KEY).encrypt(value.encode()).decode()


def unseal(value):
    return Fernet(settings.FACTOR_KEY).decrypt(value.encode()).decode()


def owner(request):
    if request.session.session_key is None:
        request.session.create()
    return digest("browser", request.session.session_key)


def issue(request, kind, data, seconds):
    now = timezone.now()
    Flow.objects.filter(expires__lte=now).delete()
    return Flow.objects.create(
        kind=kind, data=data, owner=owner(request), expires=now + timedelta(seconds=seconds)
    )


def lookup(request, kind, token, lock=False):
    try:
        token = uuid.UUID(str(token))
    except (ValueError, TypeError, AttributeError):
        return None
    rows = Flow.objects.select_for_update() if lock else Flow.objects
    return rows.filter(pk=token, owner=owner(request), kind=kind, expires__gt=timezone.now()).first()


def fail_attempt(flow, limit=5):
    flow.tries += 1
    if flow.tries >= limit:
        flow.delete()
    else:
        flow.save(update_fields=["tries"])


def limited(action, identity, maximum, seconds=600):
    key = digest("limit/" + action, identity[:320].casefold())
    now = timezone.now()
    with transaction.atomic():
        bucket, _ = Throttle.objects.select_for_update().get_or_create(
            key=key, defaults={"expires": now + timedelta(seconds=seconds)}
        )
        if bucket.expires <= now:
            bucket.expires = now + timedelta(seconds=seconds)
            bucket.count = 0
        if bucket.count >= maximum:
            return True
        bucket.count += 1
        bucket.save(update_fields=["expires", "count"])
    return False


def remote(request):
    # Waitress populates REMOTE_ADDR only from the configured, trusted proxy.
    return request.META.get("REMOTE_ADDR") or "unknown"


def device_name(request):
    agent = request.META.get("HTTP_USER_AGENT", "")[:480]
    browsers = (
        ("Edg/", "Edge"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("CriOS/", "Chrome"),
        ("Safari/", "Safari"),
    )
    systems = (
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Mac OS", "Mac"),
        ("Linux", "Linux"),
    )
    browser = next((name for marker, name in browsers if marker in agent), "Browser")
    system = next((name for marker, name in systems if marker in agent), None)
    return f"{browser} on {system}" if system else browser


def record(request, member, title):
    Event.objects.create(member=member, title=title, device=device_name(request))


def start_session(request, member, method):
    request.session.flush()
    login(request, member, backend="django.contrib.auth.backends.ModelBackend")
    DeviceSession.objects.create(
        key=request.session.session_key, member=member, device=device_name(request), method=method
    )
    record(request, member, "Signed in with " + method.lower())


def revoke_sessions(member, keep=None):
    devices = DeviceSession.objects.filter(member=member)
    if keep:
        devices = devices.exclude(pk=keep)
    keys = list(devices.values_list("key", flat=True))
    Session.objects.filter(pk__in=keys).delete()
    devices.filter(pk__in=keys).delete()


def fresh(request):
    current = getattr(request, "device_session", None)
    return bool(current and current.verified > timezone.now() - timedelta(minutes=5))


def otp_step(secret, code, last=-1):
    if len(code) != 6 or not code.isascii() or not code.isdecimal():
        return None
    current = int(time.time()) // 30
    totp = pyotp.TOTP(secret)
    for step in (current, current - 1, current + 1):
        if step > last and hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None


def accept_factor(member, value):
    # Call inside the transaction which holds the member row and finishes the action.
    value = value.strip().replace(" ", "").replace("-", "").upper()
    if len(value) == 20 and all(c in "0123456789ABCDEF" for c in value):
        used, _ = RecoveryCode.objects.filter(
            member=member, digest=digest("backup/" + str(member.pk), value)
        ).delete()
        return "Recovery code" if used else None
    step = otp_step(unseal(member.factor), value, member.last_step)
    if step is None:
        return None
    member.last_step = step
    member.save(update_fields=["last_step"])
    return "Authenticator"


def new_codes(member):
    codes = [secrets.token_hex(10).upper() for _ in range(8)]
    member.codes.all().delete()
    RecoveryCode.objects.bulk_create(
        [RecoveryCode(member=member, digest=digest("backup/" + str(member.pk), code)) for code in codes]
    )
    return ["-".join(code[i : i + 4] for i in range(0, len(code), 4)) for code in codes]
