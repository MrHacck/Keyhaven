import hmac
import json
import struct
from functools import wraps

from cryptography.exceptions import UnsupportedAlgorithm
from django.conf import settings
from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST
from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .models import DeviceSession, Member, Passkey
from .security import (
    fresh,
    issue,
    limited,
    lookup,
    record,
    remote,
    revoke_sessions,
    start_session,
)

MODES = {"login", "add", "confirm", "enable", "disable"}


def server():
    return Fido2Server(
        PublicKeyCredentialRpEntity(id=settings.RP_ID, name="Keyhaven"),
        verify_origin=lambda origin: origin == settings.ORIGIN,
        verify_top_origin=reject_cross_origin,
        timeout=90000,
        allowed_algorithms=[-7, -257, -8],
    )


def error(text, status=400):
    return JsonResponse({"error": text}, status=status)


def endpoint(view):
    @require_POST
    @sensitive_post_parameters()
    @wraps(view)
    def checked(request, mode):
        if mode not in MODES:
            return error("Unknown passkey operation.", 404)
        if mode != "login" and not request.user.is_authenticated:
            return error("Your session expired. Sign in again.", 401)
        if mode == "login" and request.user.is_authenticated:
            return error("You are already signed in.")
        if mode == "add" and not fresh(request):
            return JsonResponse({"redirect": reverse("confirm")}, status=403)
        if limited("passkey-" + view.__name__, remote(request), 45):
            return error("Too many attempts. Try again in ten minutes.", 429)
        if request.content_type != "application/json" or len(request.body) > 65536:
            return error("Invalid passkey request.")
        try:
            data = json.loads(request.body)
        except (ValueError, UnicodeError, RecursionError):
            return error("Invalid passkey request.")
        if not isinstance(data, dict):
            return error("Invalid passkey request.")
        return view(request, mode, data)

    return checked


@endpoint
def options(request, mode, data):
    credentials = None
    if mode != "login":
        credentials = [
            AttestedCredentialData(bytes(k))
            for k in request.user.passkeys.values_list("credential", flat=True)
        ]
    service = server()
    if mode == "add":
        if len(credentials) >= 10:
            return error("Remove an old passkey before adding another.")
        user = PublicKeyCredentialUserEntity(
            id=request.user.handle.bytes, name=request.user.username, display_name=request.user.username
        )
        opts, state = service.register_begin(
            user,
            credentials=credentials,
            resident_key_requirement=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        )
    else:
        if mode == "enable" and len(credentials) < 2:
            return error("Add a backup passkey on another device before enabling passkey-only sign-in.")
        if mode != "login" and not credentials:
            return error("Use your password and authenticator to confirm your identity.")
        opts, state = service.authenticate_begin(
            credentials, user_verification=UserVerificationRequirement.REQUIRED
        )
    info = {"state": state, "member": request.user.pk if request.user.is_authenticated else None}
    if mode == "add":
        info["label"] = str(data.get("label") or "My passkey").strip()[:60] or "My passkey"
    flow = issue(request, "key-" + mode, info, 120)
    return JsonResponse({"ticket": str(flow.pk), "publicKey": dict(opts)["publicKey"]})


def register(request, service, state, raw, label):
    parsed = RegistrationResponse.from_dict(raw)
    if parsed.type != "public-key":
        raise ValueError("Credential type")
    auth = service.register_complete(state, parsed)
    cred = auth.credential_data
    if not hmac.compare_digest(cred.credential_id, parsed.raw_id) or len(cred.credential_id) > 1023:
        raise ValueError("Credential ID")
    with transaction.atomic():
        member = Member.objects.select_for_update().get(pk=request.user.pk)
        if member.passkeys.count() >= 10:
            return error("Remove an old passkey before adding another.")
        Passkey.objects.create(
            member=member,
            credential_id=cred.credential_id,
            credential=bytes(cred),
            label=label,
            counter=auth.counter,
        )
        record(request, member, "Passkey added")


def assert_key(request, mode, service, state, raw):
    parsed = AuthenticationResponse.from_dict(raw)
    if parsed.type != "public-key":
        raise ValueError("Credential type")
    with transaction.atomic():
        key = (
            Passkey.objects.select_related("member")
            .select_for_update()
            .filter(credential_id=parsed.raw_id)
            .first()
        )
        if not key or not key.member.is_active:
            raise ValueError("Credential")
        member = key.member
        if mode != "login" and member.pk != request.user.pk:
            raise ValueError("Wrong account")
        handle = parsed.response.user_handle
        if (mode == "login" or handle is not None) and handle != member.handle.bytes:
            raise ValueError("Account binding")
        service.authenticate_complete(state, [AttestedCredentialData(bytes(key.credential))], parsed)
        counter = parsed.response.authenticator_data.counter
        if (key.counter or counter) and counter <= key.counter:
            raise ValueError("Counter")
        key.counter = counter
        key.save(update_fields=["counter"])
        if mode == "login":
            start_session(request, member, "Passkey")
        else:
            if mode in {"enable", "disable"}:
                # The signed challenge is bound to this exact policy change.
                if mode == "enable" and member.passkeys.count() < 2:
                    raise ValueError("A backup credential is required")
                member.passkeys_only = mode == "enable"
                member.save(update_fields=["passkeys_only"])
                revoke_sessions(member, keep=request.session.session_key)
                record(
                    request,
                    member,
                    "Passkey-only sign-in " + ("enabled" if member.passkeys_only else "disabled"),
                )
            DeviceSession.objects.filter(pk=request.session.session_key, member=member).update(
                verified=timezone.now()
            )


@endpoint
def finish(request, mode, data):
    # Commit consumption before signature verification, including on a failed attempt.
    with transaction.atomic():
        flow = lookup(request, "key-" + mode, data.get("ticket"), lock=True)
        if not flow:
            return error("This passkey request expired. Try again.")
        info = flow.data
        flow.delete()
    if info["member"] != (request.user.pk if request.user.is_authenticated else None):
        return error("This passkey request belongs to another session.")
    raw = data.get("credential")
    if not isinstance(raw, dict):
        return error("Invalid passkey response.")
    try:
        if mode == "add":
            failure = register(request, server(), info["state"], raw, info["label"])
            if failure is not None:
                return failure
        else:
            assert_key(request, mode, server(), info["state"], raw)
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        OverflowError,
        IntegrityError,
        RecursionError,
        AttributeError,
        struct.error,
        UnsupportedAlgorithm,
    ):
        return error("We couldn’t verify this passkey. Try again or use your password.")
    return JsonResponse({"redirect": reverse("account")})
