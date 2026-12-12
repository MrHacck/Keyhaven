import unicodedata
from datetime import timedelta
from functools import wraps

import pyotp
from django.contrib import messages
from django.contrib.auth import authenticate
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.shortcuts import redirect
from django.utils import timezone
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_GET, require_POST

from .access import CODE_ERROR, authenticator_page, expired, web_form
from .models import DeviceSession, Member
from .security import (
    accept_factor,
    fail_attempt,
    fresh,
    issue,
    limited,
    lookup,
    new_codes,
    otp_step,
    record,
    revoke_sessions,
    seal,
    unseal,
)
from .ui import blocked, page


@login_required
@require_GET
def account(request):
    now = timezone.now()
    devices = request.user.devices.filter(
        seen__gt=now - timedelta(minutes=30), created__gt=now - timedelta(hours=12)
    ).order_by("-seen")
    return page(
        request,
        "account",
        devices=devices,
        current=request.session.session_key,
        passkeys=request.user.passkeys.order_by("created"),
        remaining=request.user.codes.count(),
        events=request.user.events.order_by("-pk")[:8],
        recent=fresh(request),
    )


@sensitive_post_parameters()
@login_required
@web_form
def confirm(request):
    error = ""
    if request.method == "POST":
        if request.user.passkeys_only:
            return page(request, "confirm", error="Use a registered passkey to confirm your identity.")
        if limited("factor-user", str(request.user.pk), 10):
            return blocked(request)
        pwd = unicodedata.normalize("NFC", request.POST.get("password", ""))
        if len(pwd) <= 128 and authenticate(request, username=request.user.username, password=pwd):
            with transaction.atomic():
                member = Member.objects.select_for_update().get(pk=request.user.pk)
                if accept_factor(member, request.POST.get("code", "")):
                    DeviceSession.objects.filter(pk=request.session.session_key, member=member).update(
                        verified=timezone.now()
                    )
                    messages.success(
                        request, "Identity confirmed. You can now change your security settings."
                    )
                    return redirect("account")
        error = "Check your password and use a fresh authenticator or recovery code."
    return page(request, "confirm", error=error)


def recent_login(view):
    @login_required
    @wraps(view)
    def checked(request, *args, **kwargs):
        if not fresh(request):
            return redirect("confirm")
        return view(request, *args, **kwargs)

    return checked


@recent_login
@require_POST
def rotate_codes(request):
    with transaction.atomic():
        member = Member.objects.select_for_update().get(pk=request.user.pk)
        codes = new_codes(member)
        record(request, member, "Recovery codes replaced")
    return page(request, "codes", codes=codes)


@recent_login
@require_POST
def end_others(request):
    with transaction.atomic():
        member = Member.objects.select_for_update().get(pk=request.user.pk)
        revoke_sessions(member, keep=request.session.session_key)
        record(request, member, "Other sessions signed out")
    messages.success(request, "Other sessions have been signed out.")
    return redirect("account")


@recent_login
@require_POST
def remove_key(request, pk):
    with transaction.atomic():
        member = Member.objects.select_for_update().get(pk=request.user.pk)
        if member.passkeys_only and member.passkeys.count() <= 2:
            messages.info(request, "Keep two passkeys in passkey-only mode. Add a replacement first.")
            return redirect("account")
        deleted, _ = member.passkeys.filter(pk=pk).delete()
        if deleted:
            record(request, request.user, "Passkey removed")
    return redirect("account")


@recent_login
@require_POST
def begin_replace(request):
    flow = issue(
        request,
        "replace",
        {
            "member": request.user.pk,
            "seed": seal(pyotp.random_base32()),
            "username": request.user.username,
        },
        300,
    )
    request.session["replace"] = str(flow.pk)
    return redirect("replace")


@sensitive_post_parameters()
@recent_login
@web_form
def replace(request):
    token = request.session.get("replace")
    error = ""
    with transaction.atomic():
        flow = lookup(request, "replace", token, lock=True)
        if not flow or flow.data["member"] != request.user.pk:
            return expired(request, "account")
        if request.method == "POST":
            step = otp_step(unseal(flow.data["seed"]), request.POST.get("code", "").strip())
            if step is None:
                fail_attempt(flow)
                error = CODE_ERROR
            else:
                member = Member.objects.select_for_update().get(pk=request.user.pk)
                member.factor = flow.data["seed"]
                member.last_step = step
                member.save(update_fields=["factor", "last_step"])
                codes = new_codes(member)
                revoke_sessions(member, keep=request.session.session_key)
                flow.delete()
                record(request, member, "Authenticator replaced")
                return page(request, "codes", codes=codes)
    return authenticator_page(request, flow, error, replacing=True)
