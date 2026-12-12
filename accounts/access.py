import hmac
import secrets
import smtplib
import unicodedata
from datetime import timedelta

import pyotp
from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, logout
from django.contrib.auth.hashers import make_password
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.shortcuts import redirect
from django.utils import timezone
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST

from . import captcha
from .models import Member
from .security import (
    accept_factor,
    digest,
    fail_attempt,
    issue,
    limited,
    lookup,
    new_codes,
    new_password,
    otp_step,
    record,
    remote,
    revoke_sessions,
    seal,
    start_session,
    unseal,
)
from .ui import blocked, page

web_form = require_http_methods(["GET", "POST"])
HUMAN_ERROR = "The human check expired or the answer didn’t match. Try the new check below."
CODE_ERROR = "That code didn’t match or was already used. Check your code and try again."
MAIL_TITLES = {"signup": "Verify your email", "reset": "Reset your password"}


class JoinForm(forms.Form):
    username = forms.RegexField(
        r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}\Z",
        max_length=32,
        error_messages={
            "invalid": "Use a 3–32 character ID with letters, digits, dots, dashes or underscores."
        },
    )
    email = forms.EmailField(max_length=254)
    password = forms.CharField(strip=False, max_length=512)

    def clean(self):
        fields = super().clean()
        username = fields.get("username", "").lower()
        email = fields.get("email", "").lower()
        fields.update(username=username, email=email)
        if "password" in fields:
            fields["password"] = new_password(fields["password"], Member(username=username, email=email))
        return fields


def guarded_form(request, template, action, error="", **values):
    return page(request, template, human=captcha.widget(request, action), error=error, **values)


def begin_mail(request, kind, email, payload, eligible):
    code = f"{secrets.randbelow(100000000):08d}"
    flow = issue(request, kind + "-mail", payload, 600)
    flow.data["proof"] = digest("email/" + str(flow.pk), code) if eligible else ""
    flow.save(update_fields=["data"])
    if eligible:
        text = (
            f"Your Keyhaven code is {code}. It expires in 10 minutes.\n\n"
            "Enter it in the browser where you started this request. Keep this code private."
        )
    elif kind == "signup":
        text = "This signup could not be completed. If you requested it, try a different user ID or recover your existing account."
    elif payload.get("passkeys_only"):
        text = "Your account requires a passkey. Use either enrolled passkey to sign in and manage your settings."
    else:
        text = "Someone requested a password reset. This address has no active Keyhaven account."
    try:
        send_mail(
            "Keyhaven · " + MAIL_TITLES[kind],
            text + "\n\nYou can ignore an unexpected request.",
            settings.DEFAULT_FROM_EMAIL,
            [email],
            fail_silently=False,
        )
    except (smtplib.SMTPException, OSError):
        flow.delete()
        return False
    request.session[kind] = str(flow.pk)
    return True


def expired(request, destination):
    messages.info(request, "This request has expired. Start again to continue.")
    return redirect(destination)


@sensitive_post_parameters()
@web_form
def signin(request):
    if request.user.is_authenticated:
        return redirect("account")
    error = ""
    username = request.POST.get("username", "").strip().lower()[:128]
    if request.method == "POST":
        if limited("login-ip", remote(request), 30):
            return blocked(request)
        if not captcha.check(request, "login"):
            error = HUMAN_ERROR
        elif limited("login-user", username, 10):
            return blocked(request)
        else:
            value = unicodedata.normalize("NFC", request.POST.get("password", ""))
            member = (
                authenticate(request, username=username, password=value)
                if 0 < len(value) <= 128
                else None
            )
            if member and member.factor and not member.passkeys_only:
                flow = issue(
                    request,
                    "login-factor",
                    {"member": member.pk, "auth": member.get_session_auth_hash()},
                    300,
                )
                request.session["pending_login"] = str(flow.pk)
                return redirect("second")
            error = "Password sign-in is unavailable for these details. Check them or use your passkey."
    return guarded_form(request, "signin", "login", error, username=username)


@sensitive_post_parameters()
@web_form
def second(request):
    if request.user.is_authenticated:
        return redirect("account")
    token = request.session.get("pending_login")
    flow = lookup(request, "login-factor", token)
    if not flow:
        return expired(request, "signin")
    if request.method == "POST":
        if limited("factor-user", str(flow.data["member"]), 10) or limited(
            "factor-ip", remote(request), 30
        ):
            return blocked(request)
        with transaction.atomic():
            flow = lookup(request, "login-factor", token, lock=True)
            if not flow:
                return expired(request, "signin")
            member = (
                Member.objects.select_for_update().filter(pk=flow.data["member"], is_active=True).first()
            )
            if (
                not member
                or member.passkeys_only
                or not hmac.compare_digest(member.get_session_auth_hash(), flow.data["auth"])
            ):
                flow.delete()
                return expired(request, "signin")
            method = accept_factor(member, request.POST.get("code", ""))
            if method:
                flow.delete()
                start_session(request, member, method)
                if method == "Recovery code":
                    messages.info(
                        request, "You used a recovery code. You can replace a lost authenticator below."
                    )
                return redirect("account")
            fail_attempt(flow)
        return page(request, "factor", error=CODE_ERROR)
    return page(request, "factor")


@sensitive_post_parameters()
@web_form
def join(request):
    if request.user.is_authenticated:
        return redirect("account")
    error = ""
    if request.method == "POST":
        if limited("signup-ip", remote(request), 12):
            return blocked(request)
        form = JoinForm(request.POST)
        if not captcha.check(request, "signup"):
            error = HUMAN_ERROR
        elif not form.is_valid():
            error = next(iter(form.errors.values()))[0]
        else:
            fields = form.cleaned_data
            email, username = fields["email"], fields["username"]
            if limited("signup-mail", email, 4):
                return blocked(request)
            eligible = (
                not Member.objects.filter(email=email).exists()
                and not Member.objects.filter(username=username).exists()
            )
            data = {
                "email": email,
                "username": username,
                "password_hash": make_password(fields["password"]),
            }
            if begin_mail(request, "signup", email, data, eligible):
                return redirect("verify-mail", kind="signup")
            error = "We couldn’t send the email. Please try again shortly."
    return guarded_form(
        request,
        "join",
        "signup",
        error,
        username=request.POST.get("username", "")[:32],
        email=request.POST.get("email", "")[:254],
    )


@sensitive_post_parameters()
@web_form
def recover(request):
    error = ""
    email = request.POST.get("email", "").strip().lower()
    if request.method == "POST":
        if limited("reset-ip", remote(request), 12):
            return blocked(request)
        if not captcha.check(request, "reset"):
            error = HUMAN_ERROR
        else:
            try:
                email = forms.EmailField(max_length=254).clean(email)
            except ValidationError:
                error = "Enter a valid email address."
        if not error:
            if limited("reset-mail", email, 4):
                return blocked(request)
            member = Member.objects.filter(email=email, is_active=True).first()
            payload = {
                "email": email,
                "member": member.pk if member else None,
                "auth": member.get_session_auth_hash() if member else "",
                "passkeys_only": bool(member and member.passkeys_only),
            }
            if begin_mail(request, "reset", email, payload, bool(member and not member.passkeys_only)):
                return redirect("verify-mail", kind="reset")
            error = "We couldn’t send the email. Please try again shortly."
    return guarded_form(request, "recover", "reset", error, email=email[:254])


@sensitive_post_parameters()
@web_form
def verify_mail(request, kind):
    if kind not in MAIL_TITLES:
        return redirect("signin")
    token = request.session.get(kind)
    restart = "join" if kind == "signup" else "recover"
    error = ""
    with transaction.atomic():
        flow = lookup(request, kind + "-mail", token, lock=True)
        if not flow:
            return expired(request, restart)
        email = flow.data["email"]
        if request.method == "POST":
            code = request.POST.get("code", "").strip()
            if not hmac.compare_digest(digest("email/" + str(flow.pk), code), flow.data["proof"]):
                fail_attempt(flow)
                error = "That email code didn’t match. Open the latest message for this request."
            else:
                flow.kind = kind + "-verified"
                del flow.data["proof"]
                if kind == "signup":
                    flow.data["seed"] = seal(pyotp.random_base32())
                flow.expires = timezone.now() + timedelta(minutes=10)
                flow.tries = 0
                flow.save()
                return redirect("enroll" if kind == "signup" else "reset-password")
    return page(request, "verify_mail", email=email, error=error, restart=restart)


def authenticator_page(request, flow, error="", replacing=False):
    from .qr import provisioning

    secret = unseal(flow.data["seed"])
    return page(
        request,
        "enroll",
        error=error,
        replacing=replacing,
        secret=secret,
        qr=provisioning(secret, flow.data["username"]),
    )


@sensitive_post_parameters()
@web_form
def enroll(request):
    token = request.session.get("signup")
    error = ""
    with transaction.atomic():
        flow = lookup(request, "signup-verified", token, lock=True)
        if not flow:
            return expired(request, "join")
        if request.method == "POST":
            step = otp_step(unseal(flow.data["seed"]), request.POST.get("code", "").strip())
            if step is None:
                fail_attempt(flow)
                error = CODE_ERROR
            else:
                data = flow.data
                try:
                    with transaction.atomic():
                        member = Member.objects.create(
                            username=data["username"],
                            email=data["email"],
                            password=data["password_hash"],
                            factor=data["seed"],
                            last_step=step,
                        )
                except IntegrityError:
                    flow.delete()
                    messages.error(
                        request, "This ID or email is unavailable. Start again or recover your account."
                    )
                    return redirect("join")
                flow.delete()
                codes = new_codes(member)
                record(request, member, "Account created")
                start_session(request, member, "Authenticator")
                return page(request, "codes", codes=codes)
    return authenticator_page(request, flow, error)


@sensitive_post_parameters()
@web_form
def reset_password(request):
    token = request.session.get("reset")
    flow = lookup(request, "reset-verified", token)
    if not flow:
        return expired(request, "recover")
    error = ""
    if request.method == "POST":
        if limited("factor-user", str(flow.data["member"]), 10):
            return blocked(request)
        with transaction.atomic():
            flow = lookup(request, "reset-verified", token, lock=True)
            if not flow:
                return expired(request, "recover")
            member = (
                Member.objects.select_for_update().filter(pk=flow.data["member"], is_active=True).first()
            )
            if (
                not member
                or member.passkeys_only
                or not hmac.compare_digest(member.get_session_auth_hash(), flow.data["auth"])
            ):
                flow.delete()
                return expired(request, "recover")
            try:
                password = new_password(request.POST.get("password", ""), member)
            except ValidationError as exc:
                error = exc.messages[0]
            if not error:
                if accept_factor(member, request.POST.get("code", "")):
                    member.set_password(password)
                    member.save(update_fields=["password"])
                    revoke_sessions(member)
                    record(request, member, "Password reset")
                    flow.delete()
                    logout(request)
                    messages.success(request, "Password updated. Sign in with your new password.")
                    return redirect("signin")
                fail_attempt(flow)
                error = CODE_ERROR
    return page(request, "reset_password", error=error)


@require_POST
def signout(request):
    if request.user.is_authenticated:
        with transaction.atomic():
            request.user.devices.filter(key=request.session.session_key).delete()
            record(request, request.user, "Signed out")
            logout(request)
    return redirect("signin")
