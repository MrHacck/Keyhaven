import json
import re
import time
from datetime import timedelta
from unittest.mock import MagicMock, patch

import pyotp
from django.conf import settings
from django.core import mail
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts import captcha
from accounts.models import DeviceSession, Flow, Member, Passkey
from accounts.security import limited, new_codes, otp_step, seal, unseal


class AccountFlows(TestCase):
    password = "Maple clouds drift past Orion 72"
    email = "member@example.invalid"

    def setUp(self):
        self.client = Client(HTTP_HOST=settings.ORIGIN.split("//", 1)[1])
        self.seed = pyotp.random_base32()
        self.member = Member.objects.create_user(
            username="member", email=self.email, password=self.password, factor=seal(self.seed)
        )
        self.codes = new_codes(self.member)

    def new_client(self):
        return Client(HTTP_HOST=settings.ORIGIN.split("//", 1)[1])

    def post_human(self, route, fields, client=None):
        client = client or self.client
        response = client.get(reverse(route))
        token = response.context["human"]["token"]
        answer = Flow.objects.get(pk=token).data["answer"]
        return client.post(reverse(route), {**fields, "human_token": token, "human_answer": answer})

    def password_step(self, client=None):
        return self.post_human("signin", {"username": "MeMbEr", "password": self.password}, client)

    def sign_in(self, client=None, code=None):
        client = client or self.client
        self.password_step(client)
        return client.post(reverse("second"), {"code": code or self.codes[0]})

    def start_reset(self):
        self.post_human("recover", {"email": self.email})
        code = re.search(r"code is (\d{8})", mail.outbox[-1].body).group(1)
        return self.client.post("/verify/reset/", {"code": code})

    def test_password_hash_and_encrypted_seed(self):
        self.assertTrue(self.member.password.startswith("argon2$argon2id$"))
        self.assertIn("m=65536,t=3,p=1", self.member.password)
        self.assertNotIn(self.seed, self.member.factor)
        self.assertEqual(unseal(self.member.factor), self.seed)
        self.assertFalse(self.member.codes.filter(digest=self.codes[0]).exists())

    def test_password_needs_second_factor(self):
        self.assertRedirects(self.password_step(), reverse("second"), fetch_redirect_response=False)
        self.assertFalse(self.client.session.get("_auth_user_id"))
        self.assertEqual(self.client.get(reverse("account")).status_code, 302)
        self.assertEqual(self.member.devices.count(), 0)

    def test_authenticator_success_and_reuse(self):
        value = pyotp.TOTP(self.seed).now()
        self.assertRedirects(self.sign_in(code=value), reverse("account"), fetch_redirect_response=False)
        other = self.new_client()
        self.password_step(other)
        self.assertContains(other.post(reverse("second"), {"code": value}), "already used")
        self.assertFalse(other.session.get("_auth_user_id"))

    def test_recovery_code_is_single_use(self):
        self.sign_in()
        self.assertEqual(self.member.codes.count(), 7)
        other = self.new_client()
        self.password_step(other)
        self.assertContains(other.post(reverse("second"), {"code": self.codes[0]}), "already used")
        self.assertFalse(other.session.get("_auth_user_id"))

    def test_expired_login_stage(self):
        self.password_step()
        Flow.objects.filter(kind="login-factor").update(expires=timezone.now() - timedelta(seconds=1))
        self.client.post(reverse("second"), {"code": self.codes[0]})
        self.assertFalse(self.client.session.get("_auth_user_id"))
        self.assertEqual(self.member.codes.count(), 8)

    def test_captcha_must_be_present_and_is_consumed(self):
        form = self.client.get("/")
        token = form.context["human"]["token"]
        answer = Flow.objects.get(pk=token).data["answer"]
        payload = {
            "username": "member",
            "password": self.password,
            "human_token": token,
            "human_answer": answer,
        }
        self.assertEqual(
            self.client.post("/", {"username": "member", "password": self.password}).status_code, 200
        )
        self.assertEqual(self.client.post("/", payload).status_code, 302)
        self.assertContains(self.client.post("/", payload), "human check expired")

    def test_local_challenge_bound_to_browser_and_action(self):
        form = self.client.get("/")
        token = form.context["human"]["token"]
        payload = {
            "human_token": token,
            "human_answer": Flow.objects.get(pk=token).data["answer"],
            "username": "member",
            "password": self.password,
        }
        self.assertContains(self.new_client().post("/", payload), "human check expired")
        self.assertContains(self.client.post(reverse("recover"), payload), "human check expired")

    def test_factor_attempt_limit_and_stage_expiry(self):
        self.password_step()
        for _ in range(5):
            self.client.post(reverse("second"), {"code": "invalid"})
        self.assertFalse(Flow.objects.filter(kind="login-factor").exists())
        self.assertFalse(self.client.session.get("_auth_user_id"))

    def test_email_verification_before_activation(self):
        result = self.post_human(
            "join", {"username": "juniper", "email": "j@example.invalid", "password": self.password}
        )
        self.assertRedirects(result, "/verify/signup/", fetch_redirect_response=False)
        self.assertEqual(Member.objects.count(), 1)
        code = re.search(r"code is (\d{8})", mail.outbox[-1].body).group(1)
        self.assertEqual(self.new_client().post("/verify/signup/", {"code": code}).status_code, 302)
        self.assertFalse(self.client.session.get("_auth_user_id"))
        self.client.post("/verify/signup/", {"code": code})
        form = self.client.get(reverse("enroll"))
        seed = form.context["secret"]
        self.assertTrue(form.context["qr"].startswith("data:image/svg+xml;base64,"))
        done = self.client.post(reverse("enroll"), {"code": pyotp.TOTP(seed).now()})
        self.assertEqual(len(done.context["codes"]), 8)
        self.assertEqual(Member.objects.count(), 2)
        self.assertContains(self.client.get(reverse("account")), "j@example.invalid")

    def test_duplicate_signup_keeps_existing_factors(self):
        original = self.member.password
        self.post_human("join", {"username": "another", "email": self.email, "password": self.password})
        self.assertNotRegex(mail.outbox[-1].body, r"code is \d{8}")
        self.member.refresh_from_db()
        self.assertEqual(self.member.password, original)
        self.assertEqual(Member.objects.count(), 1)

    def test_weak_and_identifier_passwords(self):
        for value in ("short", "passwordpassword", "personalidentifierpersonalidentifier"):
            with self.subTest(value=value):
                self.post_human(
                    "join",
                    {"username": "personalidentifier", "email": "a@example.invalid", "password": value},
                )
                self.assertEqual(len(mail.outbox), 0)

    def test_email_proof_alone_cannot_reset_password(self):
        self.start_reset()
        self.assertEqual(
            self.client.post(
                reverse("reset-password"), {"password": "A different river melody 814"}
            ).status_code,
            200,
        )
        self.member.refresh_from_db()
        self.assertTrue(self.member.check_password(self.password))

    def test_reset_revokes_sessions_and_pending_password_proofs(self):
        old = self.new_client()
        pending = self.new_client()
        self.sign_in(old, self.codes[0])
        self.password_step(pending)
        self.assertEqual(self.start_reset().status_code, 302)
        password = "A different river melody 814"
        self.client.post(reverse("reset-password"), {"password": password, "code": self.codes[1]})
        self.assertEqual(old.get(reverse("account")).status_code, 302)
        pending.post(reverse("second"), {"code": self.codes[2]})
        self.assertFalse(pending.session.get("_auth_user_id"))
        self.member.refresh_from_db()
        self.assertTrue(self.member.check_password(password))
        self.assertFalse(self.client.session.get("_auth_user_id"))
        self.assertEqual(self.member.codes.count(), 6)

    def test_existing_and_unknown_reset_request_show_same_step(self):
        for address in [self.email, "absent@example.invalid"]:
            result = self.post_human("recover", {"email": address})
            self.assertRedirects(result, "/verify/reset/", fetch_redirect_response=False)
        self.assertNotRegex(mail.outbox[-1].body, r"code is \d{8}")

    def test_idle_and_absolute_session_deadlines(self):
        for field, delta, index in [
            ("seen", timedelta(minutes=31), 0),
            ("created", timedelta(hours=13), 1),
        ]:
            with self.subTest(field=field):
                client = self.new_client()
                self.sign_in(client, self.codes[index])
                self.member.devices.filter(pk=client.session.session_key).update(
                    **{field: timezone.now() - delta}
                )
                self.assertEqual(client.get(reverse("account")).status_code, 302)

    def test_session_revocation_and_logout(self):
        other = self.new_client()
        self.sign_in()
        self.sign_in(other, self.codes[1])
        self.client.post(reverse("end-others"))
        self.assertEqual(other.get(reverse("account")).status_code, 302)
        self.assertEqual(self.client.get(reverse("account")).status_code, 200)
        self.client.post(reverse("signout"))
        self.assertFalse(DeviceSession.objects.exists())

    def test_sensitive_settings_require_recent_auth(self):
        self.sign_in()
        self.member.devices.update(verified=timezone.now() - timedelta(minutes=6))
        result = self.client.post(reverse("new-codes"))
        self.assertRedirects(result, reverse("confirm"), fetch_redirect_response=False)
        self.assertEqual(self.member.codes.count(), 7)
        self.client.post(reverse("confirm"), {"password": self.password, "code": self.codes[1]})
        renewed = self.client.post(reverse("new-codes"))
        self.assertEqual(len(renewed.context["codes"]), 8)
        self.assertTrue(set(renewed.context["codes"]).isdisjoint(self.codes))

    def test_passkey_options_require_uv_and_registration_requires_auth(self):
        result = self.client.post("/passkeys/login/options/", data={}, content_type="application/json")
        self.assertEqual(result.json()["publicKey"]["userVerification"], "required")
        self.assertEqual(result.json()["publicKey"]["rpId"], "localhost")
        self.assertEqual(
            self.client.post(
                "/passkeys/add/options/", data={}, content_type="application/json"
            ).status_code,
            401,
        )

    def test_passkey_only_suppresses_password_login_and_reset(self):
        self.member.passkeys_only = True
        self.member.save(update_fields=["passkeys_only"])
        self.assertContains(self.password_step(), "use your passkey")
        self.assertFalse(Flow.objects.filter(kind="login-factor").exists())
        self.post_human("recover", {"email": self.email})
        self.assertNotRegex(mail.outbox[-1].body, r"code is \d{8}")
        self.assertIn("requires a passkey", mail.outbox[-1].body)

    def test_changing_policy_invalidates_pending_login_and_reset(self):
        pending = self.new_client()
        self.password_step(pending)
        self.start_reset()
        self.member.passkeys_only = True
        self.member.save(update_fields=["passkeys_only"])
        pending.post(reverse("second"), {"code": self.codes[0]})
        self.client.post(
            reverse("reset-password"), {"password": "A new quiet morning arrives", "code": self.codes[1]}
        )
        self.assertFalse(pending.session.get("_auth_user_id"))
        self.member.refresh_from_db()
        self.assertTrue(self.member.check_password(self.password))
        self.assertEqual(self.member.codes.count(), 8)

    def test_strict_mode_needs_two_keys_and_preserves_backup(self):
        self.sign_in()
        result = self.client.post("/passkeys/enable/options/", data={}, content_type="application/json")
        self.assertEqual(result.status_code, 400)
        self.member.passkeys_only = True
        self.member.save(update_fields=["passkeys_only"])
        self.assertContains(
            self.client.post(reverse("confirm"), {"password": self.password, "code": self.codes[1]}),
            "Use a registered passkey",
        )
        for label in ("one", "two"):
            key = Passkey.objects.create(
                member=self.member, credential_id=label.encode(), credential=b"fixture", label=label
            )
        self.client.post(reverse("remove-key", args=[key.pk]))
        self.assertEqual(self.member.passkeys.count(), 2)

    def test_repeated_factor_is_rejected_after_password_reset(self):
        self.start_reset()
        now = pyotp.TOTP(self.seed).now()
        new = "Walking past the open garden gate"
        self.client.post(reverse("reset-password"), {"password": new, "code": now})
        self.post_human("signin", {"username": "member", "password": new})
        self.assertContains(self.client.post(reverse("second"), {"code": now}), "already used")
        self.assertFalse(self.client.session.get("_auth_user_id"))

    def test_passkey_ticket_single_use_and_browser_bound(self):
        result = self.client.post("/passkeys/login/options/", data={}, content_type="application/json")
        ticket = result.json()["ticket"]
        payload = {"ticket": ticket}
        other = self.new_client()
        self.assertEqual(
            other.post(
                "/passkeys/login/finish/", data=payload, content_type="application/json"
            ).status_code,
            400,
        )
        self.assertTrue(Flow.objects.filter(pk=ticket).exists())
        self.assertEqual(
            self.client.post(
                "/passkeys/login/finish/", data=payload, content_type="application/json"
            ).status_code,
            400,
        )
        self.assertFalse(Flow.objects.filter(pk=ticket).exists())

    def test_private_pages_and_csrf(self):
        strict = Client(enforce_csrf_checks=True, HTTP_HOST=settings.ORIGIN.split("//", 1)[1])
        self.assertEqual(strict.post(reverse("signin"), {"username": "member"}).status_code, 403)
        page = strict.get(reverse("signin"))
        self.assertIn("no-store", page["Cache-Control"])
        self.assertIn("frame-ancestors 'none'", page["Content-Security-Policy"])
        self.assertTrue(strict.cookies[settings.SESSION_COOKIE_NAME]["httponly"])

    def test_throttle_expires(self):
        self.assertFalse(limited("test", "account", 1))
        self.assertTrue(limited("test", "Account", 1))
        from accounts.models import Throttle

        Throttle.objects.update(expires=timezone.now() - timedelta(seconds=1))
        self.assertFalse(limited("test", "account", 1))

    def test_totp_accepts_only_nearby_unused_steps(self):
        step = int(time.time()) // 30
        totp = pyotp.TOTP(self.seed)
        self.assertIsNone(otp_step(self.seed, totp.at((step - 4) * 30)))
        self.assertEqual(otp_step(self.seed, totp.at(step * 30)), step)
        self.assertIsNone(otp_step(self.seed, totp.at(step * 30), last=step))

    @override_settings(
        PRODUCTION=True, RP_ID="auth.example.org", TURNSTILE_SECRET="testing", TURNSTILE_SITE="testing"
    )
    def test_provider_requires_hostname_action_binding_and_success(self):
        request = RequestFactory().post("/", {"cf-turnstile-response": "fixture"})
        request.session = self.client.session
        valid = {
            "success": True,
            "hostname": "auth.example.org",
            "action": "login",
            "cdata": captcha.binding(request, "login"),
        }
        for change, accepted in [
            ({}, True),
            ({"success": False}, False),
            ({"hostname": "example.org"}, False),
            ({"action": "reset"}, False),
            ({"cdata": ""}, False),
        ]:
            response = MagicMock()
            response.__enter__.return_value.read.return_value = json.dumps({**valid, **change}).encode()
            with patch("accounts.captcha.urlopen", return_value=response):
                self.assertEqual(captcha.check(request, "login"), accepted)
        with patch("accounts.captcha.urlopen", side_effect=TimeoutError):
            self.assertFalse(captcha.check(request, "login"))
