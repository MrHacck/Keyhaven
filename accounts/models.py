import uuid

from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone


class Member(AbstractUser):
    email = models.EmailField(unique=True)
    handle = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    factor = models.TextField()
    last_step = models.BigIntegerField(default=-1)
    passkeys_only = models.BooleanField(default=False)


class Flow(models.Model):
    """An expiring, browser-bound signup, login, or WebAuthn challenge."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    kind = models.CharField(max_length=32)
    owner = models.CharField(max_length=64, db_index=True)
    data = models.JSONField(default=dict)
    expires = models.DateTimeField(db_index=True)
    tries = models.PositiveSmallIntegerField(default=0)


class Throttle(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    count = models.PositiveIntegerField(default=0)
    expires = models.DateTimeField(db_index=True)


class RecoveryCode(models.Model):
    member = models.ForeignKey(Member, on_delete=models.CASCADE, related_name="codes")
    digest = models.CharField(max_length=64, unique=True)


class Passkey(models.Model):
    member = models.ForeignKey(Member, on_delete=models.CASCADE, related_name="passkeys")
    credential_id = models.BinaryField(unique=True)
    credential = models.BinaryField()
    counter = models.PositiveBigIntegerField(default=0)
    label = models.CharField(max_length=60)
    created = models.DateTimeField(auto_now_add=True)


class DeviceSession(models.Model):
    key = models.CharField(max_length=40, primary_key=True)
    member = models.ForeignKey(Member, on_delete=models.CASCADE, related_name="devices")
    device = models.CharField(max_length=80)
    method = models.CharField(max_length=40)
    created = models.DateTimeField(default=timezone.now)
    seen = models.DateTimeField(default=timezone.now)
    verified = models.DateTimeField(default=timezone.now)


class Event(models.Model):
    member = models.ForeignKey(Member, on_delete=models.CASCADE, related_name="events")
    title = models.CharField(max_length=100)
    device = models.CharField(max_length=80)
    created = models.DateTimeField(auto_now_add=True)
