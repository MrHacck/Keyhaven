from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.contrib.sessions.models import Session
from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from accounts.models import DeviceSession, Event, Flow, Throttle


class Command(BaseCommand):
    help = "Remove expired challenges, rate limits, sessions, old events and expired local email files."

    def handle(self, *args, **kwargs):
        now = timezone.now()
        with transaction.atomic():
            Flow.objects.filter(expires__lte=now).delete()
            Throttle.objects.filter(expires__lte=now).delete()
            old = DeviceSession.objects.filter(
                seen__lte=now - timedelta(minutes=30)
            ) | DeviceSession.objects.filter(created__lte=now - timedelta(hours=12))
            Session.objects.filter(pk__in=old.values("key")).delete()
            old.delete()
            Session.objects.filter(expire_date__lte=now).delete()
            Event.objects.filter(created__lte=now - timedelta(days=90)).delete()
        if not settings.PRODUCTION:
            for path in Path(settings.EMAIL_FILE_PATH).glob("*.log"):
                try:
                    if path.stat().st_mtime < now.timestamp() - 86400:
                        path.unlink(missing_ok=True)
                except FileNotFoundError:
                    continue
