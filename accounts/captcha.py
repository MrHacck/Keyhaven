import hmac
import json
import secrets
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from django.conf import settings
from django.db import transaction

from .security import digest, issue, lookup, owner


def binding(request, action):
    return digest("turnstile/" + action, owner(request))


def widget(request, action):
    if settings.PRODUCTION:
        return {
            "provider": "turnstile",
            "site": settings.TURNSTILE_SITE,
            "action": action,
            "binding": binding(request, action),
        }
    first, second = 2 + secrets.randbelow(8), 1 + secrets.randbelow(8)
    flow = issue(request, "human-" + action, {"answer": str(first + second)}, 300)
    return {"provider": "local", "question": f"{first} + {second}", "token": str(flow.pk)}


def check(request, action):
    if not settings.PRODUCTION:
        with transaction.atomic():
            flow = lookup(request, "human-" + action, request.POST.get("human_token"), lock=True)
            if not flow:
                return False
            answer = request.POST.get("human_answer", "").strip()
            matched = answer.isascii() and hmac.compare_digest(flow.data["answer"], answer)
            flow.delete()
            return matched
    value = request.POST.get("cf-turnstile-response", "")
    if not 1 <= len(value) <= 2048:
        return False
    payload = urlencode({"secret": settings.TURNSTILE_SECRET, "response": value}).encode()
    call = Request(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify", data=payload, method="POST"
    )
    try:
        with urlopen(call, timeout=5) as response:
            result = json.loads(response.read(16384))
        return (
            isinstance(result, dict)
            and result.get("success") is True
            and result.get("hostname") == settings.RP_ID
            and result.get("action") == action
            and result.get("cdata") == binding(request, action)
        )
    except (URLError, OSError, ValueError):
        return False
