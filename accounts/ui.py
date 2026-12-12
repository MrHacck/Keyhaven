from django.conf import settings
from django.shortcuts import render


def context(request):
    return {"local_mode": not settings.PRODUCTION}


def page(request, template, **values):
    return render(request, template + ".html", values)


def blocked(request):
    response = render(
        request,
        "notice.html",
        {
            "title": "Try again shortly",
            "description": "This action reached its attempt limit. Try again in ten minutes.",
            "destination": "/",
            "button": "Back to sign in",
        },
        status=429,
    )
    response["Retry-After"] = "600"
    return response


def csrf_failure(request, reason=""):
    return render(
        request,
        "notice.html",
        {
            "title": "Refresh your page",
            "description": "Open a fresh form to continue securely.",
            "destination": "/",
            "button": "Back to sign in",
        },
        status=403,
    )
