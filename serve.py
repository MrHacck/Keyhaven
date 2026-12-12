"""Run a loopback WSGI server for a local browser or a same-host HTTPS proxy."""

import argparse
import logging
import os
import threading
import webbrowser

logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--open", action="store_true", help="Open the local app in your default browser.")
    args = parser.parse_args()
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "keyhaven.settings")
    import django

    django.setup()
    from django.conf import settings
    from django.core.management import call_command
    from django.db import close_old_connections
    from waitress import create_server

    call_command("migrate", interactive=False, verbosity=0)
    call_command("collectstatic", interactive=False, verbosity=0)
    call_command("prune_auth_data")
    from keyhaven.wsgi import application

    options = {
        "host": "127.0.0.1",
        "port": int(os.environ.get("KEYHAVEN_PORT", "8000")),
        "threads": 4,
        "max_request_body_size": 98304,
        "max_request_header_size": 16384,
        "channel_timeout": 30,
        "expose_tracebacks": False,
        "ident": "Keyhaven",
    }
    if settings.PRODUCTION:
        options.update(
            trusted_proxy="127.0.0.1",
            trusted_proxy_count=1,
            trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto"},
        )
    server = create_server(application, **options)
    stop = threading.Event()

    def housekeeping():
        while not stop.wait(3600):
            close_old_connections()
            try:
                call_command("prune_auth_data")
            except Exception:
                logging.exception("Scheduled auth data cleanup failed")
            finally:
                close_old_connections()

    threading.Thread(target=housekeeping, daemon=True).start()
    print(
        f"Keyhaven is ready at {settings.ORIGIN}\nKeep this window open. Press Ctrl+C to stop.",
        flush=True,
    )
    if args.open and not settings.PRODUCTION:
        threading.Timer(0.3, webbrowser.open, args=(settings.ORIGIN,)).start()
    try:
        server.run()
    finally:
        stop.set()
        server.close()


if __name__ == "__main__":
    main()
