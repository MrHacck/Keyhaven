import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent
MODE = os.environ.get("KEYHAVEN_MODE", "local")
if MODE not in {"local", "production"}:
    raise ImproperlyConfigured("KEYHAVEN_MODE must be local or production.")
PRODUCTION = MODE == "production"
DEBUG = False
if PRODUCTION and not os.environ.get("KEYHAVEN_DATA_DIR"):
    raise ImproperlyConfigured("Set KEYHAVEN_DATA_DIR to a private production data directory.")
default_data = (
    Path(os.environ["LOCALAPPDATA"]) / "Keyhaven"
    if os.name == "nt" and "LOCALAPPDATA" in os.environ
    else BASE_DIR / "instance"
)
DATA_DIR = Path(os.environ.get("KEYHAVEN_DATA_DIR", default_data)).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)


def required(name):
    value = os.environ.get("KEYHAVEN_" + name, "").strip()
    if not value:
        raise ImproperlyConfigured(f"Set KEYHAVEN_{name} in production.")
    return value


def local_keys():
    # Publish the complete key file atomically, including during simultaneous starts.
    target = DATA_DIR / "local-keys.json"
    if not target.exists():
        import tempfile

        with tempfile.NamedTemporaryFile(mode="w", dir=DATA_DIR, delete=False) as temp:
            json.dump([secrets.token_urlsafe(64), Fernet.generate_key().decode()], temp)
        try:
            try:
                os.link(temp.name, target)
            except FileExistsError:
                pass
        finally:
            os.unlink(temp.name)
    return json.loads(target.read_text())


if PRODUCTION:
    if (DATA_DIR / "local-keys.json").exists():
        raise ImproperlyConfigured("Use a separate data directory for production accounts.")
    SECRET_KEY = required("SECRET_KEY")
    FACTOR_KEY = required("FACTOR_KEY")
    if len(SECRET_KEY) < 50 or len(set(SECRET_KEY)) < 12:
        raise ImproperlyConfigured("Generate an independent, random application secret.")
    Fernet(FACTOR_KEY)
    ORIGIN = required("ORIGIN").rstrip("/")
    parts = urlsplit(ORIGIN)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.netloc != parts.netloc.lower()
        or parts.path
        or parts.query
        or parts.fragment
    ):
        raise ImproperlyConfigured("Set KEYHAVEN_ORIGIN to the canonical HTTPS origin.")
    TURNSTILE_SITE = required("TURNSTILE_SITE_KEY")
    TURNSTILE_SECRET = required("TURNSTILE_SECRET_KEY")
    if any(
        key.startswith(("1x000000", "2x000000", "3x000000")) for key in (TURNSTILE_SITE, TURNSTILE_SECRET)
    ):
        raise ImproperlyConfigured("Use live Turnstile credentials in production.")
    EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
    EMAIL_HOST = required("SMTP_HOST")
    EMAIL_PORT = int(os.environ.get("KEYHAVEN_SMTP_PORT", "587"))
    EMAIL_HOST_USER = required("SMTP_USER")
    EMAIL_HOST_PASSWORD = required("SMTP_PASSWORD")
    EMAIL_USE_TLS = True
    EMAIL_TIMEOUT = 8
    DEFAULT_FROM_EMAIL = required("MAIL_FROM")
else:
    if (DATA_DIR / "keyhaven.sqlite3").exists() and not (DATA_DIR / "local-keys.json").exists():
        raise ImproperlyConfigured("The saved database requires its original keys and deployment mode.")
    SECRET_KEY, FACTOR_KEY = local_keys()
    ORIGIN = "http://localhost:" + str(int(os.environ.get("KEYHAVEN_PORT", "8000")))
    TURNSTILE_SITE = TURNSTILE_SECRET = ""
    EMAIL_BACKEND = "django.core.mail.backends.filebased.EmailBackend"
    EMAIL_FILE_PATH = DATA_DIR / "mail"
    EMAIL_FILE_PATH.mkdir(exist_ok=True, mode=0o700)
    DEFAULT_FROM_EMAIL = "Keyhaven <local@keyhaven.invalid>"

RP_ID = urlsplit(ORIGIN).hostname
ALLOWED_HOSTS = [RP_ID]
CSRF_TRUSTED_ORIGINS = [ORIGIN]
ROOT_URLCONF = "keyhaven.urls"
WSGI_APPLICATION = "keyhaven.wsgi.application"
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "accounts.middleware.SiteHeaders",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "accounts.middleware.SessionGuard",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "accounts.ui.context",
            ]
        },
    }
]
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": DATA_DIR / "keyhaven.sqlite3",
        "OPTIONS": {"timeout": 12, "transaction_mode": "IMMEDIATE"},
    }
}
AUTH_USER_MODEL = "accounts.Member"
AUTHENTICATION_BACKENDS = ["django.contrib.auth.backends.ModelBackend"]
PASSWORD_HASHERS = ["accounts.security.KeyhavenArgon2"]
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 15},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "accounts.security.ContextPasswordValidator"},
]
SESSION_ENGINE = "django.contrib.sessions.backends.db"
SESSION_COOKIE_NAME = "__Host-keyhaven" if PRODUCTION else "keyhaven_local"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = PRODUCTION
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 12 * 3600
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
CSRF_USE_SESSIONS = True
LOGIN_URL = "/"
SECURE_SSL_REDIRECT = PRODUCTION
SECURE_HSTS_SECONDS = 31536000 if PRODUCTION else 0
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
TIME_ZONE = "UTC"
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
STATIC_URL = "/static/"
STATIC_ROOT = DATA_DIR / "static"
DATA_UPLOAD_MAX_MEMORY_SIZE = 98304
DATA_UPLOAD_MAX_NUMBER_FIELDS = 30
FILE_UPLOAD_MAX_MEMORY_SIZE = 0
MESSAGE_STORAGE = "django.contrib.messages.storage.session.SessionStorage"
CSRF_FAILURE_VIEW = "accounts.ui.csrf_failure"
