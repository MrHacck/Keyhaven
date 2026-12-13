# Keyhaven guide

[Back to the project](../README.md) · [Run from source](#run-from-source) · [Account recovery](#sign-in-and-recover-access) · [Hosting](#public-hosting-on-one-server) · [Tests](#verify-the-build)

Keyhaven is a personal authentication web app with user IDs, passphrases, email verification, an authenticator app, passkeys and account recovery. The account page lets each person manage their sign-in methods, active sessions and recent security activity.

## Start on Windows

If you downloaded the source from GitHub, follow the [Windows source instructions](../README.md#windows) instead. The following steps use the portable build, which includes Python.

1. Extract **Keyhaven-Windows-x64.zip** into a folder on your PC.
2. Double-click **Start-Keyhaven.cmd**. Keep its window open while you use the app. The included 64-bit Windows runtime opens your default browser at `http://localhost:8000`. It needs no Python installation or package downloads.
3. Click **Create an account**. Choose a user ID, an email address and a passphrase of 15–128 characters. Complete the human check.
4. For the local email code, double-click **Open-Local-Mail.cmd** in the same folder. It opens the newest message in Notepad. Enter its eight-digit code in the browser within 10 minutes.
5. Scan the QR code with a time-based authenticator such as Microsoft Authenticator, Google Authenticator or a compatible password manager. You can also enter the setup key manually. Enter the current six-digit code and save the eight recovery codes.

The app saves local accounts under `%LOCALAPPDATA%\Keyhaven`. Stop the server with Ctrl+C. Opening the launcher again uses the same accounts. If port 8000 is occupied, set `KEYHAVEN_PORT` to a free port before starting and keep that port for future launches.

The local edition uses a file mailbox and a small arithmetic check so it works offline on your own PC. A public installation uses authenticated SMTP delivery and Cloudflare Turnstile. Its settings are below.

## Sign in and recover access

| Goal | How it works |
| --- | --- |
| Sign in with a password | Enter your user ID, password and human check. Then enter the current authenticator code. A used code stays spent. Wait for a new code if you just used one. |
| Use a passkey | Under **Account security → Passkeys**, give your device a name and select **Add passkey**. On your next visit, select **Sign in with a passkey**. The device verifies you with its screen lock, security key PIN or biometrics. |
| Require a passkey | Add a second passkey, preferably on a spare security key or another independent device. Select **Require passkeys** and approve the device prompt. This ends other sessions and turns off password sign-in, recovery-code sign-in and email password resets. A registered passkey is required to enable passwords again. Losing access to all registered passkeys locks the account. |
| Lost authenticator | In standard mode, enter your password and an unused recovery code, or sign in with a passkey. Choose **Replace app**, verify its new code and save the replacement recovery codes. |
| Forgot password | Select **Forgot password?**. Verify the code sent to your registered email, set a new passphrase, and present your authenticator or a saved recovery code. The reset signs out all sessions. |
| Lost a device | From another signed-in device, remove the lost device’s passkey, replace its authenticator if applicable, and select **Sign out other sessions**. In passkey-only mode, enroll a replacement before removing one of your last two keys. |

The account page shows eight recent security events. Sensitive settings require verification within the last five minutes. Changing the passkey-only policy always requests a fresh passkey assertion for that specific change.

## Run from source

Use Python 3.12–3.14 on Windows, macOS or Linux. The source Windows launcher creates a virtual environment and installs pinned dependencies on its first run. On macOS or Linux, run these commands from the extracted project folder.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
python serve.py --open
```

Without a Windows user profile, local data defaults to `instance/` in the project. Local verification mail is in its `mail/` directory. Set `KEYHAVEN_DATA_DIR` to choose another private directory. The server migrates the database and collects static assets on launch. Each new local installation generates its own application and encryption keys.

## Public hosting on one server

Use a dedicated HTTPS domain, a same-host TLS reverse proxy, a private persistent data directory and an SMTP account that supports authenticated STARTTLS. Keyhaven uses SQLite transactions for accounts, sessions, one-time challenges and rate limits. This deployment is designed for one application host with a local filesystem.

Set the following environment variables in the service account’s secret store or environment file. Keep the application and factor keys stable across restarts. The live deployment refuses to start with missing credentials, Turnstile test keys or a data directory containing local-mode keys.

| Variable | Value |
| --- | --- |
| `KEYHAVEN_MODE` | `production` |
| `KEYHAVEN_ORIGIN` | Your exact HTTPS origin, such as `https://login.example.com` |
| `KEYHAVEN_DATA_DIR` | A private production directory owned by the service account |
| `KEYHAVEN_SECRET_KEY` | An independently generated application secret |
| `KEYHAVEN_FACTOR_KEY` | An independently generated Fernet key for authenticator seeds |
| `KEYHAVEN_TURNSTILE_SITE_KEY`, `KEYHAVEN_TURNSTILE_SECRET_KEY` | The live pair from a Turnstile widget registered for the origin’s hostname |
| `KEYHAVEN_SMTP_HOST`, `KEYHAVEN_SMTP_PORT` | Mail relay and STARTTLS port, normally `587` |
| `KEYHAVEN_SMTP_USER`, `KEYHAVEN_SMTP_PASSWORD` | Credentials for that relay |
| `KEYHAVEN_MAIL_FROM` | A sender address authorized by the relay |
| `KEYHAVEN_PORT` | Optional loopback port, default `8000` |

Generate the two secrets in a private terminal with the project environment active. The first output is the application secret. The second is the factor key.

```sh
python -c "import secrets; from cryptography.fernet import Fernet; print(secrets.token_urlsafe(64)); print(Fernet.generate_key().decode())"
```

Start the application with `python serve.py`. Route the public domain through a TLS proxy to `127.0.0.1:8000`. An example Caddy configuration for a domain you control is below. Replace the example domain and point its DNS record at your server.

```caddyfile
login.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

The included server trusts one loopback proxy. The proxy must preserve the incoming host and set the forwarding headers from the actual connection. Use a managed service or process supervisor to restart the app after a reboot. Keep encrypted backups of the SQLite database and protected copies of both keys. Use SQLite’s online backup API or stop the server before copying a live database. Keep host time synchronized for authenticator codes.

In a staging installation, register a disposable account on your real domain, confirm mail delivery, complete the Turnstile widget and enroll a passkey before admitting users. The domain determines where those passkeys work.

## Security controls

- Django hashes normalized passwords with Argon2id at 64 MiB, three iterations and one lane. A common-password list and account-specific checks apply to new passwords.
- PyOTP verifies six-digit TOTP codes in a one-step clock window. Each member’s latest accepted step is stored transactionally. Seeds are encrypted. The eight single-use recovery codes each contain 80 random bits and are stored as keyed digests.
- Yubico’s FIDO2 server verifies WebAuthn signatures, one-time browser-bound challenges, the exact origin, relying-party ID, user presence, user verification, account binding and credential counters. Discoverable credentials support sign-in without a user ID.
- Cloudflare Siteverify must accept a production CAPTCHA token and return the expected hostname, action and session binding. A provider failure rejects the protected submission.
- Persistent limits apply to IP addresses, identifiers, email and second-factor checks. Email codes expire after ten minutes, password challenges after five minutes, and WebAuthn challenges after two minutes. Mail and OTP flows allow up to five attempts per challenge.
- Sessions rotate after successful authentication. Production cookies are host-only, Secure, HttpOnly and SameSite=Lax. Sessions expire after 30 minutes idle or 12 hours overall. CSRF protection, a restrictive Content Security Policy, HSTS and no-store responses protect the account pages.
- The hourly cleanup removes expired challenges and sessions, events older than 90 days and local verification messages older than one day. The setup key, password, email codes, recovery codes and WebAuthn private keys stay out of application event records.

## Verify the build

```sh
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py test
```

The [browser test](../scripts/browser_smoke.py) uses a fresh temporary database, a local mailbox and two Chromium virtual authenticators. It exercises registration, real WebAuthn ceremonies, passkey-only enforcement, mobile password login, recovery, session revocation and factor replacement. To run it, install Playwright into your development environment.

```sh
python -m pip install playwright
python -m playwright install chromium
python scripts/browser_smoke.py
```

The [GitHub Actions workflow](../.github/workflows/test.yml) defines Windows and Linux jobs for pushes and pull requests. The application needs a Python web server when deployed. GitHub Pages serves static content only.

## Project layout

| Path | Contents |
| --- | --- |
| `accounts/access.py`, `accounts/security.py`, `accounts/captcha.py` | Signup, account recovery, factors, sessions and human checks |
| `accounts/passkeys.py`, `accounts/dashboard.py` | WebAuthn, factor management and account security |
| `accounts/templates/`, `accounts/static/` | Responsive application interface and local assets |
| `accounts/tests/`, `scripts/browser_smoke.py` | Server and end-to-end regression tests |
| `keyhaven/settings.py`, `serve.py` | Deployment profiles and the loopback WSGI server |
| `requirements.in`, `requirements.txt` | Direct dependencies and the hash-locked dependency set |
| `runtime/` | Embedded Python and Windows packages in the portable distribution |

To rebuild both release archives from a committed Git checkout, run `python scripts/package_release.py`. It verifies the official Windows runtime checksum, uses the pinned wheel hashes and writes the archives to `dist/`.

The portable build includes the Python Software Foundation’s Windows x64 embedded runtime and PyPI wheels matching the dependency lock. Their licenses are bundled with the runtime and installed package metadata. The [DM Sans license](../licenses/DM-Sans.txt) covers the locally served font.

## Design references

- Passwords, authenticator management and recovery. [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
- Memory-hard password storage. [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- Passkeys and device verification. [FIDO Alliance](https://fidoalliance.org/passkeys/)
- Production CAPTCHA verification. [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/)
