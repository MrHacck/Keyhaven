<p align="center">
  <img src="docs/images/keyhaven.jpg" width="100%" alt="Keyhaven. Passkeys, two-step sign-in and account recovery with Django and WebAuthn.">
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &nbsp;·&nbsp;
  <a href="#app-tour">App tour</a> &nbsp;·&nbsp;
  <a href="docs/guide.md#sign-in-and-recover-access">Recovery</a> &nbsp;·&nbsp;
  <a href="docs/guide.md#security-controls">Security</a> &nbsp;·&nbsp;
  <a href="docs/guide.md#public-hosting-on-one-server">Deployment</a> &nbsp;·&nbsp;
  <a href="docs/guide.md#verify-the-build">Tests</a>
</p>

**Keyhaven** is a self-hosted Django app with two ways to sign in. Use a passkey on your device, or enter a password and a fresh code from your authenticator. The account dashboard lets you review recent activity, sign out other sessions and replace a lost sign-in method.

## App tour

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/sign-in.webp">
  <img src="docs/images/walkthrough.webp" width="100%" alt="A local test account goes through registration, email verification, authenticator setup, recovery codes, passkey registration and both sign-in methods.">
</picture>

<p align="center">
  <a href="docs/images/sign-in.webp">Desktop sign-in</a> &nbsp;·&nbsp;
  <a href="docs/images/mobile.webp">Mobile sign-in</a> &nbsp;·&nbsp;
  <a href="docs/images/dashboard.webp">Account dashboard</a>
</p>

The tour uses a temporary account and a Chromium virtual authenticator. The QR code, one-time codes and recovery codes are hidden.

## Quick start

### Windows

1. [Download the source ZIP](https://github.com/MrHacck/Keyhaven/archive/refs/heads/main.zip) and extract it.
2. Install Python 3.12–3.14 with the Windows Python launcher (`py`) if needed.
3. Double-click **Start-Keyhaven.cmd**. The first run downloads the pinned dependencies and opens [localhost:8000](http://localhost:8000). Keep the terminal open while you use the app.

Already have the **portable Windows x64 ZIP**? It includes Python and the dependencies. [Start the portable build](docs/guide.md#start-on-windows).

### macOS and Linux

With Python 3.12–3.14 installed, run these commands in a terminal.

```sh
git clone https://github.com/MrHacck/Keyhaven.git
cd Keyhaven
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
python serve.py --open
```

### Create your first account

1. Select **Create an account**. Enter a user ID, an email address and a 15–128 character passphrase. Answer the math question.
2. **Verify your email.** In local mode the message stays on your computer. Open **Open-Local-Mail.cmd** on Windows or the newest file in `instance/mail/` on macOS or Linux. Enter the eight-digit code within 10 minutes.
3. **Connect your authenticator.** Scan the QR code, enter the six-digit code and save the eight single-use recovery codes.
4. **Try a passkey.** In **Account security**, name your device and select **Add passkey**. Sign out and choose **Sign in with a passkey** to try it.

Press **Ctrl+C** to stop the server. Accounts persist in `%LOCALAPPDATA%\Keyhaven` on Windows or `instance/` on macOS and Linux by default.

> [!IMPORTANT]
> Local mode uses a file mailbox and a math question for testing. Before accepting public traffic, configure a dedicated HTTPS origin, SMTP, Cloudflare Turnstile and separate production secrets. Follow the [hosting guide](docs/guide.md#public-hosting-on-one-server).

## Inside Keyhaven

| Feature | What happens | Source |
| --- | --- | --- |
| Password sign-in | Django checks the Argon2id hash, then asks for an authenticator or unused recovery code. | [Sign-in flow](accounts/access.py) |
| Passkeys | WebAuthn handles registration and sign-in. Two registered passkeys unlock the option to turn off password sign-in. | [Passkey handling](accounts/passkeys.py) |
| Account recovery | Password resets require email verification and a second factor. A successful reset ends existing sessions. | [Recovery guide](docs/guide.md#sign-in-and-recover-access) |
| Sessions | The dashboard shows active devices and the eight most recent security events. | [Dashboard](accounts/dashboard.py) |
| Human checks | Local arithmetic and production Turnstile verification use separate paths. | [Verification](accounts/captcha.py) |

> [!WARNING]
> Passkey-only mode also disables email resets and recovery-code sign-in. Keep a backup passkey on an independent device. Losing all registered passkeys in this mode locks you out.

## Test the app

From the project directory, use the same Python environment that runs Keyhaven. On Windows with the source launcher, activate it first with `.venv\Scripts\activate.bat` in Command Prompt.

```sh
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py test
```

The [browser test](scripts/browser_smoke.py) registers a temporary account, exercises two virtual passkeys, checks mobile sign-in, revokes a session and resets a password. See the [test instructions](docs/guide.md#verify-the-build) for Playwright setup.

[Project layout and release builds](docs/guide.md#project-layout) · [Windows and Linux workflow](.github/workflows/test.yml) · [Design references](docs/guide.md#design-references)
