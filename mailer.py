"""Sending the sign-up verification email through Brevo's HTTP API.

The API key and sender address come from the environment (see .env.example). If they are not
set, the mailer runs in DEMO mode: it prints the code to the server console and reports back
that no real email went out, so the sign-up flow still works for an offline demo.
"""

import json
import os
import urllib.error
import urllib.request

BREVO_URL = "https://api.brevo.com/v3/smtp/email"


def _env(key, default=""):
    return os.environ.get(key, default).strip()


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def is_configured():
    return bool(_env("BREVO_API_KEY") and _env("BREVO_SENDER"))


def send_otp(to_email, to_name, code):
    """Email a one-time code. Returns 'sent' when Brevo accepts it, or 'demo' when no key is
    configured (the code is logged instead). Raises RuntimeError if a configured send fails."""
    key = _env("BREVO_API_KEY")
    sender = _env("BREVO_SENDER")
    sender_name = _env("BREVO_SENDER_NAME", "CyberNova")

    if not key or not sender:
        print(f"[CyberNova DEMO] email not configured \u2014 code for {to_email}: {code}", flush=True)
        return "demo"

    name, mail_code = _esc(to_name), _esc(code)
    body = {
        "sender": {"name": sender_name, "email": sender},
        "to": [{"email": to_email, "name": to_name}],
        "subject": "Your CyberNova verification code",
        "htmlContent": (
            f"<p>Hi {name},</p>"
            f"<p>Your CyberNova sign-up code is "
            f"<b style='font-size:22px;letter-spacing:3px'>{mail_code}</b>.</p>"
            f"<p>It expires in 10 minutes. If you did not request this, you can ignore this email.</p>"
            f"<p>\u2014 CyberNova</p>"),
        "textContent": f"Your CyberNova sign-up code is {code}. It expires in 10 minutes.",
    }
    req = urllib.request.Request(
        BREVO_URL, data=json.dumps(body).encode(),
        headers={"api-key": key, "content-type": "application/json", "accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()
        return "sent"
    except urllib.error.HTTPError as e:
        snippet = e.read().decode("utf-8", "replace")[:300]
        print(f"[CyberNova] Brevo rejected the email ({e.code}): {snippet}", flush=True)
        raise RuntimeError("The email service refused the message. Check the sender and API key.") from e
    except Exception as e:                       # network down, timeout, bad host
        print(f"[CyberNova] could not reach Brevo: {e}", flush=True)
        raise RuntimeError("Could not reach the email service. Check the internet connection.") from e
