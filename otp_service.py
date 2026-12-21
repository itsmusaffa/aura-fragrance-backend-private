"""Gmail OTP delivery and verification.

Security properties:
- Codes are generated with ``secrets`` (cryptographically secure).
- Codes expire after ``OTP_TTL_SECONDS``.
- Each code allows at most ``MAX_OTP_ATTEMPTS`` verification attempts.
- The store is in-memory: fine for a single process, but multi-worker or
  serverless deployments (e.g. Vercel) should swap it for Redis.
"""
import logging
import os
import secrets
import smtplib
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger("aura.otp")

# Configuration & security section
OTP_TTL_SECONDS = 300
# Configuration & security section
OTP_COOLDOWN_SECONDS = 60  # 5 minutes
MAX_OTP_ATTEMPTS = 5

# email -> {"code": str, "expires_at": float (monotonic), "attempts": int}
otp_store: dict[str, dict] = {}


# Configuration & security section
def generate_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _purge_expired() -> None:
    now = time.monotonic()
    for key in [k for k, v in otp_store.items() if v["expires_at"] <= now]:
        del otp_store[key]


# Configuration & security section
def send_otp_email(receiver_email: str) -> bool:
    clean_key = receiver_email.strip().lower()
    existing_entry = otp_store.get(clean_key)
    if existing_entry and (time.time() - existing_entry.get("sent_at", 0.0)) < OTP_COOLDOWN_SECONDS:
        wait_sec = int(OTP_COOLDOWN_SECONDS - (time.time() - existing_entry.get("sent_at", 0.0))) + 1
        raise ValueError(f"Please wait {wait_sec} seconds before requesting another OTP.")
    sender_email = os.getenv("SENDER_EMAIL", "").strip()
    app_password = os.getenv("APP_PASSWORD", "").strip()
    if not sender_email or not app_password:
        logger.error("SENDER_EMAIL / APP_PASSWORD not configured; cannot send OTP")
        return False

    receiver = receiver_email.strip().lower()
    otp = generate_otp()

    msg = MIMEMultipart()
    msg["From"] = f"Aura Fragrance World <{sender_email}>"
    msg["To"] = receiver
    msg["Subject"] = "Your Aura Fragrance World Verification OTP"
    body = f"""
    <html>
      <body style="font-family: Arial, sans-serif; color: #333;">
        <h2>Aura Fragrance World</h2>
        <p>Your one-time verification code (OTP) is:</p>
        <h1 style="color: #6b1d2f; letter-spacing: 5px;">{otp}</h1>
        <p>This code is valid for 5 minutes. Do not share this code with anyone.</p>
      </body>
    </html>
    """
    msg.attach(MIMEText(body, "html"))

    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=10) as server:
            server.starttls()
            server.login(sender_email, app_password.replace(" ", ""))
            server.sendmail(sender_email, receiver, msg.as_string())
    except Exception:
        logger.exception("Failed to send OTP email to %s", receiver)
        return False

    _purge_expired()
    otp_store[receiver] = {
        "code": otp,
        "expires_at": time.monotonic() + OTP_TTL_SECONDS,
        "attempts": 0,
        "sent_at": time.time(),
    }
    return True


# Configuration & security section
def verify_otp_code(email: str, code: str, consume: bool = True) -> bool:
    clean_email = email.strip().lower()
    _purge_expired()

    entry = otp_store.get(clean_email)
    if entry is None:
        return False

    entry["attempts"] += 1
    if entry["attempts"] > MAX_OTP_ATTEMPTS:
        # Too many guesses: burn the code so it cannot be brute-forced.
        del otp_store[clean_email]
        return False

    if secrets.compare_digest(entry["code"], code.strip()):
        if consume: del otp_store[clean_email]
        return True
    return False

