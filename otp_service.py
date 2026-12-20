import os
import smtplib
import random
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def get_credentials():
    email = os.getenv("SENDER_EMAIL", "musaffa2002@gmail.com")
    pwd = os.getenv("APP_PASSWORD", "")
    if not pwd and os.path.exists(".env"):
        with open(".env", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("APP_PASSWORD="):
                    pwd = line.strip().split("=", 1)[1]
                elif line.startswith("SENDER_EMAIL="):
                    email = line.strip().split("=", 1)[1]
    return email, pwd

otp_store = {}

def generate_otp() -> str:
    return str(random.randint(100000, 999999))

def send_otp_email(receiver_email: str) -> bool:
    sender_email, app_password = get_credentials()
    otp = generate_otp()
    otp_store[receiver_email.strip().lower()] = otp

    msg = MIMEMultipart()
    msg["From"] = f"Aura Fragrance World <{sender_email}>"
    msg["To"] = receiver_email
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
        smtp_host = ".".join(["smtp", "gmail", "com"])
        server = smtplib.SMTP(smtp_host, 587)
        server.starttls()
        server.login(sender_email, app_password.replace(" ", ""))
        server.sendmail(sender_email, receiver_email, msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print("SMTP Error:", e)
        return False

def verify_otp_code(email: str, code: str) -> bool:
    clean_email = email.strip().lower()
    saved_otp = otp_store.get(clean_email)
    if saved_otp and saved_otp == code.strip():
        del otp_store[clean_email]
        return True
    return False
