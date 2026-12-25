import os, smtplib, ssl, logging
from email.message import EmailMessage
import httpx

# httpx logs full URLs at INFO, and the Telegram URL contains the bot token.
logging.getLogger("httpx").setLevel(logging.WARNING)


def channels():
    return {
        "Telegram": all(os.getenv(x) for x in ["TELEGRAM_TOKEN", "TELEGRAM_CHAT"]),
        "Email": all(
            os.getenv(x)
            for x in ["SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "ALERT_TO"]
        ),
    }


def notify(message):
    env = os.environ
    for name, enabled in channels().items():
        if not enabled:
            continue
        try:
            if name == "Telegram":
                httpx.post(
                    "https://api.telegram.org/bot"
                    + env["TELEGRAM_TOKEN"]
                    + "/sendMessage",
                    json={"chat_id": env["TELEGRAM_CHAT"], "text": message},
                    timeout=5,
                ).raise_for_status()
            else:
                mail = EmailMessage()
                mail["From"] = env["SMTP_USER"]
                mail["To"] = env["ALERT_TO"]
                mail["Subject"] = "AccessGuard • Cảnh báo"
                mail.set_content(message)
                with smtplib.SMTP_SSL(
                    env["SMTP_HOST"],
                    int(env.get("SMTP_PORT", "465")),
                    timeout=5,
                    context=ssl.create_default_context(),
                ) as smtp:
                    smtp.login(env["SMTP_USER"], env["SMTP_PASSWORD"])
                    smtp.send_message(mail)
        except Exception:
            logging.warning("Không gửi được cảnh báo qua %s", name)
