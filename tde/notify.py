"""Opt-in notification outbox with bounded delivery, retry, and digest."""

import asyncio
import json
import logging
import smtplib
import sqlite3
import ssl
from datetime import datetime, timedelta
from email.message import EmailMessage
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from tde.config import Channel, Settings, load_secrets
from tde.schema import iso_utc, utc_now
from tde.store import Store

LOG = logging.getLogger(__name__)
CHANNELS = ("telegram", "email", "webhook")
PRIORITIES = ("low", "medium", "high", "critical")


def learning(db: sqlite3.Connection, days: int, now: datetime) -> bool:
    if not days:
        return False
    row = db.execute("SELECT value FROM metadata WHERE key='started_at'").fetchone()
    return row is None or now < datetime.fromisoformat(row["value"]) + timedelta(days=days)


def active_channels(config: Settings) -> list[tuple[str, Channel]]:
    return [(name, channel) for name in CHANNELS if (channel := getattr(config.notifications, name)).enabled]


def queue_alert(
    db: sqlite3.Connection, config: Settings, alert_id: str, topic: str,
    alert_priority: str, message: str,
) -> None:
    channels = active_channels(config)
    if not channels:
        return
    now = utc_now()
    if learning(db, config.learning_days, now):
        return
    for name, channel in channels:
        if PRIORITIES.index(alert_priority) < PRIORITIES.index(channel.min_priority):
            continue
        if db.execute("""
            SELECT 1 FROM notification_outbox WHERE channel=? AND topic=? AND created>=? LIMIT 1
        """, (name, topic, iso_utc(now - timedelta(seconds=channel.cooldown)))).fetchone():
            continue
        pending = db.execute("""
            SELECT count(*) FROM notification_outbox WHERE channel=? AND state='pending'
        """, (name,)).fetchone()[0]
        if pending >= config.notifications.max_pending_per_channel:
            LOG.warning("notification_outbox_full", extra={"provider": name})
            continue
        due = now if not channel.daily_digest else (now + timedelta(days=1)).replace(
            hour=0, minute=0, second=0, microsecond=0,
        )
        db.execute("""
            INSERT OR IGNORE INTO notification_outbox(channel, alert_id, topic, created, due, message)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (name, alert_id, topic, iso_utc(now), iso_utc(due), message[:3500]))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def post(url: str, payload: dict) -> None:
    address = urlsplit(url)
    if address.scheme != "https" or not address.hostname or address.username:
        raise ValueError("notification endpoint requires HTTPS")
    request = Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with build_opener(NoRedirect()).open(request, timeout=7) as response:
        response.read(4096)


def deliver(config: Settings, channel: str, message: str) -> None:
    secrets = load_secrets(config.secrets_file)
    if channel == "telegram":
        token = secrets["TDE_TELEGRAM_TOKEN"]
        if not all(char.isalnum() or char in "_:-" for char in token):
            raise ValueError("invalid Telegram token")
        post(f"https://api.telegram.org/bot{token}/sendMessage", {
            "chat_id": secrets["TDE_TELEGRAM_CHAT_ID"], "text": message[:3900],
        })
    elif channel == "webhook":
        url = secrets["TDE_WEBHOOK_URL"]
        hostname = urlsplit(url).hostname or ""
        if hostname in {"discord.com", "discordapp.com"}:
            payload = {"content": message[:1900], "allowed_mentions": {"parse": []}}
        else:
            payload = {"text": message[:3500]}
        post(url, payload)
    elif channel == "email":
        email = config.notifications.email
        msg = EmailMessage()
        msg["Subject"] = "Threat Detection Engine alert"
        msg["From"] = secrets["TDE_SMTP_FROM"]
        msg["To"] = secrets["TDE_SMTP_TO"]
        msg.set_content(message)
        tls = ssl.create_default_context()
        client = (smtplib.SMTP_SSL(email.server, email.port, context=tls, timeout=7)
                  if email.tls == "ssl" else smtplib.SMTP(email.server, email.port, timeout=7))
        with client:
            if email.tls == "starttls":
                client.starttls(context=tls)
            if username := secrets.get("TDE_SMTP_USER"):
                client.login(username, secrets["TDE_SMTP_PASSWORD"])
            client.send_message(msg)


def dispatch(store: Store, config: Settings) -> None:
    for name, channel in active_channels(config):
        now = utc_now()
        with store.connect() as db:
            if learning(db, config.learning_days, now):
                return
            used = db.execute("SELECT count(*) FROM notification_deliveries WHERE channel=? AND ts>=?",
                              (name, iso_utc(now - timedelta(hours=1)))).fetchone()[0]
            if used >= channel.max_per_hour:
                continue
            rows = db.execute("""
                SELECT id, attempts, message FROM notification_outbox
                WHERE channel=? AND state='pending' AND due<=? ORDER BY due, id LIMIT ?
            """, (name, iso_utc(now), config.notifications.max_pending_per_channel
                  if channel.daily_digest else 1)).fetchall()
        if not rows:
            continue
        message = rows[0]["message"]
        if channel.daily_digest:
            message = f"TDE daily digest · {len(rows)} alert(s)\n\n" + "\n\n".join(
                row["message"] for row in rows[:12]
            )
        try:
            deliver(config, name, message)
        except Exception as exc:
            LOG.warning("notification_delivery_failed", extra={"provider": name, "reason": type(exc).__name__})
            with store.connect() as db:
                db.executemany("""
                    UPDATE notification_outbox SET attempts=?, due=?, state=? WHERE id=?
                """, [(row["attempts"] + 1,
                      iso_utc(now + timedelta(seconds=30 * 2 ** min(row["attempts"], 6))),
                      "failed" if row["attempts"] >= 5 else "pending", row["id"]) for row in rows])
            continue
        with store.connect() as db:
            db.execute("INSERT INTO notification_deliveries VALUES (?, ?)", (name, iso_utc(now)))
            db.executemany("UPDATE notification_outbox SET state='sent' WHERE id=?",
                           [(row["id"],) for row in rows])


async def notification_worker(store: Store, config: Settings) -> None:
    while True:
        await asyncio.to_thread(dispatch, store, config)
        await asyncio.sleep(3)
