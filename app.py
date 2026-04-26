import discord
from discord import app_commands
from discord.ext import commands, tasks
import sqlite3
import asyncio
import time
import json
import re
import os
import hmac
import hashlib
import secrets
import base64
import threading
from datetime import datetime, timezone
from typing import Optional, Any, List, Tuple
from urllib.parse import urlencode
from dotenv import load_dotenv

import requests
from flask import Flask, request, render_template

load_dotenv()

TOKEN = os.getenv("DISCORD_BOT_TOKEN", "PUT_YOUR_BOT_TOKEN_HERE")
DB_PATH = os.getenv("DB_PATH", "moealturej_verification.db")

DISCORD_CLIENT_ID = os.getenv("DISCORD_CLIENT_ID", "PUT_CLIENT_ID_HERE")
DISCORD_CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET", "PUT_CLIENT_SECRET_HERE")
OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "http://127.0.0.1:8080/oauth/callback")
PUBLIC_VERIFY_BASE_URL = os.getenv("PUBLIC_VERIFY_BASE_URL", "http://127.0.0.1:8080").rstrip("/")

IP_HASH_SECRET = os.getenv("IP_HASH_SECRET", "CHANGE_ME_TO_A_LONG_RANDOM_SECRET")
WEB_SESSION_SECRET = os.getenv("WEB_SESSION_SECRET", "CHANGE_ME_TO_A_DIFFERENT_LONG_RANDOM_SECRET")

WEB_HOST = os.getenv("WEB_HOST", "0.0.0.0")
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))

BRAND_NAME = os.getenv("BRAND_NAME", "moealturej verification")
LOGO_URL = os.getenv("LOGO_URL", "https://i.postimg.cc/x1gd4s8r/verify.png")
EMBED_IMAGE_URL = os.getenv("EMBED_IMAGE_URL", LOGO_URL)

BRAND_COLOR = int(os.getenv("BRAND_COLOR", "0x9B5CFF"), 0)
SUCCESS_COLOR = int(os.getenv("SUCCESS_COLOR", "0x63E6BE"), 0)
WARNING_COLOR = int(os.getenv("WARNING_COLOR", "0xFFB020"), 0)
DANGER_COLOR = int(os.getenv("DANGER_COLOR", "0xFF5050"), 0)

ENV_VERIFIED_ROLE_ID = int(os.getenv("VERIFIED_ROLE_ID", "0") or 0)
ENV_UNVERIFIED_ROLE_ID = int(os.getenv("UNVERIFIED_ROLE_ID", "0") or 0)
ENV_QUARANTINE_ROLE_ID = int(os.getenv("QUARANTINE_ROLE_ID", "0") or 0)
ENV_LOG_CHANNEL_ID = int(os.getenv("LOG_CHANNEL_ID", "0") or 0)
ENV_VERIFICATION_CHANNEL_ID = int(os.getenv("VERIFICATION_CHANNEL_ID", "0") or 0)

VERIFY_LINK_TTL_SECONDS = int(os.getenv("VERIFY_LINK_TTL_SECONDS", "600") or 600)

# -----------------------------
# DISCORD / FLASK
# -----------------------------

intents = discord.Intents.default()
intents.guilds = True
intents.members = True
intents.messages = True
intents.message_content = True

bot = commands.Bot(command_prefix="!", intents=intents)
app = Flask(__name__, template_folder="templates")

# -----------------------------
# DATABASE
# -----------------------------

def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS guild_config (
                guild_id INTEGER PRIMARY KEY,
                verified_role_id INTEGER,
                unverified_role_id INTEGER,
                log_channel_id INTEGER,
                verification_channel_id INTEGER,
                quarantine_role_id INTEGER,
                min_account_age_days INTEGER DEFAULT 7,
                risk_threshold_verify INTEGER DEFAULT 55,
                risk_threshold_quarantine INTEGER DEFAULT 75,
                raid_join_count INTEGER DEFAULT 8,
                raid_window_seconds INTEGER DEFAULT 60,
                lockdown_enabled INTEGER DEFAULT 1,
                lockdown_duration_seconds INTEGER DEFAULT 600,
                auto_quarantine INTEGER DEFAULT 1,
                require_web INTEGER DEFAULT 1,
                web_risk_repeated_ip INTEGER DEFAULT 30,
                web_risk_vpn_asn INTEGER DEFAULT 25,
                updated_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS user_risk (
                guild_id INTEGER,
                user_id INTEGER,
                risk_score INTEGER DEFAULT 0,
                reasons TEXT DEFAULT '[]',
                status TEXT DEFAULT 'new',
                joined_at INTEGER,
                verified_at INTEGER,
                last_seen INTEGER,
                message_count INTEGER DEFAULT 0,
                deleted_message_count INTEGER DEFAULT 0,
                mention_count INTEGER DEFAULT 0,
                link_count INTEGER DEFAULT 0,
                web_verified INTEGER DEFAULT 0,
                ip_hash TEXT,
                ip_prefix_hash TEXT,
                asn TEXT,
                country TEXT,
                device_hash TEXT,
                PRIMARY KEY (guild_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS verification_sessions (
                guild_id INTEGER,
                user_id INTEGER,
                web_token TEXT,
                web_verified INTEGER DEFAULT 0,
                created_at INTEGER,
                expires_at INTEGER,
                attempts INTEGER DEFAULT 0,
                passed_button INTEGER DEFAULT 0,
                passed_code INTEGER DEFAULT 1,
                passed_math INTEGER DEFAULT 1,
                PRIMARY KEY (guild_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS web_oauth_states (
                state TEXT PRIMARY KEY,
                guild_id INTEGER,
                user_id INTEGER,
                created_at INTEGER,
                expires_at INTEGER,
                used INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS web_fingerprints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER,
                user_id INTEGER,
                ip_hash TEXT,
                ip_prefix_hash TEXT,
                user_agent_hash TEXT,
                device_hash TEXT,
                asn TEXT,
                country TEXT,
                risk_delta INTEGER DEFAULT 0,
                reasons TEXT DEFAULT '[]',
                created_at INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_web_fingerprints_ip ON web_fingerprints(guild_id, ip_hash);
            CREATE INDEX IF NOT EXISTS idx_web_fingerprints_prefix ON web_fingerprints(guild_id, ip_prefix_hash);

            CREATE TABLE IF NOT EXISTS join_events (
                guild_id INTEGER,
                user_id INTEGER,
                joined_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS shadowbans (
                guild_id INTEGER,
                user_id INTEGER,
                reason TEXT,
                created_by INTEGER,
                created_at INTEGER,
                PRIMARY KEY (guild_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS moderation_patterns (
                guild_id INTEGER,
                pattern_type TEXT,
                pattern_value TEXT,
                weight INTEGER DEFAULT 10,
                hits INTEGER DEFAULT 0,
                created_at INTEGER,
                PRIMARY KEY (guild_id, pattern_type, pattern_value)
            );

            CREATE TABLE IF NOT EXISTS lockdowns (
                guild_id INTEGER PRIMARY KEY,
                active INTEGER DEFAULT 0,
                started_at INTEGER,
                expires_at INTEGER,
                reason TEXT
            );
            """
        )

        # Safe migrations for older db files
        def has_col(table: str, col: str) -> bool:
            cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
            return col in cols

        guild_cols = {
            "require_web": "ALTER TABLE guild_config ADD COLUMN require_web INTEGER DEFAULT 1",
            "web_risk_repeated_ip": "ALTER TABLE guild_config ADD COLUMN web_risk_repeated_ip INTEGER DEFAULT 30",
            "web_risk_vpn_asn": "ALTER TABLE guild_config ADD COLUMN web_risk_vpn_asn INTEGER DEFAULT 25",
        }
        for col, sql in guild_cols.items():
            if not has_col("guild_config", col):
                conn.execute(sql)

        user_cols = {
            "web_verified": "ALTER TABLE user_risk ADD COLUMN web_verified INTEGER DEFAULT 0",
            "ip_hash": "ALTER TABLE user_risk ADD COLUMN ip_hash TEXT",
            "ip_prefix_hash": "ALTER TABLE user_risk ADD COLUMN ip_prefix_hash TEXT",
            "asn": "ALTER TABLE user_risk ADD COLUMN asn TEXT",
            "country": "ALTER TABLE user_risk ADD COLUMN country TEXT",
            "device_hash": "ALTER TABLE user_risk ADD COLUMN device_hash TEXT",
        }
        for col, sql in user_cols.items():
            if not has_col("user_risk", col):
                conn.execute(sql)

        session_cols = {
            "web_token": "ALTER TABLE verification_sessions ADD COLUMN web_token TEXT",
            "web_verified": "ALTER TABLE verification_sessions ADD COLUMN web_verified INTEGER DEFAULT 0",
            "attempts": "ALTER TABLE verification_sessions ADD COLUMN attempts INTEGER DEFAULT 0",
            "passed_button": "ALTER TABLE verification_sessions ADD COLUMN passed_button INTEGER DEFAULT 0",
            "passed_code": "ALTER TABLE verification_sessions ADD COLUMN passed_code INTEGER DEFAULT 1",
            "passed_math": "ALTER TABLE verification_sessions ADD COLUMN passed_math INTEGER DEFAULT 1",
        }
        for col, sql in session_cols.items():
            if not has_col("verification_sessions", col):
                conn.execute(sql)


# -----------------------------
# HELPERS
# -----------------------------

def now_ts() -> int:
    return int(time.time())


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def safe_json_loads(value: str, fallback: Any) -> Any:
    try:
        return json.loads(value)
    except Exception:
        return fallback


def account_age_days(member: discord.Member) -> int:
    return max(0, int((utc_now() - member.created_at).total_seconds() // 86400))


def ensure_config(guild_id: int) -> sqlite3.Row:
    with db() as conn:
        row = conn.execute("SELECT * FROM guild_config WHERE guild_id = ?", (guild_id,)).fetchone()
        if not row:
            conn.execute(
                """
                INSERT INTO guild_config
                (guild_id, verified_role_id, unverified_role_id, log_channel_id, verification_channel_id, quarantine_role_id, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    guild_id,
                    ENV_VERIFIED_ROLE_ID or None,
                    ENV_UNVERIFIED_ROLE_ID or None,
                    ENV_LOG_CHANNEL_ID or None,
                    ENV_VERIFICATION_CHANNEL_ID or None,
                    ENV_QUARANTINE_ROLE_ID or None,
                    now_ts(),
                ),
            )
            row = conn.execute("SELECT * FROM guild_config WHERE guild_id = ?", (guild_id,)).fetchone()
        return row


def get_config(guild_id: int) -> sqlite3.Row:
    return ensure_config(guild_id)


def cfg_id(cfg: sqlite3.Row, key: str, env_value: int = 0) -> Optional[int]:
    # ENV always wins. If env is 0/missing, use DB.
    if env_value:
        return int(env_value)
    try:
        value = cfg[key]
        return int(value) if value else None
    except Exception:
        return None


def hash_secret(value: str) -> str:
    return hmac.new(IP_HASH_SECRET.encode(), value.encode(), hashlib.sha256).hexdigest()


def make_state(guild_id: int, user_id: int) -> str:
    raw = f"{guild_id}:{user_id}:{secrets.token_urlsafe(24)}"
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def get_client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def ip_prefix(ip: str) -> str:
    if ":" in ip:
        return ":".join(ip.split(":")[:4])
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0"
    return ip


def get_geo_asn_stub(ip: str) -> Tuple[Optional[str], Optional[str]]:
    return None, None


def detect_basic_vpn_asn(asn: Optional[str], user_agent: str) -> bool:
    if not asn:
        return False
    bad_words = ["hosting", "cloud", "datacenter", "vpn", "proxy", "server", "ovh", "digitalocean", "aws", "amazon", "google cloud", "microsoft", "azure", "hetzner"]
    return any(w in asn.lower() for w in bad_words)


def user_avatar_url(member: discord.Member) -> str:
    return member.display_avatar.replace(size=256).url


def branded_embed(
    title: str,
    description: str,
    color: int = BRAND_COLOR,
    *,
    image: bool = False,
    thumbnail_url: Optional[str] = None,
    image_url: Optional[str] = None,
    footer: bool = False,
) -> discord.Embed:
    """Clean moealturej embed helper.

    Updated behavior:
    - No timestamp at the bottom.
    - No footer unless footer=True.
    - No large image unless image=True or image_url is passed.
    - Logs can pass thumbnail_url=user_avatar_url(member) to use the user's avatar.
    """
    embed = discord.Embed(title=title, description=description, color=color)

    if thumbnail_url:
        embed.set_thumbnail(url=thumbnail_url)
    elif LOGO_URL:
        embed.set_thumbnail(url=LOGO_URL)

    final_image_url = image_url or (EMBED_IMAGE_URL if image else None)
    if final_image_url:
        embed.set_image(url=final_image_url)

    if footer:
        if LOGO_URL:
            embed.set_footer(text=BRAND_NAME, icon_url=LOGO_URL)
        else:
            embed.set_footer(text=BRAND_NAME)

    return embed


async def send_safe_dm(member: discord.Member, embed: discord.Embed) -> None:
    try:
        await member.send(embed=embed)
    except discord.Forbidden:
        pass


async def log_event(
    guild: discord.Guild,
    title: str,
    description: str,
    color: int = BRAND_COLOR,
    *,
    thumbnail_url: Optional[str] = None,
) -> None:
    cfg = get_config(guild.id)
    channel_id = cfg_id(cfg, "log_channel_id", ENV_LOG_CHANNEL_ID)
    if not channel_id:
        print(f"[LOG:NO_CHANNEL] {title}: {description}")
        return

    channel = guild.get_channel(int(channel_id))
    if not isinstance(channel, discord.TextChannel):
        print(f"[LOG:BAD_CHANNEL] {title}: channel_id={channel_id}")
        return

    try:
        await channel.send(
            embed=branded_embed(
                title,
                description,
                color,
                thumbnail_url=thumbnail_url,
                footer=False,
            )
        )
    except discord.Forbidden:
        print(f"[LOG:NO_PERMS] Cannot send to log channel {channel_id}: {title}")
    except Exception as e:
        print(f"[LOG:ERROR] {type(e).__name__}: {e}")


async def log_verification_result(member: discord.Member, success: bool, reason: str, risk_score: int = 0) -> None:
    title = "Verification success" if success else "Verification failed"
    color = SUCCESS_COLOR if success else DANGER_COLOR
    result = "success" if success else "failed"
    await log_event(
        member.guild,
        title,
        (
            f"**User:** {member.mention}\n"
            f"**User ID:** `{member.id}`\n"
            f"**Result:** `{result}`\n"
            f"**Risk:** `{risk_score}/100`\n"
            f"**Reason:** {reason}"
        ),
        color,
        thumbnail_url=user_avatar_url(member),
    )


def role_position_check(member: discord.Member, role: discord.Role) -> Tuple[bool, str]:
    bot_member = member.guild.me
    if not bot_member:
        return False, "Bot member object is missing."

    if not member.guild.me.guild_permissions.manage_roles:
        return False, "Bot is missing Manage Roles permission."

    if role >= bot_member.top_role:
        return False, f"Bot role is too low. Move the bot's highest role above `{role.name}`."

    return True, "OK"


async def give_role(member: discord.Member, role_id: Optional[int]) -> bool:
    if not role_id:
        print("[ROLE ERROR] No role ID provided.")
        return False

    role = member.guild.get_role(int(role_id))
    if not role:
        print(f"[ROLE ERROR] Role ID {role_id} not found.")
        return False

    if role in member.roles:
        return True

    ok, reason = role_position_check(member, role)
    if not ok:
        print(f"[ROLE ERROR] {reason}")
        return False

    try:
        await member.add_roles(role, reason="moealturej verification role update")
        print(f"[ROLE OK] Added role {role.id} to {member.id}")
        return True
    except discord.Forbidden:
        print("[ROLE ERROR] discord.Forbidden")
        return False
    except Exception as e:
        print(f"[ROLE ERROR] {type(e).__name__}: {e}")
        return False


async def remove_role(member: discord.Member, role_id: Optional[int]) -> bool:
    if not role_id:
        return True

    role = member.guild.get_role(int(role_id))
    if not role or role not in member.roles:
        return True

    ok, reason = role_position_check(member, role)
    if not ok:
        print(f"[ROLE REMOVE ERROR] {reason}")
        return False

    try:
        await member.remove_roles(role, reason="moealturej verification role cleanup")
        return True
    except Exception as e:
        print(f"[ROLE REMOVE ERROR] {type(e).__name__}: {e}")
        return False


def member_has_role(member: discord.Member, role_id: Optional[int]) -> bool:
    return bool(role_id and any(r.id == int(role_id) for r in member.roles))


def is_member_verified(member: discord.Member, cfg: sqlite3.Row) -> bool:
    verified_role_id = cfg_id(cfg, "verified_role_id", ENV_VERIFIED_ROLE_ID)
    if member_has_role(member, verified_role_id):
        return True

    with db() as conn:
        row = conn.execute(
            "SELECT status FROM user_risk WHERE guild_id = ? AND user_id = ?",
            (member.guild.id, member.id),
        ).fetchone()

    return bool(row and row["status"] == "verified")


# -----------------------------
# RISK
# -----------------------------

def calculate_join_risk(member: discord.Member, cfg: sqlite3.Row) -> Tuple[int, List[str]]:
    risk = 0
    reasons: List[str] = []

    age = account_age_days(member)
    min_age = int(cfg["min_account_age_days"])

    if age < 1:
        risk += 45
        reasons.append("Account is less than 1 day old")
    elif age < min_age:
        risk += 25
        reasons.append(f"Account age is below {min_age} days")
    elif age < 30:
        risk += 8
        reasons.append("Account is under 30 days old")

    name_block = f"{member.name} {member.display_name}".lower()

    if re.search(r"discord\.gg|free nitro|airdrop|steam gift|crypto|promo", name_block):
        risk += 30
        reasons.append("Suspicious username/display name keywords")

    if len(re.findall(r"\d", member.name)) >= 5:
        risk += 8
        reasons.append("Username contains many numbers")

    if member.default_avatar == member.avatar:
        risk += 8
        reasons.append("Default avatar")

    return min(100, risk), reasons


def update_user_risk(guild_id: int, user_id: int, delta: int, reason: str) -> int:
    with db() as conn:
        row = conn.execute(
            "SELECT risk_score, reasons FROM user_risk WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        ).fetchone()

        if row:
            reasons = safe_json_loads(row["reasons"], [])
            reasons.append(reason)
            new_score = max(0, min(100, int(row["risk_score"]) + delta))
            conn.execute(
                "UPDATE user_risk SET risk_score = ?, reasons = ?, last_seen = ? WHERE guild_id = ? AND user_id = ?",
                (new_score, json.dumps(reasons[-30:]), now_ts(), guild_id, user_id),
            )
            return new_score

        score = max(0, min(100, delta))
        conn.execute(
            """
            INSERT INTO user_risk
            (guild_id, user_id, risk_score, reasons, status, joined_at, last_seen)
            VALUES (?, ?, ?, ?, 'new', ?, ?)
            """,
            (guild_id, user_id, score, json.dumps([reason]), now_ts(), now_ts()),
        )
        return score


# -----------------------------
# WEB VERIFICATION
# -----------------------------

VERIFY_PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{{ brand_name }}</title>
  <style>
    :root{--bg:#05030b;--card:rgba(255,255,255,.08);--line:rgba(255,255,255,.14);--text:#fff;--muted:#bdb5d8;--purple:#9b5cff;--purple2:#c084fc;--green:#63e6be}
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;color:var(--text);font-family:Inter,system-ui,Segoe UI,Arial,sans-serif;display:grid;place-items:center;padding:24px;background:radial-gradient(circle at 20% 15%,rgba(155,92,255,.38),transparent 34%),radial-gradient(circle at 90% 20%,rgba(192,132,252,.22),transparent 30%),linear-gradient(135deg,#040208,#090617,#030207)}
    .card{width:min(620px,100%);background:linear-gradient(180deg,rgba(255,255,255,.09),rgba(255,255,255,.045));border:1px solid var(--line);border-radius:32px;padding:34px;box-shadow:0 30px 100px rgba(0,0,0,.55);backdrop-filter:blur(20px)}
    .logo{width:74px;height:74px;border-radius:22px;object-fit:contain;margin-bottom:20px;filter:drop-shadow(0 0 22px rgba(155,92,255,.45))}
    .pill{display:inline-flex;gap:8px;align-items:center;padding:8px 12px;border-radius:999px;border:1px solid rgba(255,255,255,.13);background:rgba(255,255,255,.06);color:#d8ccff;font-size:13px;font-weight:800;margin-bottom:16px}
    .dot{width:8px;height:8px;border-radius:999px;background:var(--green);box-shadow:0 0 18px var(--green)}
    h1{margin:0 0 12px;font-size:clamp(32px,7vw,50px);line-height:.96;letter-spacing:-.06em;background:linear-gradient(135deg,#fff,#cdb7ff 45%,#9b5cff);-webkit-background-clip:text;background-clip:text;color:transparent}
    p{color:var(--muted);line-height:1.7;font-size:16px}
    .btn{display:flex;align-items:center;justify-content:center;margin-top:24px;background:linear-gradient(135deg,var(--purple),var(--purple2));padding:15px 20px;color:#fff;border-radius:17px;text-decoration:none;font-weight:900;box-shadow:0 16px 45px rgba(155,92,255,.34)}
    .small{font-size:12.5px;color:#9b94b8;margin-top:22px}
  </style>
</head>
<body>
  <main class="card">
    <img class="logo" src="{{ logo_url }}" alt="logo">
    <div class="pill"><span class="dot"></span> Secure Discord verification</div>
    <h1>{{ brand_name }}</h1>
    <p>{{ message }}</p>
    {% if auth_url %}<a class="btn" href="{{ auth_url }}">Continue with Discord →</a>{% endif %}
    <p class="small">This protects the server from bots, raids, and alt abuse. Raw IP addresses are not stored.</p>
  </main>
</body>
</html>
"""


def render_verify_page(message: str, auth_url: Optional[str] = None, status: str = "secure"):
    return render_template(
        "verify.html",
        brand_name=BRAND_NAME,
        logo_url=LOGO_URL,
        message=message,
        auth_url=auth_url,
        status=status,
    )



def render_success_page(message: str, guild_id: Optional[int] = None):
    return render_template(
        "success.html",
        brand_name=BRAND_NAME,
        logo_url=LOGO_URL,
        message=message,
        guild_id=guild_id or "@me",
    )


def record_web_fingerprint(guild_id: int, user_id: int, ip: str, user_agent: str, asn: Optional[str], country: Optional[str]) -> Tuple[int, List[str]]:
    cfg = get_config(guild_id)
    ip_h = hash_secret(ip)
    prefix_h = hash_secret(ip_prefix(ip))
    ua_h = hash_secret(user_agent[:500])
    device_h = hash_secret((user_agent[:500] + "|" + request.headers.get("Accept-Language", "")[:80]))

    risk_delta = 0
    reasons: List[str] = []

    with db() as conn:
        same_ip_users = conn.execute(
            "SELECT COUNT(DISTINCT user_id) AS c FROM web_fingerprints WHERE guild_id = ? AND ip_hash = ? AND user_id != ?",
            (guild_id, ip_h, user_id),
        ).fetchone()["c"]

        same_device_users = conn.execute(
            "SELECT COUNT(DISTINCT user_id) AS c FROM web_fingerprints WHERE guild_id = ? AND device_hash = ? AND user_id != ?",
            (guild_id, device_h, user_id),
        ).fetchone()["c"]

    if same_ip_users >= 1:
        risk_delta += int(cfg["web_risk_repeated_ip"])
        reasons.append(f"Same IP hash seen on {same_ip_users} other account(s)")

    if same_device_users >= 1:
        risk_delta += 25
        reasons.append(f"Same browser/device hash seen on {same_device_users} other account(s)")

    if detect_basic_vpn_asn(asn, user_agent):
        risk_delta += int(cfg["web_risk_vpn_asn"])
        reasons.append("Possible VPN/proxy/datacenter ASN")

    if not user_agent or len(user_agent) < 15:
        risk_delta += 10
        reasons.append("Missing or unusual browser user-agent")

    with db() as conn:
        conn.execute(
            """
            INSERT INTO web_fingerprints
            (guild_id, user_id, ip_hash, ip_prefix_hash, user_agent_hash, device_hash, asn, country, risk_delta, reasons, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (guild_id, user_id, ip_h, prefix_h, ua_h, device_h, asn, country, risk_delta, json.dumps(reasons), now_ts()),
        )

        conn.execute(
            """
            INSERT INTO user_risk
            (guild_id, user_id, risk_score, reasons, status, joined_at, last_seen, web_verified, ip_hash, ip_prefix_hash, asn, country, device_hash)
            VALUES (?, ?, 0, '[]', 'new', ?, ?, 1, ?, ?, ?, ?, ?)
            ON CONFLICT(guild_id, user_id) DO UPDATE SET
                web_verified = 1,
                ip_hash = excluded.ip_hash,
                ip_prefix_hash = excluded.ip_prefix_hash,
                asn = excluded.asn,
                country = excluded.country,
                device_hash = excluded.device_hash,
                last_seen = excluded.last_seen
            """,
            (guild_id, user_id, now_ts(), now_ts(), ip_h, prefix_h, asn, country, device_h),
        )

        conn.execute(
            "UPDATE verification_sessions SET web_verified = 1 WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        )

    if risk_delta:
        for r in reasons:
            update_user_risk(guild_id, user_id, 0, f"Web check: {r}")
        final_score = update_user_risk(guild_id, user_id, risk_delta, f"Web fingerprint risk +{risk_delta}")
    else:
        final_score = update_user_risk(guild_id, user_id, 0, "Web verification passed")

    return final_score, reasons


@app.route("/verify/<token>")
def web_verify_start(token: str):
    with db() as conn:
        row = conn.execute(
            "SELECT guild_id, user_id, expires_at FROM verification_sessions WHERE web_token = ?",
            (token,),
        ).fetchone()

    if not row or int(row["expires_at"]) <= now_ts():
        return render_verify_page("This verification link is invalid or expired. Go back to Discord and click Verify again.", status="expired"), 400

    state = make_state(int(row["guild_id"]), int(row["user_id"]))

    with db() as conn:
        conn.execute(
            "INSERT INTO web_oauth_states (state, guild_id, user_id, created_at, expires_at, used) VALUES (?, ?, ?, ?, ?, 0)",
            (state, int(row["guild_id"]), int(row["user_id"]), now_ts(), now_ts() + 600),
        )

    params = {
        "client_id": DISCORD_CLIENT_ID,
        "redirect_uri": OAUTH_REDIRECT_URI,
        "response_type": "code",
        "scope": "identify",
        "state": state,
        "prompt": "none",
    }

    auth_url = "https://discord.com/api/oauth2/authorize?" + urlencode(params)
    return render_verify_page("Click below to complete your secure verification. After Discord confirms your account, your verified role is added automatically.", auth_url=auth_url)


@app.route("/oauth/callback")
def oauth_callback():
    code = request.args.get("code")
    state = request.args.get("state")

    if not code or not state:
        return render_verify_page("Missing OAuth information. Go back to Discord and click Verify again.", status="error"), 400

    with db() as conn:
        row = conn.execute("SELECT * FROM web_oauth_states WHERE state = ?", (state,)).fetchone()

        if not row or int(row["used"]) or int(row["expires_at"]) <= now_ts():
            return render_verify_page("This session expired. Go back to Discord and click Verify again.", status="expired"), 400

        conn.execute("UPDATE web_oauth_states SET used = 1 WHERE state = ?", (state,))

    token_res = requests.post(
        "https://discord.com/api/oauth2/token",
        data={
            "client_id": DISCORD_CLIENT_ID,
            "client_secret": DISCORD_CLIENT_SECRET,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": OAUTH_REDIRECT_URI,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=12,
    )

    if token_res.status_code != 200:
        print("[OAUTH ERROR]", token_res.status_code, token_res.text[:300])
        return render_verify_page("Discord login could not be completed. Try again from Discord.", status="error"), 400

    access_token = token_res.json().get("access_token")

    user_res = requests.get(
        "https://discord.com/api/users/@me",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=12,
    )

    if user_res.status_code != 200:
        return render_verify_page("We could not confirm your Discord profile. Try again from Discord.", status="error"), 400

    discord_user_id = int(user_res.json()["id"])

    if discord_user_id != int(row["user_id"]):
        update_user_risk(int(row["guild_id"]), int(row["user_id"]), 25, "OAuth account mismatch")
        return render_verify_page("Account mismatch detected. Use the same Discord account that clicked Verify.", status="blocked"), 403

    ip = get_client_ip()
    ua = request.headers.get("User-Agent", "")
    asn, country = get_geo_asn_stub(ip)

    final_score, reasons = record_web_fingerprint(
        int(row["guild_id"]),
        int(row["user_id"]),
        ip,
        ua,
        asn,
        country,
    )

    guild = bot.get_guild(int(row["guild_id"]))
    if not guild:
        return render_verify_page("Web check completed, but the bot could not find the server. Make sure the bot is online.", status="error"), 400

    member = guild.get_member(int(row["user_id"]))
    if not member:
        return render_verify_page("Web check completed, but the bot could not find you in the server. Make sure you are still joined.", status="error"), 400

    async def complete():
        ok, msg = await finish_verification(member)
        print(f"[VERIFY FINISH] user={member.id} ok={ok} msg={msg}")

    asyncio.run_coroutine_threadsafe(complete(), bot.loop)

    return render_success_page(
        "You are verified. Your server access has been updated automatically. You can now return to Discord.",
        guild_id=int(row["guild_id"]),
    )


@app.route("/health")
def health():
    return {"ok": True, "service": BRAND_NAME}


# -----------------------------
# LOCKDOWN
# -----------------------------

def is_lockdown_active(guild_id: int) -> bool:
    with db() as conn:
        row = conn.execute("SELECT active, expires_at FROM lockdowns WHERE guild_id = ?", (guild_id,)).fetchone()

        if not row or not int(row["active"]):
            return False

        if int(row["expires_at"] or 0) <= now_ts():
            conn.execute("UPDATE lockdowns SET active = 0 WHERE guild_id = ?", (guild_id,))
            return False

        return True


async def check_raid_lockdown(guild: discord.Guild) -> bool:
    cfg = get_config(guild.id)
    if not int(cfg["lockdown_enabled"]):
        return False

    window = int(cfg["raid_window_seconds"])
    count_needed = int(cfg["raid_join_count"])
    cutoff = now_ts() - window

    with db() as conn:
        recent_count = conn.execute(
            "SELECT COUNT(*) AS c FROM join_events WHERE guild_id = ? AND joined_at >= ?",
            (guild.id, cutoff),
        ).fetchone()["c"]

    if recent_count >= count_needed:
        expires = now_ts() + int(cfg["lockdown_duration_seconds"])
        with db() as conn:
            conn.execute(
                """
                INSERT INTO lockdowns (guild_id, active, started_at, expires_at, reason)
                VALUES (?, 1, ?, ?, ?)
                ON CONFLICT(guild_id) DO UPDATE SET
                    active = 1,
                    started_at = excluded.started_at,
                    expires_at = excluded.expires_at,
                    reason = excluded.reason
                """,
                (guild.id, now_ts(), expires, f"Raid detected: {recent_count} joins in {window}s"),
            )

        await log_event(guild, "Raid lockdown activated", f"Detected `{recent_count}` joins in `{window}` seconds. New users are paused until <t:{expires}:R>.", DANGER_COLOR)
        return True

    return False


@tasks.loop(seconds=30)
async def expire_lockdowns() -> None:
    with db() as conn:
        rows = conn.execute("SELECT guild_id FROM lockdowns WHERE active = 1 AND expires_at <= ?", (now_ts(),)).fetchall()
        conn.execute("UPDATE lockdowns SET active = 0 WHERE active = 1 AND expires_at <= ?", (now_ts(),))

    for row in rows:
        guild = bot.get_guild(int(row["guild_id"]))
        if guild:
            await log_event(guild, "Raid lockdown ended", "Automatic lockdown expired.", SUCCESS_COLOR)


# -----------------------------
# VERIFICATION FLOW
# -----------------------------

class VerifyView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="Verify", style=discord.ButtonStyle.primary, custom_id="moealturej_verify_button")
    async def verify_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        if not interaction.guild or not isinstance(interaction.user, discord.Member):
            return await interaction.response.send_message(
                "This can only be used inside a server.", ephemeral=True
            )

        cfg = get_config(interaction.guild.id)
        member = interaction.user

        # Already verified
        if is_member_verified(member, cfg):
            await remove_role(member, cfg_id(cfg, "unverified_role_id", ENV_UNVERIFIED_ROLE_ID))
            await remove_role(member, cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID))

            return await interaction.response.send_message(
                embed=branded_embed(
                    "Already verified",
                    "You already have access to the server. You're good to go.",
                    SUCCESS_COLOR
                ),
                ephemeral=True,
            )

        # Lockdown protection
        if is_lockdown_active(interaction.guild.id):
            await give_role(member, cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID))
            await log_event(
                interaction.guild,
                "Verification blocked",
                f"{member.mention} attempted to verify during lockdown.",
                DANGER_COLOR
            )

            return await interaction.response.send_message(
                embed=branded_embed(
                    "Verification unavailable",
                    "Verification is temporarily disabled due to security protection. Please try again later.",
                    DANGER_COLOR
                ),
                ephemeral=True,
            )

        # Existing session
        with db() as conn:
            existing = conn.execute(
                "SELECT web_token, expires_at FROM verification_sessions WHERE guild_id = ? AND user_id = ? AND expires_at > ?",
                (interaction.guild.id, member.id, now_ts()),
            ).fetchone()

        if existing and existing["web_token"]:
            web_token = existing["web_token"]
            expires = int(existing["expires_at"])
        else:
            expires = now_ts() + VERIFY_LINK_TTL_SECONDS
            web_token = secrets.token_urlsafe(32)

            with db() as conn:
                conn.execute(
                    """
                    INSERT INTO verification_sessions
                    (guild_id, user_id, web_token, web_verified, created_at, expires_at, attempts, passed_button, passed_code, passed_math)
                    VALUES (?, ?, ?, 0, ?, ?, 0, 1, 1, 1)
                    ON CONFLICT(guild_id, user_id) DO UPDATE SET
                        web_token = excluded.web_token,
                        web_verified = 0,
                        created_at = excluded.created_at,
                        expires_at = excluded.expires_at,
                        attempts = 0,
                        passed_button = 1,
                        passed_code = 1,
                        passed_math = 1
                    """,
                    (interaction.guild.id, member.id, web_token, now_ts(), expires),
                )

        web_url = f"{PUBLIC_VERIFY_BASE_URL}/verify/{web_token}"

        # Clean, modern embed (no big image)
        embed = branded_embed(
            "Complete verification",
            (
                "Press the button below to securely verify your Discord account.\n\n"
                f"**Link expires:** <t:{expires}:R>\n\n"
                "Once completed, your access will be granted automatically."
            ),
            BRAND_COLOR,
            image=False,
        )

        embed.add_field(
            name="Security",
            value="This verification link is unique to you. Do not share it with anyone.",
            inline=False,
        )

        embed.add_field(
            name="Privacy",
            value="We do not store raw IP data — only minimal hashed security signals are used.",
            inline=False,
        )

        # Button instead of ugly link
        view = discord.ui.View(timeout=None)
        view.add_item(
            discord.ui.Button(
                label="Verify on website",
                style=discord.ButtonStyle.link,
                url=web_url,
            )
        )

        await interaction.response.send_message(
            embed=embed,
            view=view,
            ephemeral=True
        )


async def finish_verification(member: discord.Member) -> Tuple[bool, str]:
    cfg = get_config(member.guild.id)

    verified_role_id = cfg_id(cfg, "verified_role_id", ENV_VERIFIED_ROLE_ID)
    unverified_role_id = cfg_id(cfg, "unverified_role_id", ENV_UNVERIFIED_ROLE_ID)
    quarantine_role_id = cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID)

    if not verified_role_id:
        await log_verification_result(member, False, "No verified role ID is configured. Set VERIFIED_ROLE_ID in `.env` or run `/verification_setup`.", 0)
        return False, "No verified role configured."

    with db() as conn:
        risk_row = conn.execute(
            "SELECT risk_score, reasons FROM user_risk WHERE guild_id = ? AND user_id = ?",
            (member.guild.id, member.id),
        ).fetchone()

    risk_score = int(risk_row["risk_score"]) if risk_row else 0
    threshold_verify = int(cfg["risk_threshold_verify"])
    threshold_quarantine = int(cfg["risk_threshold_quarantine"])

    if member_has_role(member, verified_role_id):
        await remove_role(member, unverified_role_id)
        await remove_role(member, quarantine_role_id)
        with db() as conn:
            conn.execute(
                "UPDATE user_risk SET status = 'verified', verified_at = COALESCE(verified_at, ?), last_seen = ? WHERE guild_id = ? AND user_id = ?",
                (now_ts(), now_ts(), member.guild.id, member.id),
            )
            conn.execute("DELETE FROM verification_sessions WHERE guild_id = ? AND user_id = ?", (member.guild.id, member.id))
        await log_verification_result(member, True, "User was already verified; roles cleaned.", 0)
        return True, "Already verified."

    if risk_score >= threshold_quarantine and int(cfg["auto_quarantine"]):
        await give_role(member, quarantine_role_id)
        with db() as conn:
            conn.execute("UPDATE user_risk SET status = 'quarantined' WHERE guild_id = ? AND user_id = ?", (member.guild.id, member.id))
        await log_verification_result(member, False, "User risk exceeded quarantine threshold and was sent to manual review.", risk_score)
        return False, "User needs manual review."

    if risk_score >= threshold_verify:
        print(f"[VERIFY WARNING] user={member.id} elevated risk={risk_score}")

    added = await give_role(member, verified_role_id)
    if not added:
        role = member.guild.get_role(int(verified_role_id)) if verified_role_id else None
        if not role:
            reason = f"Verified role ID `{verified_role_id}` was not found in this server."
        else:
            ok, role_reason = role_position_check(member, role)
            reason = role_reason if not ok else "Discord blocked the role add request."
        await log_verification_result(member, False, reason, risk_score)
        return False, "Could not add verified role. Check logs."

    await remove_role(member, unverified_role_id)
    await remove_role(member, quarantine_role_id)

    with db() as conn:
        conn.execute(
            """
            INSERT INTO user_risk (guild_id, user_id, risk_score, reasons, status, joined_at, verified_at, last_seen, web_verified)
            VALUES (?, ?, ?, '[]', 'verified', ?, ?, ?, 1)
            ON CONFLICT(guild_id, user_id) DO UPDATE SET
                status = 'verified',
                verified_at = excluded.verified_at,
                last_seen = excluded.last_seen,
                web_verified = 1
            """,
            (member.guild.id, member.id, risk_score, now_ts(), now_ts(), now_ts()),
        )
        conn.execute("DELETE FROM verification_sessions WHERE guild_id = ? AND user_id = ?", (member.guild.id, member.id))

    await log_verification_result(
        member,
        True,
        "User completed web verification and received the verified role.",
        risk_score,
    )

    await send_safe_dm(
        member,
        branded_embed(
            "Verification complete",
            f"Welcome to **{member.guild.name}**. Your verified role has been added.",
            SUCCESS_COLOR,
            thumbnail_url=user_avatar_url(member),
        ),
    )

    return True, "Verified."


# -----------------------------
# EVENTS
# -----------------------------

@bot.event
async def on_ready():
    init_db()
    bot.add_view(VerifyView())

    print("========== ENV DEBUG ==========")
    print("VERIFIED_ROLE_ID:", ENV_VERIFIED_ROLE_ID)
    print("UNVERIFIED_ROLE_ID:", ENV_UNVERIFIED_ROLE_ID)
    print("QUARANTINE_ROLE_ID:", ENV_QUARANTINE_ROLE_ID)
    print("LOG_CHANNEL_ID:", ENV_LOG_CHANNEL_ID)
    print("VERIFICATION_CHANNEL_ID:", ENV_VERIFICATION_CHANNEL_ID)
    print("PUBLIC_VERIFY_BASE_URL:", PUBLIC_VERIFY_BASE_URL)
    print("OAUTH_REDIRECT_URI:", OAUTH_REDIRECT_URI)
    print("================================")

    try:
        synced = await bot.tree.sync()
        print(f"Synced {len(synced)} slash commands")
    except Exception as e:
        print(f"Slash sync failed: {e}")

    if not expire_lockdowns.is_running():
        expire_lockdowns.start()

    print(f"{BRAND_NAME} online as {bot.user}")


@bot.event
async def on_member_join(member: discord.Member):
    cfg = get_config(member.guild.id)
    joined = now_ts()

    with db() as conn:
        conn.execute("INSERT INTO join_events (guild_id, user_id, joined_at) VALUES (?, ?, ?)", (member.guild.id, member.id, joined))

    risk, reasons = calculate_join_risk(member, cfg)

    with db() as conn:
        conn.execute(
            """
            INSERT INTO user_risk (guild_id, user_id, risk_score, reasons, status, joined_at, last_seen)
            VALUES (?, ?, ?, ?, 'new', ?, ?)
            ON CONFLICT(guild_id, user_id) DO UPDATE SET
                risk_score = excluded.risk_score,
                reasons = excluded.reasons,
                status = 'new',
                joined_at = excluded.joined_at,
                last_seen = excluded.last_seen
            """,
            (member.guild.id, member.id, risk, json.dumps(reasons), joined, joined),
        )

    await give_role(member, cfg_id(cfg, "unverified_role_id", ENV_UNVERIFIED_ROLE_ID))

    raid = await check_raid_lockdown(member.guild)
    lockdown = is_lockdown_active(member.guild.id)

    if lockdown or raid:
        await give_role(member, cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID))
        with db() as conn:
            conn.execute("UPDATE user_risk SET status = 'quarantined' WHERE guild_id = ? AND user_id = ?", (member.guild.id, member.id))

    if risk >= int(cfg["risk_threshold_quarantine"]) and int(cfg["auto_quarantine"]):
        await give_role(member, cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID))
        with db() as conn:
            conn.execute("UPDATE user_risk SET status = 'quarantined' WHERE guild_id = ? AND user_id = ?", (member.guild.id, member.id))

    reason_text = "\n".join(f"- {r}" for r in reasons) if reasons else "No major risk signals."
    await log_event(member.guild, "New member risk scan", f"User: {member.mention}\nAccount age: `{account_age_days(member)}` days\nRisk: `{risk}/100`\n{reason_text}", WARNING_COLOR if risk >= 50 else BRAND_COLOR)


@bot.event
async def on_message(message: discord.Message):
    if message.author.bot:
        return

    if message.guild:
        with db() as conn:
            shadow = conn.execute("SELECT 1 FROM shadowbans WHERE guild_id = ? AND user_id = ?", (message.guild.id, message.author.id)).fetchone()

        if shadow:
            try:
                await message.delete()
            except discord.Forbidden:
                pass
            return

        await evaluate_behavior_message(message)

    await bot.process_commands(message)


@bot.event
async def on_message_delete(message: discord.Message):
    if message.guild and isinstance(message.author, discord.Member) and not message.author.bot:
        score = update_user_risk(message.guild.id, message.author.id, 2, "Message deleted / removed signal")

        with db() as conn:
            conn.execute(
                "UPDATE user_risk SET deleted_message_count = deleted_message_count + 1 WHERE guild_id = ? AND user_id = ?",
                (message.guild.id, message.author.id),
            )

        if score >= 70:
            await log_event(message.guild, "Elevated deletion risk", f"{message.author.mention} risk is now `{score}/100`.", WARNING_COLOR)


async def evaluate_behavior_message(message: discord.Message) -> None:
    if not message.guild or not isinstance(message.author, discord.Member) or message.author.bot:
        return

    guild_id = message.guild.id
    user_id = message.author.id
    content = message.content or ""
    lower = content.lower()

    with db() as conn:
        conn.execute(
            """
            INSERT INTO user_risk (guild_id, user_id, status, joined_at, last_seen, message_count)
            VALUES (?, ?, 'new', ?, ?, 1)
            ON CONFLICT(guild_id, user_id) DO UPDATE SET
                last_seen = excluded.last_seen,
                message_count = message_count + 1
            """,
            (guild_id, user_id, now_ts(), now_ts()),
        )

    if len(message.mentions) >= 5:
        score = update_user_risk(guild_id, user_id, 12, "Mass mention behavior")
        await log_event(message.guild, "Suspicious behavior", f"{message.author.mention} mass-mentioned users. Risk: `{score}/100`", WARNING_COLOR)

    if "discord.gg/" in lower or "discord.com/invite/" in lower:
        score = update_user_risk(guild_id, user_id, 15, "Invite link posted")
        await log_event(message.guild, "Suspicious link", f"{message.author.mention} posted an invite link. Risk: `{score}/100`", WARNING_COLOR)

    if re.search(r"free\s+nitro|airdrop|crypto giveaway|steam gift", lower):
        score = update_user_risk(guild_id, user_id, 20, "Known scam-like phrase")
        await log_event(message.guild, "Suspicious phrase", f"{message.author.mention} posted scam-like wording. Risk: `{score}/100`", DANGER_COLOR)

    with db() as conn:
        patterns = conn.execute(
            "SELECT pattern_type, pattern_value, weight FROM moderation_patterns WHERE guild_id = ?",
            (guild_id,),
        ).fetchall()

    for p in patterns:
        pattern_value = p["pattern_value"].lower()
        matched = False

        if p["pattern_type"] == "keyword" and pattern_value in lower:
            matched = True
        elif p["pattern_type"] == "regex":
            try:
                matched = re.search(pattern_value, lower) is not None
            except re.error:
                matched = False

        if matched:
            score = update_user_risk(guild_id, user_id, int(p["weight"]), f"Matched pattern: {p['pattern_value']}")
            with db() as conn:
                conn.execute(
                    "UPDATE moderation_patterns SET hits = hits + 1 WHERE guild_id = ? AND pattern_type = ? AND pattern_value = ?",
                    (guild_id, p["pattern_type"], p["pattern_value"]),
                )
            await log_event(message.guild, "Pattern hit", f"{message.author.mention} matched `{p['pattern_value']}`. Risk: `{score}/100`", WARNING_COLOR)
            break


# -----------------------------
# SLASH COMMANDS
# -----------------------------

@bot.tree.command(name="verification_setup", description="Set up verification roles and channels.")
@app_commands.checks.has_permissions(administrator=True)
async def verification_setup(
    interaction: discord.Interaction,
    verified_role: discord.Role,
    unverified_role: discord.Role,
    log_channel: discord.TextChannel,
    verification_channel: discord.TextChannel,
    quarantine_role: Optional[discord.Role] = None,
):
    with db() as conn:
        conn.execute(
            """
            INSERT INTO guild_config
            (guild_id, verified_role_id, unverified_role_id, log_channel_id, verification_channel_id, quarantine_role_id, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(guild_id) DO UPDATE SET
                verified_role_id = excluded.verified_role_id,
                unverified_role_id = excluded.unverified_role_id,
                log_channel_id = excluded.log_channel_id,
                verification_channel_id = excluded.verification_channel_id,
                quarantine_role_id = excluded.quarantine_role_id,
                updated_at = excluded.updated_at
            """,
            (
                interaction.guild_id,
                verified_role.id,
                unverified_role.id,
                log_channel.id,
                verification_channel.id,
                quarantine_role.id if quarantine_role else None,
                now_ts(),
            ),
        )

    await interaction.response.send_message(
        embed=branded_embed(
            "Verification setup complete",
            (
                f"**Verified role:** {verified_role.mention}\n"
                f"**Unverified role:** {unverified_role.mention}\n"
                f"**Quarantine role:** {quarantine_role.mention if quarantine_role else '`None`'}\n"
                f"**Logs:** {log_channel.mention}\n"
                f"**Panel channel:** {verification_channel.mention}"
            ),
            SUCCESS_COLOR,
        ),
        ephemeral=True,
    )


@bot.tree.command(name="verification_env_setup", description="Load verification roles/channels from .env.")
@app_commands.checks.has_permissions(administrator=True)
async def verification_env_setup(interaction: discord.Interaction):
    ensure_config(interaction.guild_id)

    with db() as conn:
        conn.execute(
            """
            UPDATE guild_config
            SET verified_role_id = COALESCE(NULLIF(?, 0), verified_role_id),
                unverified_role_id = COALESCE(NULLIF(?, 0), unverified_role_id),
                quarantine_role_id = COALESCE(NULLIF(?, 0), quarantine_role_id),
                log_channel_id = COALESCE(NULLIF(?, 0), log_channel_id),
                verification_channel_id = COALESCE(NULLIF(?, 0), verification_channel_id),
                updated_at = ?
            WHERE guild_id = ?
            """,
            (
                ENV_VERIFIED_ROLE_ID,
                ENV_UNVERIFIED_ROLE_ID,
                ENV_QUARANTINE_ROLE_ID,
                ENV_LOG_CHANNEL_ID,
                ENV_VERIFICATION_CHANNEL_ID,
                now_ts(),
                interaction.guild_id,
            ),
        )

    await interaction.response.send_message(
        embed=branded_embed("Environment config loaded", "Your `.env` role/channel IDs were loaded into the database.", SUCCESS_COLOR),
        ephemeral=True,
    )


@bot.tree.command(name="verification_config", description="Show active verification config.")
@app_commands.checks.has_permissions(manage_guild=True)
async def verification_config(interaction: discord.Interaction):
    cfg = get_config(interaction.guild_id)

    embed = branded_embed("Active verification config", "This shows the exact active IDs the bot will use.", BRAND_COLOR)
    embed.add_field(name="Verified role", value=f"`{cfg_id(cfg, 'verified_role_id', ENV_VERIFIED_ROLE_ID) or 'not set'}`", inline=True)
    embed.add_field(name="Unverified role", value=f"`{cfg_id(cfg, 'unverified_role_id', ENV_UNVERIFIED_ROLE_ID) or 'not set'}`", inline=True)
    embed.add_field(name="Quarantine role", value=f"`{cfg_id(cfg, 'quarantine_role_id', ENV_QUARANTINE_ROLE_ID) or 'not set'}`", inline=True)
    embed.add_field(name="Log channel", value=f"`{cfg_id(cfg, 'log_channel_id', ENV_LOG_CHANNEL_ID) or 'not set'}`", inline=True)
    embed.add_field(name="Panel channel", value=f"`{cfg_id(cfg, 'verification_channel_id', ENV_VERIFICATION_CHANNEL_ID) or 'not set'}`", inline=True)
    embed.add_field(name="Link TTL", value=f"`{VERIFY_LINK_TTL_SECONDS}` seconds", inline=True)
    embed.add_field(name="Public verify URL", value=f"`{PUBLIC_VERIFY_BASE_URL}`", inline=False)
    embed.add_field(name="OAuth redirect", value=f"`{OAUTH_REDIRECT_URI}`", inline=False)

    await interaction.response.send_message(embed=embed, ephemeral=True)


@bot.tree.command(name="verification_debug_role", description="Debug why a verified role is not being added.")
@app_commands.checks.has_permissions(administrator=True)
async def verification_debug_role(interaction: discord.Interaction, user: Optional[discord.Member] = None):
    cfg = get_config(interaction.guild_id)
    target = user or interaction.user

    verified_role_id = cfg_id(cfg, "verified_role_id", ENV_VERIFIED_ROLE_ID)
    role = interaction.guild.get_role(int(verified_role_id)) if verified_role_id else None
    bot_member = interaction.guild.me

    lines = [
        f"**Target:** {target.mention}",
        f"**Verified role ID:** `{verified_role_id or 'not set'}`",
        f"**Role found:** `{bool(role)}`",
    ]

    if role:
        lines.append(f"**Role:** {role.mention}")
        lines.append(f"**Target has role:** `{role in target.roles}`")

    if bot_member:
        lines.append(f"**Bot top role:** `{bot_member.top_role.name}` / `{bot_member.top_role.id}`")
        lines.append(f"**Bot has Manage Roles:** `{bot_member.guild_permissions.manage_roles}`")
        if role:
            lines.append(f"**Bot role above verified role:** `{bot_member.top_role > role}`")

    if role:
        ok, reason = role_position_check(target, role)
        lines.append(f"**Can manage verified role:** `{ok}`")
        lines.append(f"**Reason:** `{reason}`")

    await interaction.response.send_message(
        embed=branded_embed("Verification role debug", "\n".join(lines), BRAND_COLOR),
        ephemeral=True,
    )


@bot.tree.command(name="verification_panel", description="Post the verification button panel in this channel.")
@app_commands.checks.has_permissions(administrator=True)
async def verification_panel(interaction: discord.Interaction):
    embed = branded_embed(
        "Verify to unlock access",
        (
            "Click **Verify** below to start the secure verification flow.\n\n"
            "You will receive a private Discord login link, then your verified role will be applied automatically."
        ),
        BRAND_COLOR,
        footer=False,
    )
    embed.add_field(
        name="Private and secure",
        value="The verification link is unique to each user. Do not share your link with anyone.",
        inline=False,
    )

    await interaction.channel.send(embed=embed, view=VerifyView())
    await interaction.response.send_message(
        embed=branded_embed("Panel posted", "Verification panel posted in this channel.", SUCCESS_COLOR),
        ephemeral=True,
    )


@bot.tree.command(name="verification_post_env_panel", description="Post the panel to VERIFICATION_CHANNEL_ID from .env/config.")
@app_commands.checks.has_permissions(administrator=True)
async def verification_post_env_panel(interaction: discord.Interaction):
    cfg = get_config(interaction.guild_id)
    channel_id = cfg_id(cfg, "verification_channel_id", ENV_VERIFICATION_CHANNEL_ID)
    channel = interaction.guild.get_channel(int(channel_id)) if channel_id else interaction.channel

    if not isinstance(channel, discord.TextChannel):
        return await interaction.response.send_message(
            "Verification channel is not set or invalid.",
            ephemeral=True,
        )

    embed = branded_embed(
        "Verify to unlock access",
        (
            "Click **Verify** below to start the secure verification flow.\n\n"
            "You will receive a private Discord login link, then your verified role will be applied automatically."
        ),
        BRAND_COLOR,
        footer=False,
    )
    embed.add_field(
        name="Private and secure",
        value="The verification link is unique to each user. Do not share your link with anyone.",
        inline=False,
    )

    await channel.send(embed=embed, view=VerifyView())
    await log_event(
        interaction.guild,
        "Verification panel posted",
        f"Panel posted in {channel.mention} by {interaction.user.mention}.",
        SUCCESS_COLOR,
        thumbnail_url=user_avatar_url(interaction.user),
    )
    await interaction.response.send_message(
        embed=branded_embed("Panel posted", f"Verification panel posted in {channel.mention}.", SUCCESS_COLOR),
        ephemeral=True,
    )


@bot.tree.command(name="verify_force", description="Force-verify a user.")
@app_commands.checks.has_permissions(manage_roles=True)
async def verify_force(interaction: discord.Interaction, user: discord.Member):
    ok, msg = await finish_verification(user)
    await interaction.response.send_message(
        embed=branded_embed("Force verify result", f"User: {user.mention}\nResult: `{ok}`\nMessage: `{msg}`", SUCCESS_COLOR if ok else DANGER_COLOR),
        ephemeral=True,
    )


@bot.tree.command(name="verification_clean_roles", description="Clean a user's verification roles.")
@app_commands.checks.has_permissions(manage_roles=True)
async def verification_clean_roles(interaction: discord.Interaction, user: discord.Member):
    cfg = get_config(interaction.guild_id)

    if is_member_verified(user, cfg):
        await remove_role(user, cfg_id(cfg, "unverified_role_id", ENV_UNVERIFIED_ROLE_ID))
        await remove_role(user, cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID))
        msg = f"{user.mention} is verified, so unverified/quarantine roles were removed."
    else:
        await give_role(user, cfg_id(cfg, "unverified_role_id", ENV_UNVERIFIED_ROLE_ID))
        msg = f"{user.mention} is not verified, so the unverified role was applied."

    await interaction.response.send_message(embed=branded_embed("Roles cleaned", msg, SUCCESS_COLOR), ephemeral=True)


@bot.tree.command(name="verification_reset_user", description="Reset a user's verification session and optional risk score.")
@app_commands.checks.has_permissions(manage_guild=True)
async def verification_reset_user(interaction: discord.Interaction, user: discord.Member, reset_risk: bool = False):
    with db() as conn:
        conn.execute("DELETE FROM verification_sessions WHERE guild_id = ? AND user_id = ?", (interaction.guild_id, user.id))
        if reset_risk:
            conn.execute("DELETE FROM user_risk WHERE guild_id = ? AND user_id = ?", (interaction.guild_id, user.id))

    await log_event(interaction.guild, "Verification reset", f"{interaction.user.mention} reset verification for {user.mention}. Reset risk: `{reset_risk}`", WARNING_COLOR)
    await interaction.response.send_message(embed=branded_embed("User reset", f"Reset verification for {user.mention}.", SUCCESS_COLOR), ephemeral=True)


@bot.tree.command(name="risk", description="Check a user's verification risk score.")
@app_commands.checks.has_permissions(manage_guild=True)
async def risk(interaction: discord.Interaction, user: discord.Member):
    with db() as conn:
        row = conn.execute("SELECT * FROM user_risk WHERE guild_id = ? AND user_id = ?", (interaction.guild_id, user.id)).fetchone()

    if not row:
        return await interaction.response.send_message("No risk profile found for that user.", ephemeral=True)

    reasons = safe_json_loads(row["reasons"], [])
    embed = branded_embed("User risk profile", f"Security profile for {user.mention}", BRAND_COLOR)
    embed.add_field(name="Risk", value=f"`{row['risk_score']}/100`", inline=True)
    embed.add_field(name="Status", value=f"`{row['status']}`", inline=True)
    embed.add_field(name="Web verified", value="Yes" if int(row["web_verified"] or 0) else "No", inline=True)
    embed.add_field(name="Signals", value="\n".join(f"- {r}" for r in reasons[-12:]) or "None", inline=False)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@bot.tree.command(name="quarantine", description="Manually quarantine a user.")
@app_commands.checks.has_permissions(manage_roles=True)
async def quarantine(interaction: discord.Interaction, user: discord.Member, reason: str = "Manual quarantine"):
    cfg = get_config(interaction.guild_id)
    await give_role(user, cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID))
    update_user_risk(interaction.guild_id, user.id, 20, f"Manual quarantine: {reason}")

    with db() as conn:
        conn.execute("UPDATE user_risk SET status = 'quarantined' WHERE guild_id = ? AND user_id = ?", (interaction.guild_id, user.id))

    await log_event(interaction.guild, "Manual quarantine", f"{user.mention} was quarantined. Reason: `{reason}`", DANGER_COLOR)
    await interaction.response.send_message(embed=branded_embed("User quarantined", f"{user.mention} was quarantined.", DANGER_COLOR), ephemeral=True)


@bot.tree.command(name="unquarantine", description="Remove quarantine from a user.")
@app_commands.checks.has_permissions(manage_roles=True)
async def unquarantine(interaction: discord.Interaction, user: discord.Member):
    cfg = get_config(interaction.guild_id)
    await remove_role(user, cfg_id(cfg, "quarantine_role_id", ENV_QUARANTINE_ROLE_ID))

    with db() as conn:
        conn.execute("UPDATE user_risk SET status = 'manual_review_cleared' WHERE guild_id = ? AND user_id = ?", (interaction.guild_id, user.id))

    await log_event(interaction.guild, "Quarantine removed", f"{user.mention} was removed from quarantine.", SUCCESS_COLOR)
    await interaction.response.send_message(embed=branded_embed("Quarantine removed", f"{user.mention} was removed from quarantine.", SUCCESS_COLOR), ephemeral=True)


@bot.tree.command(name="shadowban", description="Shadow-ban a user by silently deleting their messages.")
@app_commands.checks.has_permissions(manage_messages=True)
async def shadowban(interaction: discord.Interaction, user: discord.Member, reason: str = "No reason provided"):
    with db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO shadowbans (guild_id, user_id, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (interaction.guild_id, user.id, reason, interaction.user.id, now_ts()),
        )

    update_user_risk(interaction.guild_id, user.id, 30, f"Shadow-banned: {reason}")
    await log_event(interaction.guild, "Shadow-ban added", f"{user.mention} is now shadow-banned. Reason: `{reason}`", DANGER_COLOR)
    await interaction.response.send_message(embed=branded_embed("Shadow-ban added", f"{user.mention} is now shadow-banned.", DANGER_COLOR), ephemeral=True)


@bot.tree.command(name="unshadowban", description="Remove a user's shadow-ban.")
@app_commands.checks.has_permissions(manage_messages=True)
async def unshadowban(interaction: discord.Interaction, user: discord.Member):
    with db() as conn:
        conn.execute("DELETE FROM shadowbans WHERE guild_id = ? AND user_id = ?", (interaction.guild_id, user.id))

    await log_event(interaction.guild, "Shadow-ban removed", f"{user.mention} is no longer shadow-banned.", SUCCESS_COLOR)
    await interaction.response.send_message(embed=branded_embed("Shadow-ban removed", f"{user.mention} is no longer shadow-banned.", SUCCESS_COLOR), ephemeral=True)


@bot.tree.command(name="learn_pattern", description="Add a deterministic moderation pattern.")
@app_commands.checks.has_permissions(manage_guild=True)
@app_commands.choices(pattern_type=[app_commands.Choice(name="keyword", value="keyword"), app_commands.Choice(name="regex", value="regex")])
async def learn_pattern(interaction: discord.Interaction, pattern_type: app_commands.Choice[str], pattern_value: str, weight: int = 10):
    weight = max(1, min(50, weight))

    with db() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO moderation_patterns
            (guild_id, pattern_type, pattern_value, weight, hits, created_at)
            VALUES (?, ?, ?, ?, COALESCE((SELECT hits FROM moderation_patterns WHERE guild_id = ? AND pattern_type = ? AND pattern_value = ?), 0), ?)
            """,
            (interaction.guild_id, pattern_type.value, pattern_value, weight, interaction.guild_id, pattern_type.value, pattern_value, now_ts()),
        )

    await interaction.response.send_message(embed=branded_embed("Pattern saved", f"`{pattern_type.value}` pattern saved:\n`{pattern_value}`\nWeight: `{weight}`", SUCCESS_COLOR), ephemeral=True)


@bot.tree.command(name="forget_pattern", description="Remove a moderation pattern.")
@app_commands.checks.has_permissions(manage_guild=True)
async def forget_pattern(interaction: discord.Interaction, pattern_value: str):
    with db() as conn:
        conn.execute("DELETE FROM moderation_patterns WHERE guild_id = ? AND pattern_value = ?", (interaction.guild_id, pattern_value))

    await interaction.response.send_message(embed=branded_embed("Pattern removed", f"Forgot pattern `{pattern_value}`.", SUCCESS_COLOR), ephemeral=True)


@bot.tree.command(name="patterns", description="List learned moderation patterns.")
@app_commands.checks.has_permissions(manage_guild=True)
async def patterns(interaction: discord.Interaction):
    with db() as conn:
        rows = conn.execute(
            "SELECT pattern_type, pattern_value, weight, hits FROM moderation_patterns WHERE guild_id = ? ORDER BY hits DESC, weight DESC LIMIT 20",
            (interaction.guild_id,),
        ).fetchall()

    if not rows:
        return await interaction.response.send_message("No patterns saved yet.", ephemeral=True)

    text = "\n".join(f"`{r['pattern_type']}` `{r['pattern_value']}` | weight `{r['weight']}` | hits `{r['hits']}`" for r in rows)
    await interaction.response.send_message(embed=branded_embed("Saved patterns", text, BRAND_COLOR), ephemeral=True)


@bot.tree.command(name="lockdown", description="Turn verification lockdown on or off.")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.choices(mode=[app_commands.Choice(name="on", value="on"), app_commands.Choice(name="off", value="off")])
async def lockdown(interaction: discord.Interaction, mode: app_commands.Choice[str], minutes: int = 10, reason: str = "Manual lockdown"):
    if mode.value == "on":
        expires = now_ts() + max(1, minutes) * 60
        with db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO lockdowns (guild_id, active, started_at, expires_at, reason) VALUES (?, 1, ?, ?, ?)",
                (interaction.guild_id, now_ts(), expires, reason),
            )

        await log_event(interaction.guild, "Manual lockdown enabled", f"Reason: `{reason}`\nExpires: <t:{expires}:R>", DANGER_COLOR)
        await interaction.response.send_message(embed=branded_embed("Lockdown enabled", f"Lockdown enabled until <t:{expires}:R>.", DANGER_COLOR), ephemeral=True)
    else:
        with db() as conn:
            conn.execute("UPDATE lockdowns SET active = 0 WHERE guild_id = ?", (interaction.guild_id,))

        await log_event(interaction.guild, "Manual lockdown disabled", f"Disabled by {interaction.user.mention}.", SUCCESS_COLOR)
        await interaction.response.send_message(embed=branded_embed("Lockdown disabled", "Verification lockdown is off.", SUCCESS_COLOR), ephemeral=True)


@bot.tree.command(name="verification_settings", description="View or update security settings.")
@app_commands.checks.has_permissions(administrator=True)
async def verification_settings(
    interaction: discord.Interaction,
    min_account_age_days: Optional[int] = None,
    risk_threshold_verify: Optional[int] = None,
    risk_threshold_quarantine: Optional[int] = None,
    raid_join_count: Optional[int] = None,
    raid_window_seconds: Optional[int] = None,
    lockdown_duration_seconds: Optional[int] = None,
    require_web: Optional[bool] = None,
):
    ensure_config(interaction.guild_id)
    updates = []
    values: List[Any] = []

    allowed = {
        "min_account_age_days": min_account_age_days,
        "risk_threshold_verify": risk_threshold_verify,
        "risk_threshold_quarantine": risk_threshold_quarantine,
        "raid_join_count": raid_join_count,
        "raid_window_seconds": raid_window_seconds,
        "lockdown_duration_seconds": lockdown_duration_seconds,
    }

    for key, val in allowed.items():
        if val is not None:
            updates.append(f"{key} = ?")
            values.append(max(0, int(val)))

    if require_web is not None:
        updates.append("require_web = ?")
        values.append(1 if require_web else 0)

    if not updates:
        cfg = get_config(interaction.guild_id)
        text = (
            f"min_account_age_days: `{cfg['min_account_age_days']}`\n"
            f"risk_threshold_verify: `{cfg['risk_threshold_verify']}`\n"
            f"risk_threshold_quarantine: `{cfg['risk_threshold_quarantine']}`\n"
            f"raid_join_count: `{cfg['raid_join_count']}`\n"
            f"raid_window_seconds: `{cfg['raid_window_seconds']}`\n"
            f"lockdown_duration_seconds: `{cfg['lockdown_duration_seconds']}`\n"
            f"require_web: `{bool(cfg['require_web'])}`"
        )
        return await interaction.response.send_message(embed=branded_embed("Verification settings", text, BRAND_COLOR), ephemeral=True)

    updates.append("updated_at = ?")
    values.append(now_ts())
    values.append(interaction.guild_id)

    with db() as conn:
        conn.execute(f"UPDATE guild_config SET {', '.join(updates)} WHERE guild_id = ?", values)

    await interaction.response.send_message(embed=branded_embed("Settings updated", "Verification settings updated.", SUCCESS_COLOR), ephemeral=True)


# -----------------------------
# ERROR HANDLING
# -----------------------------

@verification_setup.error
@verification_env_setup.error
@verification_config.error
@verification_debug_role.error
@verification_panel.error
@verification_post_env_panel.error
@verify_force.error
@verification_clean_roles.error
@verification_reset_user.error
@risk.error
@quarantine.error
@unquarantine.error
@shadowban.error
@unshadowban.error
@learn_pattern.error
@forget_pattern.error
@patterns.error
@lockdown.error
@verification_settings.error
async def command_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    if isinstance(error, app_commands.MissingPermissions):
        msg = "You do not have permission to use this command."
    else:
        msg = f"`{type(error).__name__}: {error}`"

    try:
        await interaction.response.send_message(embed=branded_embed("Command error", msg, DANGER_COLOR), ephemeral=True)
    except discord.InteractionResponded:
        await interaction.followup.send(embed=branded_embed("Command error", msg, DANGER_COLOR), ephemeral=True)


# -----------------------------
# RUN
# -----------------------------

def run_web() -> None:
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 8080)),
        use_reloader=False
    )


if __name__ == "__main__":
    init_db()
    threading.Thread(target=run_web, daemon=True).start()
    bot.run(TOKEN)