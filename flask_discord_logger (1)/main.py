# main.py - Diperbaiki
import os
import json
import threading
import asyncio
from dotenv import load_dotenv
from flask import Flask, request, render_template_string, redirect
import requests
import discord
from discord.ext import commands

load_dotenv()

# -------------------- 設定（.env） --------------------
ACCESS_LOG_FILE = os.getenv("ACCESS_LOG_FILE", "access_log.json")
DISCORD_CLIENT_ID = os.getenv("DISCORD_CLIENT_ID")
DISCORD_CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET")
REDIRECT_URI = os.getenv("DISCORD_REDIRECT_URI")
DISCORD_LOG_CHANNEL = int(os.getenv("DISCORD_LOG_CHANNEL")) if os.getenv("DISCORD_LOG_CHANNEL") else None
IPINFO_TOKEN = os.getenv("IPINFO_TOKEN")

app = Flask(__name__)

# -------------------- Discord Bot 部分 --------------------
intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents)

@bot.event
async def on_ready():
    print(f"Bot ready: {bot.user} (ID: {bot.user.id})")

async def send_log_embed(title: str, description: str, fields: list, color: int = 0x2ecc71):
    if not DISCORD_LOG_CHANNEL:
        print("DISCORD_LOG_CHANNEL が設定されていません。ログを送れません。")
        return
    try:
        channel = bot.get_channel(DISCORD_LOG_CHANNEL)
        if channel is None:
            channel = await bot.fetch_channel(DISCORD_LOG_CHANNEL)
        embed = discord.Embed(title=title, description=description, color=color)
        for name, value, inline in fields:
            embed.add_field(name=name, value=value, inline=inline)
        embed.set_footer(text="Access Logger")
        await channel.send(embed=embed)
    except Exception as e:
        print("send_log_embed error:", e)

# -------------------- IP情報取得 & VPN検知 --------------------

def get_client_ip():
    if "X-Forwarded-For" in request.headers:
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr

def query_ip_api(ip: str):
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,lat,lon,isp,org,query,proxy,hosting,as"
        r = requests.get(url, timeout=5)
        data = r.json()
        return data
    except Exception as e:
        print("query_ip_api error:", e)
        return None

def query_ipinfo(ip: str):
    if not IPINFO_TOKEN:
        return None
    try:
        headers = {"Authorization": f"Bearer {IPINFO_TOKEN}"}
        r = requests.get(f"https://ipinfo.io/{ip}/json", headers=headers, timeout=5)
        return r.json()
    except Exception as e:
        print("query_ipinfo error`:", e)
        return None


def detect_vpn(ip: str):
    """VPN/Proxy/Tor の疑いを判定して結果を辞書で返す。
    戻り値の例: {"is_vpn": True/False, "reason": "ip-api:proxy", "details": {...}}
    """
    # まず ip-api を試す（無料で proxy/hosting がわかる）
    ipapi = query_ip_api(ip)
    if ipapi and ipapi.get("status") == "success":
        proxy = bool(ipapi.get("proxy", False))
        hosting = bool(ipapi.get("hosting", False))
        if proxy or hosting:
            reason = []
            if proxy:
                reason.append("proxy")
            if hosting:
                reason.append("hosting/datacenter")
            return {"is_vpn": True, "reason": "ip-api:" + ",".join(reason), "details": ipapi}

    # 次に IPinfo を試す（トークンがあれば詳細に判定可能）
    ipinfo = query_ipinfo(ip)
    if ipinfo:
        priv = ipinfo.get("privacy") or ipinfo.get("privacy", {})
        # ipinfo の privacy は例: {"vpn": True, "proxy": False, "tor": False, ...}
        if isinstance(priv, dict):
            if priv.get("vpn") or priv.get("proxy") or priv.get("tor"):
                reasons = []
                if priv.get("vpn"): reasons.append("vpn")
                if priv.get("proxy"): reasons.append("proxy")
                if priv.get("tor"): reasons.append("tor")
                return {"is_vpn": True, "reason": "ipinfo:" + ",".join(reasons), "details": ipinfo}

    # フォールバック: ASN が known hosting providers に含まれるかを簡易チェック
    hosting_asns = ["AMAZON-02", "GOOGLE", "MICROSOFT-CORP", "CLOUDFLARE", "DIGITALOCEAN"]
    as_field = None
    if ipapi:
        as_field = ipapi.get("as") or ipapi.get("asname")
    elif ipinfo:
        as_field = ipinfo.get("org")
    if as_field:
        for h in hosting_asns:
            if h.lower() in str(as_field).lower():
                return {"is_vpn": True, "reason": "asn_hosting_match", "details": {"as": as_field}}

    return {"is_vpn": False, "reason": "none_detected", "details": {}}

# -------------------- ログ保存 --------------------

def save_log(discord_id, data):
    logs = {}
    if os.path.exists(ACCESS_LOG_FILE):
        try:
            with open(ACCESS_LOG_FILE, "r", encoding="utf-8") as f:
                logs = json.load(f)
        except Exception:
            logs = {}
    logs[discord_id] = data
    with open(ACCESS_LOG_FILE, "w", encoding="utf-8") as f:
        json.dump(logs, f, indent=4, ensure_ascii=False)

# -------------------- Flask ルート --------------------

INDEX_HTML = """
<!doctype html>
<title>Discord Login</title>
<h2>Discordでログイン</h2>
<a href="{{ discord_auth_url }}">Discordでログインする</a>
"""

LOGS_HTML = """
<!doctype html>
<title>Access Logs</title>
<h2>アクセスログ一覧</h2>
<ul>
{% for id, v in logs.items() %}
  <li><b>{{ v.username }}</b> ({{ v.id }}) - {{ v.ip }} - {{ v.country }} / {{ v.region }} - VPN? {{ v.is_vpn }}</li>
{% endfor %}
</ul>
"""

@app.route("/")
def index():
    url = f"https://discord.com/api/oauth2/authorize?client_id={DISCORD_CLIENT_ID}&redirect_uri={REDIRECT_URI}&response_type=code&scope=identify"
    return render_template_string(INDEX_HTML, discord_auth_url=url)

@app.route("/callback")
def callback():
    code = request.args.get("code")
    if not code:
        return "コードがありません", 400

    token = requests.post("https://discord.com/api/oauth2/token", data={
        "client_id": DISCORD_CLIENT_ID,
        "client_secret": DISCORD_CLIENT_SECRET,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "scope": "identify"
    }, headers={"Content-Type": "application/x-www-form-urlencoded"}).json()

    access_token = token.get("access_token")
    if not access_token:
        return "アクセストークン取得失敗", 400

    user = requests.get("https://discord.com/api/users/@me", headers={"Authorization": f"Bearer {access_token}"}).json()

    ip = get_client_ip()
    # ローカルIP等を検出したら外部IPを確認
    if ip.startswith(("127.", "192.", "10.", "172.")):
        try:
            ip = requests.get("https://api.ipify.org", timeout=3).text
        except Exception:
            pass

    geo = query_ip_api(ip) or {}
    user_agent = request.headers.get("User-Agent", "不明")

    vpn_res = detect_vpn(ip)

    data = {
        "username": f"{user.get('username')}#{user.get('discriminator')}",
        "id": user.get('id'),
        "ip": ip,
        "country": geo.get('country', '不明') if isinstance(geo, dict) else '不明',
        "region": geo.get('regionName', '不明') if isinstance(geo, dict) else '不明',
        "user_agent": user_agent,
        "is_vpn": vpn_res.get('is_vpn', False),
        "vpn_reason": vpn_res.get('reason')
    }

    save_log(user.get('id'), data)

    # Discord Bot に embed で通知（ボットのループで実行）
    title = "新しいアクセスログ"
    description = f"ユーザー: {data['username']}\nIP: {data['ip']}"
    fields = [
        ("Discord ID", str(data['id']), True),
        ("国/地域", f"{data['country']} / {data['region']}", True),
        ("User-Agent", data['user_agent'], False),
        ("VPN/Proxy 検出", str(data['is_vpn']), True),
        ("検出理由", str(data.get('vpn_reason', 'N/A')), True)
    ]
    color = 0xe74c3c if data['is_vpn'] else 0x2ecc71

    # スレッド間で bot.loop に coroutine を安全に投げる
    try:
        if bot.is_ready():
            asyncio.run_coroutine_threadsafe(send_log_embed(title, description, fields, color), bot.loop)
        else:
            print("Bot not ready yet, skipping Discord notification")
    except Exception as e:
        print("Failed to schedule send_log_embed:", e)

    return f"{data['username']} さん、ようこそ！ (VPN? {data['is_vpn']})"

@app.route("/logs")
def show_logs():
    logs = {}
    if os.path.exists(ACCESS_LOG_FILE):
        try:
            with open(ACCESS_LOG_FILE, "r", encoding="utf-8") as f:
                logs = json.load(f)
        except Exception:
            logs = {}
    return render_template_string(LOGS_HTML, logs=logs)

# -------------------- Bot を別スレッドで起動 --------------------

def run_bot():
    token = os.getenv("DISCORD_BOT_TOKEN")
    if not token:
        print("DISCORD_BOT_TOKEN が設定されていません。ボットは起動しません。")
        return
    bot.run(token)

if __name__ == "__main__":
    threading.Thread(target=run_bot, daemon=True).start()
    # Flask を公開して動かす
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 10000)))