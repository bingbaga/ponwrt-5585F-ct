#!/usr/bin/env python3
"""Build an airoha-npu-audit rule library from v2fly/domain-list-community.

The NPU engine accepts at most 32 categories, 1024 apps and 4096 rules, so the
converter keeps the leading (maintainer-ordered) domains of each app and picks
one per-app budget that fits the rule limit.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

MAX_RULES = 4096
MAX_APPS = 1024
KEYWORD_CAP = 3

# (class name, [(category file, display name), ...]) in priority order.
CLASSES = [
    ("视频与直播", ["youtube", "netflix", "disney", "primevideo", "hulu",
                   "bilibili", "iqiyi", "youku", "douyin", "tiktok", "kuaishou",
                   "category-media"]),
    ("社交与论坛", ["facebook", "instagram", "twitter", "reddit", "linkedin",
                   "zhihu", "x", "threads", "category-social-media-!cn",
                   "category-forums"]),
    ("即时通讯", ["whatsapp", "telegram", "signal", "line", "discord", "slack",
                 "tencent", "category-communication"]),
    ("AI 服务", ["openai", "anthropic", "google-gemini", "perplexity",
                "category-ai-chat-!cn", "category-ai-!cn"]),
    ("音乐音频", ["spotify", "apple-music", "soundcloud", "netease"]),
    ("游戏平台", ["steam", "epicgames", "sony", "nintendo", "playstation",
                 "xbox", "roblox", "blizzard", "category-games-!cn",
                 "category-games-cn", "tencent-games"]),
    ("办公协作", ["microsoft", "onedrive", "dropbox", "notion", "feishu",
                 "dingtalk", "category-collaborate-cn", "category-netdisk-!cn"]),
    ("云计算与开发", ["github", "gitlab", "docker", "aws", "azure",
                    "cloudflare", "aliyun", "category-dev", "category-dev-cn"]),
    ("搜索引擎", ["google", "baidu", "bing", "duckduckgo", "sogou"]),
    ("苹果服务", ["apple", "icloud"]),
    ("网购与支付", ["amazon", "ebay", "paypal", "stripe", "jd",
                   "category-ecommerce", "alibaba"]),
    ("代理与 VPN", ["nordvpn", "category-vpnservices", "category-anticensorship",
                   "category-proxy-tunnels"]),
    ("广告与追踪", ["category-ads-all", "category-telemetry"]),
    ("成人内容", ["category-porn"]),
    ("新闻资讯", ["bbc", "cnn", "nytimes", "theguardian", "reuters"]),
    ("邮箱服务", ["yahoo", "protonmail"]),
    ("图片素材", ["pinterest", "imgur", "flickr"]),
    ("知识百科", ["wikimedia", "category-scholar-!cn"]),
    ("数字货币", ["category-cryptocurrency"]),
    ("远程与组网", ["teamviewer", "category-remote-control"]),
    ("网络测速", ["speedtest", "ookla-speedtest", "openspeedtest"]),
    ("下载与 P2P", ["category-pt", "category-public-tracker"]),
]

NAMES = {
    "youtube": "YouTube", "netflix": "Netflix", "disney": "Disney+",
    "primevideo": "Prime Video", "hulu": "Hulu", "max": "Max",
    "bilibili": "哔哩哔哩", "iqiyi": "爱奇艺", "youku": "优酷",
    "douyin": "抖音", "tiktok": "TikTok", "kuaishou": "快手",
    "facebook": "Facebook", "instagram": "Instagram", "twitter": "Twitter",
    "reddit": "Reddit", "linkedin": "LinkedIn", "weibo": "微博",
    "zhihu": "知乎", "tieba": "百度贴吧", "x": "X", "threads": "Threads",
    "whatsapp": "WhatsApp", "telegram": "Telegram", "signal": "Signal",
    "line": "LINE", "discord": "Discord", "wechat": "微信", "qq": "QQ",
    "skype": "Skype", "slack": "Slack", "openai": "OpenAI",
    "anthropic": "Anthropic", "claude": "Claude", "gemini": "Gemini",
    "perplexity": "Perplexity", "category-ai-!cn": "AI 服务集合",
    "xiaozhi": "小智", "spotify": "Spotify", "applemusic": "Apple Music",
    "soundcloud": "SoundCloud", "netease-music": "网易云音乐",
    "kugou": "酷狗音乐", "steam": "Steam", "epicgames": "Epic Games",
    "sony": "Sony", "nintendo": "Nintendo", "playstation": "PlayStation",
    "xbox": "Xbox", "roblox": "Roblox", "minecraft": "Minecraft",
    "blizzard": "Blizzard", "category-games": "游戏集合", "microsoft": "微软",
    "onedrive": "OneDrive", "sharepoint": "SharePoint", "dropbox": "Dropbox",
    "notion": "Notion", "feishu": "飞书", "dingtalk": "钉钉",
    "teambition": "Teambition", "github": "GitHub", "gitlab": "GitLab",
    "stackoverflow": "Stack Overflow", "docker": "Docker", "aws": "AWS",
    "azure": "Azure", "cloudflare": "Cloudflare", "aliyun": "阿里云",
    "golang": "Go", "google": "Google", "baidu": "百度", "bing": "Bing",
    "duckduckgo": "DuckDuckGo", "sogou": "搜狗", "apple": "苹果",
    "icloud": "iCloud", "amazon": "Amazon", "ebay": "eBay",
    "paypal": "PayPal", "stripe": "Stripe", "alipay": "支付宝",
    "taobao": "淘宝", "jd": "京东", "tmall": "天猫",
    "expressvpn": "ExpressVPN", "nordvpn": "NordVPN",
    "surfshark": "Surfshark", "protonvpn": "ProtonVPN",
    "windscribe": "Windscribe", "tunnelbear": "TunnelBear",
    "category-vpn": "VPN 集合", "category-ads-all": "广告与追踪",
    "category-porn": "成人内容", "category-gambling": "赌博博彩",
    "bbc": "BBC", "cnn": "CNN", "nytimes": "纽约时报",
    "theguardian": "卫报", "reuters": "路透社", "outlook": "Outlook",
    "yahoo": "Yahoo", "protonmail": "Proton Mail", "mailchimp": "Mailchimp",
    "pinterest": "Pinterest", "imgur": "Imgur", "unsplash": "Unsplash",
    "flickr": "Flickr", "wikipedia": "维基百科", "wikimedia": "维基媒体",
    "category-cryptocurrency": "数字货币", "teamviewer": "TeamViewer",
    "anydesk": "AnyDesk", "zerotier": "ZeroTier", "tailscale": "Tailscale",
    "speedtest": "Speedtest", "fast": "Fast.com",
    "speedtest": "Speedtest",
    "category-media": "视频媒体集合", "category-social-media-!cn": "社交网络集合",
    "category-forums": "论坛集合", "tencent": "腾讯",
    "category-communication": "通讯应用集合", "google-gemini": "Gemini",
    "category-ai-chat-!cn": "AI 对话服务集合", "apple-music": "Apple Music",
    "netease": "网易", "category-games-!cn": "境外游戏集合",
    "category-games-cn": "国内游戏集合", "tencent-games": "腾讯游戏",
    "category-collaborate-cn": "国内协作办公集合",
    "category-netdisk-!cn": "境外网盘集合", "category-dev": "开发者服务集合",
    "category-dev-cn": "国内开发者服务集合", "category-ecommerce": "电商集合",
    "alibaba": "阿里巴巴", "category-vpnservices": "VPN 服务集合",
    "category-anticensorship": "翻墙工具集合",
    "category-proxy-tunnels": "代理隧道集合", "category-telemetry": "遥测追踪",
    "wikimedia": "维基媒体", "category-scholar-!cn": "学术资源集合",
    "category-remote-control": "远程控制集合", "ookla-speedtest": "Ookla 测速",
    "openspeedtest": "OpenSpeedTest", "category-pt": "PT 站点",
    "category-public-tracker": "公开 Tracker",

}

HOST_OK = re.compile(r"^[a-z0-9*._-]+$")


def read_category(data: Path, name: str, seen: set[str]) -> tuple[list[str], list[str]]:
    """Return (domain rules, keyword rules) with includes expanded once."""
    path = data / name
    if name in seen or not path.is_file():
        return [], []
    seen.add(name)
    domains: list[str] = []
    keywords: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("@", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        kind, _, value = line.partition(":")
        value = value.strip().lower().strip(".")
        if kind == "include":
            sub_d, sub_k = read_category(data, value, seen)
            domains += sub_d
            keywords += sub_k
        elif kind == "regexp":
            continue
        elif kind in ("domain", "full"):
            if HOST_OK.match(value):
                domains.append(value)
        elif kind == "keyword":
            if value and HOST_OK.match("*" + value + "*"):
                keywords.append("*" + value + "*")
        elif ":" not in line:
            if HOST_OK.match(line.lower()):
                domains.append(line.lower())
    return domains, keywords


def unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="domain-list-community checkout")
    parser.add_argument("output", type=Path, help="custom_oaf.cfg destination")
    args = parser.parse_args()
    data = args.source / "data"
    commit = subprocess.run(
        ["git", "-C", str(args.source), "rev-parse", "--short", "HEAD"],
        capture_output=True, text=True, check=False,
    ).stdout.strip() or "unknown"

    apps = []  # (class name, app name, domains, keywords)
    missing = []
    for class_name, categories in CLASSES:
        for category in categories:
            domains, keywords = read_category(data, category, set())
            if not (domains or keywords):
                missing.append(category)
                continue
            apps.append((class_name, NAMES.get(category, category),
                         unique(domains), unique(keywords)))
    if len(apps) > MAX_APPS:
        apps = apps[:MAX_APPS]

    def total(cap: int) -> int:
        return sum(min(len(d), cap) + min(len(k), KEYWORD_CAP)
                   for _, _, d, k in apps)

    cap = next((n for n in range(40, 0, -1) if total(n) <= MAX_RULES), 0)
    if not cap:
        print("rule budget cannot be met", file=sys.stderr)
        return 1

    lines = [
        "# airoha-npu-audit rule library",
        f"# Source: v2fly/domain-list-community {commit} (MIT License)",
        f"# {len({c for c, _, _, _ in apps})} classes, {len(apps)} apps, "
        f"{total(cap)} rules, at most {cap} domains per app",
    ]
    app_id = 1000
    current = None
    for class_name, name, domains, keywords in apps:
        if class_name != current:
            lines.append(f"#class {class_name}")
            current = class_name
        app_id += 1
        rules = domains[:cap] + keywords[:KEYWORD_CAP]
        blocks = "".join(f"[;;;{host};;]" for host in rules)
        lines.append(f"{app_id} {name}:{blocks}")
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{args.output}: {len({c for c, _, _, _ in apps})} classes, "
          f"{len(apps)} apps, {total(cap)} rules, cap={cap}")
    if missing:
        print("missing categories: " + " ".join(missing), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

