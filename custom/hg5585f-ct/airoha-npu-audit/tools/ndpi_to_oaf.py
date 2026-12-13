#!/usr/bin/env python3
"""Add nDPI's per-protocol host lists to an airoha-npu-audit rule library.

nDPI names a flow from every name it can see (DNS query, TLS SNI, HTTP Host,
QUIC SNI) against one suffix table per protocol, independent of transport.
The OAF library lists a few exact hosts per application and binds most of
them to TCP, so DNS answers and unknown sub-domains stay unclassified.

This tool reads src/lib/ndpi_content_match.c.inc from
https://github.com/ntop/nDPI and appends one protocol-agnostic suffix rule
per host to a copy of the base library. Protocols already present in the
base library (by application id) get the new hosts under their existing
name and class; every other protocol becomes a new application.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MAX_RULES = 4096
MAX_APPS = 1024
NEW_APP_ID = 20001

ENTRY = re.compile(
    r'^\s*\{\s*"([^"]+)"\s*,\s*(?:"([^"]*)"\s*,\s*)?'
    r'NDPI_PROTOCOL_(\w+)\s*,\s*NDPI_PROTOCOL_CATEGORY_(\w+)'
)
HOST = re.compile(r"^[a-z0-9*](?:[a-z0-9.*-]*[a-z0-9*])?$")

# nDPI categories that are not imported.
EXCLUDED = {"ADULT_CONTENT", "WEAPONS", "VIOLENCE", "DRUGS", "GAMBLING"}

# nDPI category -> class of the base library. Anything not listed and not
# excluded lands in 网页资讯.
CLASS_OF_CATEGORY = {
    "GAME": "游戏对战",
    "VOIP": "实时通话",
    "STREAMING": "影音流媒",
    "MUSIC": "影音流媒",
    "VIDEO": "影音流媒",
    "MEDIA": "影音流媒",
    "CHILDREN": "影音流媒",
    "CHAT": "社交通讯",
    "SOCIAL_NETWORK": "社交通讯",
    "COLLABORATIVE": "办公协作",
    "MAIL": "办公协作",
    "PRODUCTIVITY": "办公协作",
    "REMOTE_ACCESS": "办公协作",
    "CLOUD": "云盘同步",
    "NETWORK": "云盘同步",
    "SW_UPDATE": "云盘同步",
    "CDN_PROXY": "云盘同步",
    "DATA_TRANSFER": "云盘同步",
    "DATABASE": "云盘同步",
    "DOWNLOAD_FT": "高速下载",
    "VPN": "代理隧道",
}

# nDPI protocols that are applications of the base library.
ALIAS = {
    "GOOGLE": 8079,
    "BAIDU": 8001,
    "YOUTUBE": 3049,
    "TIKTOK": 3201,
    "FACEBOOK": 1013,
    "WHATSAPP": 1014,
    "DISCORD": 10042,
    "GITHUB": 8087,
    "STEAM": 2152,
    "TAOBAO": 4001,
}

NAME_OF_PROTOCOL = {
    "XIAOMI": "小米服务",
    "GOOGLE_SERVICES": "谷歌服务",
    "GOOGLE_DOCS": "谷歌文档",
    "GOOGLE_MEET": "Google Meet",
    "GMAIL": "Gmail",
    "PLAY_STORE": "谷歌应用商店",
    "APPLE_PUSH": "苹果推送",
    "APPLE_ICLOUD": "iCloud",
    "APPLE_STORE": "苹果应用商店",
    "APPLE_ITUNES": "iTunes",
    "APPLE_SIRI": "Siri",
    "HUAWEI_CLOUD": "华为云",
    "NETEASE_GAMES": "网易游戏",
    "TENCENT_VIDEO": "腾讯视频",
    "SINA_WEIBO": "新浪微博",
    "DINGTALK": "钉钉",
    "TAOBAO": "淘宝",
    "WEIBO": "新浪微博",
    "GOOGLE_CLOUD": "谷歌云",
    "GOOGLE": "谷歌服务",
    "GOOGLE_DRIVE": "谷歌云盘",
    "GOOGLE_MAPS": "谷歌地图",
    "AMAZON_AWS": "亚马逊云",
    "AMAZON": "亚马逊",
    "APPLE": "苹果服务",
    "ICLOUD": "iCloud",
    "MICROSOFT": "微软服务",
    "MICROSOFT_365": "Microsoft 365",
    "AZURE": "微软云",
    "OFFICE": "Office",
    "WINDOWS_UPDATE": "微软更新",
    "ALIBABA": "阿里巴巴",
    "ALICLOUD": "阿里云",
    "TENCENT": "腾讯服务",
    "WECHAT": "微信",
    "BAIDU": "百度",
    "BYTEDANCE": "字节跳动",
    "DOUYIN": "抖音",
    "TIKTOK": "TikTok",
    "NETEASE": "网易",
    "HUAWEI": "华为服务",
    "OPPO": "OPPO 服务",
    "VIVO": "vivo 服务",
    "SAMSUNG": "三星服务",
    "GITHUB": "github",
    "GITLAB": "GitLab",
    "OPENAI": "OpenAI",
    "CHATGPT": "ChatGPT",
    "ANTHROPIC": "Anthropic",
    "CLOUDFLARE": "Cloudflare",
    "TELEGRAM": "Telegram",
    "SIGNAL": "Signal",
    "LINE": "LINE",
    "INSTAGRAM": "Instagram",
    "X": "X",
    "TWITTER": "Twitter",
    "REDDIT": "Reddit",
    "NETFLIX": "Netflix",
    "SPOTIFY": "Spotify",
    "DISNEY": "Disney+",
    "PAYPAL": "PayPal",
    "VOLCENGINE": "火山引擎",
    "HTTP_DOWNLOAD": "HTTP 下载",
    "TLS": "TLS",
    "QUIC": "QUIC",
}


def parse_base(text: str):
    """Returns (classes, apps): classes as [(name, tag)] in file order and
    apps as application id -> (name, class name)."""
    classes = []
    apps = {}
    current = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#class"):
            name, _, tag = line[6:].strip().partition("@")
            current = name.strip()
            classes.append((current, tag.strip()))
        elif line and not line.startswith("#"):
            match = re.match(r"^(\d+)\s+([^:]+):", line)
            if match and current:
                apps.setdefault(int(match.group(1)), (match.group(2).strip(), current))
    return classes, apps


def parse_match(text: str):
    """Returns [(protocol, category, display name, host)] in file order."""
    entries = []
    for line in text.splitlines():
        match = ENTRY.match(line)
        if not match:
            continue
        host, display, protocol, category = match.groups()
        entries.append((protocol, category, display or "", host.lower().strip(".")))
    return entries


def convert(base: str, match: str):
    """Returns (merged text, stats)."""
    classes, apps = parse_base(base)
    known = {name for name, _ in classes}
    next_id = max(NEW_APP_ID, max(apps, default=0) + 1)
    rules = 0
    # class name -> protocol -> [application id, name, [hosts]]
    grouped = {}
    stats = {"hosts": 0, "skipped_category": 0, "skipped_host": 0, "apps": 0}
    for protocol, category, display, host in parse_match(match):
        if category in EXCLUDED:
            stats["skipped_category"] += 1
            continue
        if not HOST.match(host) or len(host) > 80 or set(host) == {"*"}:
            stats["skipped_host"] += 1
            continue
        class_name = CLASS_OF_CATEGORY.get(category, "网页资讯")
        if class_name not in known:
            class_name = "网页资讯"
        if protocol in ALIAS and ALIAS[protocol] in apps:
            app_id = ALIAS[protocol]
            class_name = apps[app_id][1]
            name = apps[app_id][0]
        elif protocol in grouped.get(class_name, {}):
            app_id = grouped[class_name][protocol][0]
            name = grouped[class_name][protocol][1]
        else:
            app_id = next_id
            next_id += 1
            name = NAME_OF_PROTOCOL.get(protocol) or display or protocol.title()
            name = name.encode("utf-8")[:39].decode("utf-8", "ignore")
            stats["apps"] += 1
        grouped.setdefault(class_name, {}).setdefault(protocol, [app_id, name, []])[2].append(host)
        stats["hosts"] += 1

    base_rules = len(re.findall(r"\[[^\]]*\]", base))
    out = [base.rstrip()]
    marker = ("# ---- nDPI host lists (tools/ndpi_to_oaf.py): "
              "suffix rules for any transport ----")
    for name, tag in classes:
        protocols = grouped.get(name)
        if not protocols:
            continue
        out.append("")
        out.append(marker)
        marker = "# ---- nDPI host lists, continued ----"
        out.append(f"#class {name} @{tag}" if tag else f"#class {name}")
        for protocol, (app_id, app_name, hosts) in protocols.items():
            # Long applications are split over lines; the id is repeated.
            for start in range(0, len(hosts), 12):
                blocks = "".join(f"[;;;{host};;]" for host in hosts[start:start + 12])
                out.append(f"{app_id} {app_name}:{blocks}")
                rules += len(hosts[start:start + 12])
    new_apps = {app for by_class in grouped.values() for app, _, _ in by_class.values()} - set(apps)
    stats.update(rules=rules, base_rules=base_rules, base_apps=len(apps), new_apps=len(new_apps))
    if base_rules + rules > MAX_RULES:
        raise SystemExit(f"error: {base_rules + rules} rules exceed the {MAX_RULES} rule limit")
    if len(apps) + len(new_apps) > MAX_APPS:
        raise SystemExit(
            f"error: {len(apps) + len(new_apps)} applications exceed the {MAX_APPS} application limit")
    return "\n".join(out) + "\n", stats


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--match", required=True, type=Path,
                        help="ndpi_content_match.c.inc from nDPI")
    parser.add_argument("--base", required=True, type=Path, help="base OAF rule library")
    parser.add_argument("--out", required=True, type=Path, help="merged rule library")
    args = parser.parse_args()
    text, stats = convert(args.base.read_text(encoding="utf-8"),
                          args.match.read_text(encoding="utf-8"))
    args.out.write_text(text, encoding="utf-8")
    print(f"{stats['hosts']} hosts from nDPI: {stats['rules']} rules in {stats['new_apps']} new "
          f"applications, {stats['skipped_category']} excluded by category, "
          f"{stats['skipped_host']} unusable hosts; "
          f"{stats['base_rules']} + {stats['rules']} rules, "
          f"{stats['base_apps'] + stats['new_apps']} applications")
    return 0


if __name__ == "__main__":
    sys.exit(main())
