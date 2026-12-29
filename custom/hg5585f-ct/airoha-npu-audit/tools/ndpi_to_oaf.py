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
name and class; every other protocol becomes a new application with a
Chinese name. nDPI categories map to the classes of the base library plus
the classes listed in NEW_CLASSES, which are appended when missing.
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
CAT_ENTRY = re.compile(
    r'^\s*\{\s*"([^"]+)"\s*,\s*NDPI_PROTOCOL_CATEGORY_(\w+)\s*,'
)
INLINE_COMMENT = re.compile(r"/\*.*?\*/")
HOST = re.compile(r"^[a-z0-9*](?:[a-z0-9.*-]*[a-z0-9*])?$")

# Safe, non-sensitive categories from nDPI category_match[] (explicitly excludes
# ADULT_CONTENT, WEAPONS, VIOLENCE, DRUGS).
SAFE_CATEGORY_MATCH = {
    "ADVERTISEMENT": "CAT_ADVERTISEMENT",
    "ARTIFICIAL_INTELLIGENCE": "CAT_AI",
    "CDN_PROXY": "CAT_CDN_PROXY",
    "STREAMING": "CAT_STREAMING",
    "CHILDREN": "CAT_CHILDREN",
    "CONNECTIVITY_CHECK": "CAT_CONNECTIVITY_CHECK",
    "GAME": "CAT_GAME",
    "CLOUD": "CAT_CLOUD",
    "SEARCH_ENGINE": "CAT_SEARCH_ENGINE",
    "CHAT": "CAT_CHAT",
}

# nDPI category -> class name. Unknown categories land in 网页资讯. The
# category-only lists of nDPI (adult content, weapons, violence, drugs)
# carry no protocol and are not read at all.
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
    "CYBERSECURITY": "办公协作",
    "CLOUD": "云盘同步",
    "DATABASE": "云盘同步",
    "DOWNLOAD_FT": "高速下载",
    "DATA_TRANSFER": "云盘同步",
    "VPN": "代理隧道",
    "ADVERTISEMENT": "广告与追踪",
    "SW_UPDATE": "系统与更新",
    "NETWORK": "CDN 与网络服务",
    "CONNECTIVITY_CHECK": "CDN 与网络服务",
    "CDN_PROXY": "CDN 与网络服务",
    "ARTIFICIAL_INTELLIGENCE": "人工智能",
    "VIRTUAL_ASSISTANT": "智能设备与物联网",
}

# Protocols whose nDPI category does not describe them well enough.
CLASS_OF_PROTOCOL = {
    "ZOOM": "办公协作",
    "ADOBE_CONNECT": "办公协作",
    "GOOGLE_MEET": "办公协作",
    "CITRIX": "办公协作",
    "PROTON_PASS": "办公协作",
    "XIAOMI": "智能设备与物联网",
    "HUAWEI": "智能设备与物联网",
    "HUAWEI_CLOUD": "云盘同步",
    "TESLA_SERVICES": "智能设备与物联网",
    "SONOS": "智能设备与物联网",
    "APPLE_PUSH": "系统与更新",
    "CANONICAL": "系统与更新",
    "NVIDIA": "系统与更新",
    "CRASHLYSTICS": "广告与追踪",
    "YANDEX_METRIKA": "广告与追踪",
    "CLOUDFLARE": "CDN 与网络服务",
    "CACHEFLY": "CDN 与网络服务",
    "OPENDNS": "CDN 与网络服务",
    "DNSCRYPT": "CDN 与网络服务",
    "DOH_DOT": "CDN 与网络服务",
    "OCSP": "CDN 与网络服务",
    "OOKLA": "CDN 与网络服务",
    "UBIQUITY": "CDN 与网络服务",
    "NTOP": "CDN 与网络服务",
    "DATASAVER": "代理隧道",
    "AMAZON_ALEXA": "智能设备与物联网",
    "APPLE_SIRI": "智能设备与物联网",
    "OPENAI": "人工智能",
    "CHATGPT": "人工智能",
    "COPILOT": "人工智能",
    "PERPLEXITY": "人工智能",
}

# Flows whose name matched no rule are labelled by port, the way nDPI
# reports a guess by port. They come last so that specific port rules win.
FALLBACK_CLASS = ("网页资讯", "q3")
FALLBACK_APPS = [
    (21001, "TLS 加密连接（按端口）", ["tcp;;443;;;", "tcp;;8443;;;"]),
    (21002, "QUIC 连接（按端口）", ["udp;;443;;;"]),
    (21003, "HTTP 明文连接（按端口）", ["tcp;;80;;;", "tcp;;8080;;;"]),
]

# Classes added to the base library, with the base library's tag scheme.
NEW_CLASSES = [
    ("CDN 与网络服务", "q3"),
    ("系统与更新", "bulk"),
    ("广告与追踪", "bulk"),
    ("人工智能", "q3"),
    ("智能设备与物联网", "q1"),
]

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
    "TENCENTVIDEO": 3003,
}

NAME_OF_PROTOCOL = {
    "YANDEX_DIRECT": "Yandex 广告",
    "CHARACTER_AI": "Character.AI", "PROTON_LUMO": "Proton Lumo",
    "JANITORAI": "JanitorAI", "ANTHROPIC": "Anthropic",
    "GOOGLE_MEET": "Google Meet", "GOOGLE_CHAT": "Google Chat",
    "VIBER": "Viber", "FACEBOOK_MESSENGER": "Messenger",
    "KAKAOTALK": "KakaoTalk", "QQ": "腾讯 QQ", "WECHAT": "微信",
    "TELEGRAM": "Telegram", "SIGNAL": "Signal", "KIK": "Kik",
    "LINE": "LINE", "PROTON_MEET": "Proton Meet", "IRC": "IRC",
    "DINGTALK": "钉钉", "PALTALK": "Paltalk",
    "YOUTUBE_KIDS": "YouTube 儿童",
    "AMAZON_AWS": "亚马逊云", "BLOOMBERG": "彭博",
    "SALESFORCE": "Salesforce", "APPLE_PUSH": "苹果推送",
    "DROPBOX": "Dropbox", "GOOGLE_DRIVE": "谷歌云盘",
    "MICROSOFT_AZURE": "微软云", "CANONICAL": "Ubuntu 更新",
    "GOOGLE_CLOUD": "谷歌云", "CACHEFLY": "CacheFly CDN",
    "YANDEX_DISK": "Yandex 网盘", "YANDEX_CLOUD": "Yandex 云",
    "PROTON_PASS": "Proton Pass", "PROTON_DRIVE": "Proton Drive",
    "HUAWEI_CLOUD": "华为云", "AWS_KINESIS": "AWS Kinesis",
    "GOOGLE_DOCS": "谷歌文档", "MSTEAMS": "Microsoft Teams",
    "MICROSOFT_365": "Microsoft 365", "SLACK": "Slack",
    "GITLAB": "GitLab", "GOOGLE_CLASSROOM": "谷歌课堂",
    "PROTON_DOCS": "Proton Docs", "PROTON_WALLET": "Proton Wallet",
    "CYBERSECURITY": "网络安全", "CLICKHOUSE": "ClickHouse",
    "CRASHLYSTICS": "Crashlytics 崩溃上报",
    "WHATSAPP_FILES": "WhatsApp 文件", "BITTORRENT": "BT 下载",
    "PASTEBIN": "Pastebin", "SYNCTHING": "Syncthing",
    "PLAYSTATION": "PlayStation", "XBOX": "Xbox", "BLIZZARD": "暴雪",
    "WORLDOFWARCRAFT": "魔兽世界", "NINTENDO": "任天堂",
    "ACTIVISION": "动视", "RIOTGAMES": "Riot 游戏",
    "EPICGAMES": "Epic 游戏", "FREEFIRE": "Free Fire", "NEXON": "Nexon",
    "ELECTRONICARTS": "EA 游戏", "SUPERCELL": "Supercell",
    "GEFORCENOW": "GeForce NOW", "ROBLOX": "Roblox", "DOTA2": "Dota 2",
    "GAIJIN": "Gaijin 游戏", "NETEASE_GAMES": "网易游戏",
    "PATHOFEXILE": "流放之路", "TESO": "上古卷轴 OL",
    "COD_MOBILE": "使命召唤手游", "VIVOX": "Vivox 语音",
    "ROCKSTAR_GAMES": "Rockstar 游戏", "DOFUS": "Dofus",
    "BLACKNUT": "Blacknut", "BOOSTEROID": "Boosteroid",
    "MS_OUTLOOK": "Outlook", "GMAIL": "Gmail",
    "YANDEX_MAIL": "Yandex 邮箱", "PROTON_MAIL": "Proton Mail",
    "YOUTUBE_UPLOAD": "YouTube 上传", "OCS": "OCS", "RUTUBE": "Rutube",
    "LASTFM": "Last.fm", "SPOTIFY": "Spotify", "DEEZER": "Deezer",
    "SOUNDCLOUD": "SoundCloud", "IHEARTRADIO": "iHeartRadio",
    "TIDAL": "Tidal", "TUNEIN": "TuneIn", "SIRIUSXMRADIO": "SiriusXM",
    "YANDEX_MUSIC": "Yandex 音乐", "SONOS": "Sonos",
    "OOKLA": "Ookla 测速", "UBIQUITY": "Ubiquiti", "NTOP": "ntop",
    "DOH_DOT": "DoH/DoT 加密 DNS", "OCSP": "OCSP 证书查询",
    "DNSCRYPT": "DNSCrypt", "EAQ": "EAQ", "TESLA_SERVICES": "特斯拉",
    "CITRIX": "Citrix", "PROTON_CALENDAR": "Proton 日历",
    "TEAMVIEWER": "TeamViewer", "ANYDESK": "AnyDesk",
    "DUCKDUCKGO": "DuckDuckGo", "EBAY": "eBay",
    "YANDEX_MARKET": "Yandex 市场", "SHEIN": "SHEIN", "TEMU": "Temu",
    "INSTAGRAM": "Instagram", "FACEBOOK_REEL_STORY": "Facebook Reels",
    "TWITTER": "Twitter", "SINA_WEIBO": "新浪微博", "SINA": "新浪",
    "SNAPCHAT": "Snapchat", "LINKEDIN": "LinkedIn", "TUMBLR": "Tumblr",
    "REDDIT": "Reddit", "PINTEREST": "Pinterest", "LIKEE": "Likee",
    "BADOO": "Badoo", "VK": "VK", "BLUESKY": "Bluesky",
    "MASTODON": "Mastodon", "THREADS": "Threads",
    "APPLE_ITUNES": "iTunes", "PANDORA": "Pandora", "IQIYI": "爱奇艺",
    "HULU": "Hulu", "DISNEYPLUS": "Disney+", "VIMEO": "Vimeo",
    "PLURALSIGHT": "Pluralsight", "DAZN": "DAZN", "1KXUN": "1KXUN",
    "APPLETVPLUS": "Apple TV+", "DIRECTV": "DirecTV", "HBO": "HBO",
    "VUDU": "Vudu", "SHOWTIME": "Showtime",
    "DAILYMOTION": "Dailymotion", "LIVESTREAM": "Livestream",
    "PEACOCK": "Peacock", "PARAMOUNTPLUS": "Paramount+",
    "RUMBLE": "Rumble", "ESPN": "ESPN",
    "APPLESTORE": "苹果应用商店", "PLAYSTORE": "谷歌应用商店",
    "WINDOWS_UPDATE": "微软更新",
    "AMAZON_VIDEO": "亚马逊视频", "NETFLIX": "Netflix", "TWITCH": "Twitch",
    "ZOOM": "Zoom 会议", "IFLIX": "iflix",
    "ADOBE_CONNECT": "Adobe Connect", "KICK": "Kick",
    "APPLE_SIRI": "Siri", "AMAZON_ALEXA": "Amazon Alexa",
    "YANDEX_ALICE": "Yandex Alice",
    "WEBEX": "Webex", "FUZE": "Fuze", "GOTO": "GoTo", "MUMBLE": "Mumble",
    "TOR": "Tor", "HOTSPOT_SHIELD": "Hotspot Shield",
    "OPERA_VPN": "Opera VPN", "ICLOUD_PRIVATE_RELAY": "iCloud 私密中继",
    "SOFTETHER": "SoftEther", "TUNNELBEAR": "TunnelBear",
    "CLOUDFLARE_WARP": "Cloudflare WARP", "PSIPHON": "Psiphon",
    "TAILSCALE": "Tailscale", "PROTONVPN": "Proton VPN",
    "MULLVAD": "Mullvad", "PIA": "Private Internet Access",
    "NORDVPN": "NordVPN", "SURFSHARK": "Surfshark",
    "CACTUSVPN": "CactusVPN", "WINDSCRIBE": "Windscribe",
    "LAGOFAST": "LagoFast 加速器", "GEARUP_BOOSTER": "GearUP 加速器",
    "HAMACHI": "Hamachi", "LIBP2P": "libp2p",
    "AMAZON": "亚马逊", "APPLE": "苹果服务", "APPLE_ICLOUD": "iCloud",
    "CNN": "CNN", "DIGITALOCEAN": "DigitalOcean",
    "DATASAVER": "Google Data Saver", "MICROSOFT": "微软服务",
    "GOOGLE_SERVICES": "谷歌服务", "GOOGLE_MAPS": "谷歌地图",
    "WIKIPEDIA": "维基百科", "YAHOO": "Yahoo", "WAZE": "Waze",
    "CLOUDFLARE": "Cloudflare", "OPENDNS": "OpenDNS",
    "ALIBABA": "阿里巴巴", "ALICLOUD": "阿里云",
    "ACCUWEATHER": "AccuWeather", "XIAOMI": "小米服务",
    "MOZILLA": "Mozilla", "YANDEX": "Yandex",
    "YANDEX_METRIKA": "Yandex 统计", "NVIDIA": "NVIDIA",
    "PROTON": "Proton", "HUAWEI": "华为服务", "NAVER": "Naver",
    "GITHUB_COPILOT": "GitHub Copilot",
    "MS_ONE_DRIVE": "OneDrive",
    "MS_OUTLOOK": "Outlook",
    "MSTEAMS": "Microsoft Teams",
    "AWS_CLOUDFRONT": "AWS CloudFront",
    "CAT_ADVERTISEMENT": "广告与追踪（nDPI）",
    "CAT_AI": "人工智能服务（nDPI）",
    "CAT_CDN_PROXY": "CDN 与代理（nDPI）",
    "CAT_STREAMING": "流媒体（nDPI）",
    "CAT_CHILDREN": "儿童内容（nDPI）",
    "CAT_CONNECTIVITY_CHECK": "连通性检测（nDPI）",
    "CAT_GAME": "游戏站点（nDPI）",
    "CAT_CLOUD": "云服务（nDPI）",
    "CAT_SEARCH_ENGINE": "搜索引擎（nDPI）",
    "CAT_CHAT": "社交通讯（nDPI）",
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


def parse_match(text: str, include_safe_categories: bool = False):
    """Returns [(protocol, category, display name, host)] in file order."""
    entries = []
    for raw_line in text.splitlines():
        line = INLINE_COMMENT.sub(" ", raw_line)
        match = ENTRY.match(line)
        if match:
            host, display, protocol, category = match.groups()
            entries.append((protocol, category, display or "", host.lower().strip(".")))
            continue
        if include_safe_categories:
            cm = CAT_ENTRY.match(line)
            if cm:
                host, category = cm.groups()
                proto = SAFE_CATEGORY_MATCH.get(category)
                if proto:
                    entries.append((proto, category, "", host.lower().strip(".")))
    return entries


def convert(base: str, match: str, extra_matches: list[str] | None = None,
            include_safe_categories: bool = False):
    """Returns (merged text, stats)."""
    base_classes, apps = parse_base(base)
    classes = list(base_classes)
    known = {name for name, _ in classes}
    for name, tag in NEW_CLASSES:
        if name not in known:
            classes.append((name, tag))
            known.add(name)
    next_id = max(NEW_APP_ID, max(apps, default=0) + 1)
    rules = 0
    # class name -> protocol -> [application id, name, [hosts]]
    grouped = {}
    seen_hosts: dict[int, set[str]] = {}
    stats = {"hosts": 0, "skipped_host": 0, "dedup_host": 0}
    sources = [match] + list(extra_matches or [])
    all_entries = []
    for src in sources:
        all_entries.extend(parse_match(src, include_safe_categories=include_safe_categories))
    for protocol, category, display, host in all_entries:
        if not HOST.match(host) or len(host) > 80 or set(host) == {"*"}:
            stats["skipped_host"] += 1
            continue
        class_name = CLASS_OF_PROTOCOL.get(protocol) or CLASS_OF_CATEGORY.get(category, "网页资讯")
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
        hs = seen_hosts.setdefault(app_id, set())
        if host in hs:
            stats["dedup_host"] += 1
            continue
        hs.add(host)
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
    fallback = [name for name, _ in NEW_CLASSES if name == FALLBACK_CLASS[0] and name in grouped]
    out.append("")
    out.append("# ---- Port fallbacks for flows without a matching name ----")
    out.append(f"#class {FALLBACK_CLASS[0]} @{FALLBACK_CLASS[1]}")
    for app_id, name, blocks in FALLBACK_APPS:
        out.append(f"{app_id} {name}:" + "".join(f"[{block}]" for block in blocks))
        rules += len(blocks)
    new_apps = {app for by_class in grouped.values() for app, _, _ in by_class.values()} - set(apps)
    new_apps.update(app_id for app_id, _, _ in FALLBACK_APPS)
    new_names = {name for name, _ in NEW_CLASSES} & set(grouped)
    stats.update(rules=rules, base_rules=base_rules, base_apps=len(apps),
                 new_apps=len(new_apps), new_classes=sorted(new_names))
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
    parser.add_argument("--extra-match", action="append", default=[], type=Path,
                        help="additional nDPI ndpi_domains_*.c.inc files (repeatable)")
    parser.add_argument("--include-safe-categories", action="store_true",
                        help="also import safe non-sensitive entries from category_match[]")
    parser.add_argument("--base", required=True, type=Path, help="base OAF rule library")
    parser.add_argument("--out", required=True, type=Path, help="merged rule library")
    args = parser.parse_args()
    extras = [p.read_text(encoding="utf-8") for p in args.extra_match]
    text, stats = convert(args.base.read_text(encoding="utf-8"),
                          args.match.read_text(encoding="utf-8"),
                          extra_matches=extras,
                          include_safe_categories=args.include_safe_categories)
    args.out.write_text(text, encoding="utf-8")
    print(f"{stats['hosts']} hosts from nDPI ({stats['dedup_host']} duplicates skipped): "
          f"{stats['rules']} rules in {stats['new_apps']} new "
          f"applications, {stats['skipped_host']} unusable hosts, "
          f"new classes {', '.join(stats['new_classes']) or 'none'}; "
          f"{stats['base_rules']} + {stats['rules']} rules, "
          f"{stats['base_apps'] + stats['new_apps']} applications")
    return 0


if __name__ == "__main__":
    sys.exit(main())
