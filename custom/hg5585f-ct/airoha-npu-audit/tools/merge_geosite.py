#!/usr/bin/env python3
"""Merge curated high-value domains from geosite_custom_oaf.cfg into an
airoha-npu-audit OAF library while respecting NPU ABI limits.

- Existing applications (matched by exact name or ALIAS_APP_NAME) receive
  deduplicated suffix rules under their existing app ID and class (zero new
  app slots).
- Selected missing single-service apps are added with IDs starting at 22001
  and inserted before nDPI generic category buckets (CAT_*) and port
  fallbacks (21001..21003) so specific names always win.
- Giant catch-all bucket lists (e.g. *集合, 成人内容, PT 站点, 公开 Tracker)
  are skipped to preserve rule headroom and classification precision.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

MAX_APPS = 1024
MAX_RULES = 4096
NEW_APP_ID = 22001

CLASS_LINE = re.compile(r"^#class\s+(.+?)(?:\s+@(\w+))?\s*$")
APP_LINE = re.compile(r"^(\d+)\s+([^:]+):(.*)$")
RULE_RE = re.compile(r"\[([^\]]+)\]")

# Map geosite app names onto existing app names in the base+nDPI library.
ALIAS_TO_EXISTING = {
    "X": "Twitter",
    "Google": "谷歌",
    "Bing": "必应",
    "优酷": "优酷&酷喵",
    "Prime Video": "亚马逊视频",
    "Sony": "PlayStation",
    "Blizzard": "暴雪",
    "Nintendo": "任天堂",
    "Epic Games": "Epic 游戏",
    "苹果": "苹果服务",
    "微软": "微软服务",
    "Amazon": "亚马逊",
    "维基媒体": "维基百科",
    "Speedtest": "Ookla",
}

# Only add these missing single-service apps (mapped onto existing classes).
ADD_NEW_APPS = {
    "OpenAI": "人工智能",
    "Gemini": "人工智能",
    "Perplexity": "人工智能",
    "Apple Music": "影音流媒",
    "Notion": "办公协作",
    "Docker": "CDN 与网络服务",
    "AWS": "云盘同步",
    "Azure": "云盘同步",
    "PayPal": "网页资讯",
    "Stripe": "网页资讯",
    "搜狗": "网页资讯",
    "纽约时报": "网页资讯",
    "卫报": "网页资讯",
    "路透社": "网页资讯",
    "Imgur": "网页资讯",
    "Flickr": "网页资讯",
    "OpenSpeedTest": "CDN 与网络服务",
}


def extract_host(rule_text: str) -> str | None:
    fields = rule_text.split(";")
    if len(fields) != 6:
        return None
    host = fields[3].strip().lower().lstrip("*.").rstrip(".")
    return host or None


def parse_cfg(text: str):
    """Returns (class_tags, app_order, apps) where apps[id] = dict."""
    class_tags: dict[str, str] = {}
    app_order: list[int] = []
    apps: dict[int, dict] = {}
    cur_class = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            m = CLASS_LINE.match(s)
            if m:
                cur_class = m.group(1).strip()
                tag = (m.group(2) or "").strip()
                if cur_class not in class_tags or (tag and not class_tags[cur_class]):
                    class_tags[cur_class] = tag
            continue
        m = APP_LINE.match(s)
        if not m or not cur_class:
            continue
        aid = int(m.group(1))
        name = m.group(2).strip()
        rules = RULE_RE.findall(m.group(3))
        if aid not in apps:
            apps[aid] = {"id": aid, "name": name, "class": cur_class, "rules": [], "hosts": set()}
            app_order.append(aid)
        entry = apps[aid]
        for r in rules:
            entry["rules"].append(r)
            h = extract_host(r)
            if h:
                entry["hosts"].add(h)
    return class_tags, app_order, apps


def merge_geosite(base_text: str, geo_text: str, max_per_app: int = 24,
                  max_rules: int = MAX_RULES, max_apps: int = MAX_APPS):
    base_tags, base_order, base_apps = parse_cfg(base_text)
    _, geo_order, geo_apps = parse_cfg(geo_text)

    # Index existing apps by lowercased name (prefer higher/nDPI IDs? keep first seen).
    by_name: dict[str, int] = {}
    total_rules = 0
    for aid in base_order:
        a = base_apps[aid]
        total_rules += len(a["rules"])
        by_name.setdefault(a["name"].lower(), aid)

    # Split base apps into: normal, generic nDPI category buckets, port fallbacks.
    normal_ids, cat_ids, fallback_ids = [], [], []
    for aid in base_order:
        name = base_apps[aid]["name"]
        if aid >= 21001 and aid <= 21099:
            fallback_ids.append(aid)
        elif name.endswith("（nDPI）"):
            cat_ids.append(aid)
        else:
            normal_ids.append(aid)

    added_existing = 0
    added_new_apps = 0
    added_new_rules = 0
    new_ids: list[int] = []
    next_id = max(NEW_APP_ID, max(base_apps, default=0) + 1)

    for gid in geo_order:
        ga = geo_apps[gid]
        gname = ga["name"]
        target_name = ALIAS_TO_EXISTING.get(gname, gname)
        target_aid = by_name.get(target_name.lower())

        # Collect candidate deduplicated rules from geosite app
        cands = []
        seen_local = set()
        for r in ga["rules"]:
            h = extract_host(r)
            if not h or h in seen_local:
                continue
            seen_local.add(h)
            cands.append((h, r))

        if target_aid is not None:
            ta = base_apps[target_aid]
            per_app_added = 0
            for h, r in cands:
                if total_rules >= max_rules or per_app_added >= max_per_app:
                    break
                if h in ta["hosts"]:
                    continue
                ta["hosts"].add(h)
                ta["rules"].append(r)
                total_rules += 1
                added_existing += 1
                per_app_added += 1
        elif gname in ADD_NEW_APPS and len(base_apps) < max_apps:
            cls = ADD_NEW_APPS[gname]
            if cls not in base_tags:
                base_tags[cls] = ""
            keep = []
            for h, r in cands[:max_per_app]:
                if total_rules >= max_rules:
                    break
                keep.append((h, r))
                total_rules += 1
            if not keep:
                continue
            aid = next_id
            next_id += 1
            base_apps[aid] = {
                "id": aid,
                "name": gname,
                "class": cls,
                "rules": [r for _, r in keep],
                "hosts": {h for h, _ in keep},
            }
            by_name[gname.lower()] = aid
            new_ids.append(aid)
            added_new_apps += 1
            added_new_rules += len(keep)

    # Preserve class ordering from base, emit normal + new apps before CAT_* and port fallbacks.
    class_order = list(base_tags.keys())

    def emit_group(lines: list[str], ids: list[int], section_comment: str):
        emitted = False
        for cls in class_order:
            group = [base_apps[aid] for aid in ids if base_apps[aid]["class"] == cls and base_apps[aid]["rules"]]
            if not group:
                continue
            if not emitted and section_comment:
                lines.append("")
                lines.append(section_comment)
                emitted = True
            tag = base_tags.get(cls, "")
            lines.append(f"#class {cls} @{tag}" if tag else f"#class {cls}")
            for a in group:
                rs = a["rules"]
                for start in range(0, len(rs), 12):
                    blocks = "".join(f"[{r}]" for r in rs[start:start + 12])
                    lines.append(f"{a['id']} {a['name']}:{blocks}")

    lines = [
        "# airoha-npu-audit merged OpenAppFilter library",
        "# base: oaf/custom_oaf.cfg + OpenAppFilter feature3.0_cn_26.04.10",
        "# extra: nDPI ndpi_content_match.c.inc + ndpi_domains/*.c.inc + curated GeoSite",
        f"# classes: {len(class_order)} applications: {len(base_apps)} rules: {total_rules}",
    ]
    emit_group(lines, normal_ids, "")
    emit_group(lines, new_ids, "# ---- Curated GeoSite applications (before generic nDPI categories) ----")
    emit_group(lines, cat_ids, "# ---- nDPI safe category lists ----")
    emit_group(lines, fallback_ids, "# ---- Port fallbacks for flows without a matching name ----")

    stats = {
        "apps": len(base_apps),
        "rules": total_rules,
        "cats": len(class_order),
        "added_existing": added_existing,
        "added_new_apps": added_new_apps,
        "added_new_rules": added_new_rules,
    }
    if stats["apps"] > max_apps:
        raise SystemExit(f"error: {stats['apps']} apps exceed {max_apps}")
    if stats["rules"] > max_rules:
        raise SystemExit(f"error: {stats['rules']} rules exceed {max_rules}")
    return "\n".join(lines) + "\n", stats


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", required=True, type=Path)
    ap.add_argument("--geosite", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--max-per-app", type=int, default=24)
    args = ap.parse_args()
    text, st = merge_geosite(
        args.base.read_text(encoding="utf-8"),
        args.geosite.read_text(encoding="utf-8"),
        max_per_app=args.max_per_app,
    )
    args.out.write_text(text, encoding="utf-8")
    print(f"merged geosite: +{st['added_existing']} rules on existing apps, "
          f"+{st['added_new_apps']} new apps (+{st['added_new_rules']} rules); "
          f"total {st['cats']} classes, {st['apps']} apps, {st['rules']} rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
