#!/usr/bin/env python3
"""Merge OpenAppFilter feature.cfg files into one airoha-npu-audit library.

The first input is the base library and wins every conflict. Later inputs add
rules to an existing application only under the same name and class, and add
their own applications under a class of the base library. Every rule is
rewritten in the six field form the NPU rule format can express: comma
separated rules are split, consecutive byte strings are expanded, negative
offsets and bytes beyond the 16 byte payload head are dropped.
"""

from __future__ import annotations

import argparse
import re
import sys

APP = re.compile(r"^(\d+)\s+(.+?):\[(.*)\](?:\s+@\w+)?\s*$")
CLASS = re.compile(r"^#class\s+(?:(\w+)\s+\d+\s+)?(.+?)(?:\s+@(\w+))?\s*$")
BOUNDARY = re.compile(r",(?=\s*(?:tcp|udp|any|\*)\s*;)", re.I)
TOKEN = re.compile(r"^(\w+):((?:[0-9a-fA-F]{2}:)*[0-9a-fA-F]{2})$")

# OpenAppFilter class names used by feature.cfg, mapped onto the base library.
CLASS_OF = {
    "chat": "社交通讯", "game": "游戏对战", "video": "影音流媒", "shopping": "网页资讯",
    "music": "影音流媒", "employee": "网页资讯", "download": "高速下载", "website": "网页资讯",
    "life": "网页资讯", "finance": "网页资讯", "tools": "办公协作",
}


def canonical(rule):
    """Return the six field rule text, or None when nothing matchable is left."""
    fields = [f.strip() for f in rule.split(";")]
    if len(fields) < 6 or len(fields) > 8:
        return None
    proto, sport, dport, host, url = fields[:5]
    if proto.lower() not in ("tcp", "udp"):
        return None
    tokens = []
    for field in fields[5:]:
        for token in field.split("|"):
            if token.strip().startswith("-"):
                return None  # searched from the payload tail
            match = TOKEN.match(token.strip())
            if not match:
                continue
            offset = int(match.group(1), 16)
            for byte in match.group(2).split(":"):
                if offset >= 16:
                    return None  # beyond the payload head the NPU keeps
                if len(tokens) < 4:
                    tokens.append((offset, int(byte, 16)))
                offset += 1
    if not tokens and not sport and not dport and not host and not url:
        return None
    signature = "|".join(f"{offset:02x}:{byte:02x}" for offset, byte in tokens[:4])
    return f"{proto.lower()};{sport};{dport};{host};{url};{signature}"


def parse(path):
    """Yield (class name, app id, app name, [rule text]) in file order."""
    classes, current = [], None
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        match = CLASS.match(line)
        if match:
            current = CLASS_OF.get(match.group(1), match.group(2).strip()) if match.group(1) else match.group(2).strip()
            if current not in classes:
                classes.append(current)
            continue
        match = APP.match(line)
        if not match:
            continue
        rules = []
        for group in re.findall(r"\[([^\]]*)\]", "[" + match.group(3) + "]"):
            for rule in BOUNDARY.split(group):
                text = canonical(rule.strip("[]"))
                if text:
                    rules.append(text)
        yield current, int(match.group(1)), match.group(2).strip(), rules


def merge(paths):
    order, apps, classes = [], {}, []
    report = {"added_rules": 0, "renamed_skipped": 0}
    for path in paths:
        for cls, app_id, name, rules in parse(path):
            if cls not in classes:
                classes.append(cls)
            key = app_id
            if key in apps:
                app = apps[key]
                if app["name"] != name:
                    report["renamed_skipped"] += 1
                    continue
                fresh = [rule for rule in rules if rule not in app["rules"]]
                report["added_rules"] += len(fresh)
                app["rules"] += fresh
                continue
            apps[key] = {"id": app_id, "name": name, "class": cls, "rules": list(rules)}
            order.append(key)
    lines = []
    for cls in classes:
        lines.append(f"#class {cls}")
        for key in order:
            app = apps[key]
            if app["class"] != cls or not app["rules"]:
                continue
            lines.append(f"{app['id']} {app['name']}:" + "".join(f"[{rule}]" for rule in app["rules"]))
    return lines, classes, apps, report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", required=True)
    parser.add_argument("--extra", action="append", default=[])
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    lines, classes, apps, report = merge([args.base] + args.extra)
    header = [
        "# airoha-npu-audit merged OpenAppFilter library",
        f"# base: {args.base}",
        f"# extra: {', '.join(args.extra)}",
        f"# classes: {len(classes)} applications: {len(apps)} rules: {sum(len(a['rules']) for a in apps.values())}",
    ]
    with open(args.out, "w", encoding="utf-8") as out:
        out.write("\n".join(header + lines) + "\n")
    print(f"merged {len(apps)} applications into {len(classes)} classes; "
          f"{report['added_rules']} rules added to existing applications, "
          f"{report['renamed_skipped']} renamed duplicates skipped")


if __name__ == "__main__":
    sys.exit(main())
