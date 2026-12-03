#!/usr/bin/env python3
"""Make site/whatsnew.json and refresh data/rel-*.json from the GitHub releases.

  python whatsnew.py

The home page's What's new block and hero pill read whatsnew.json; the docs
change log reads data/rel-*.json. A release note line "Area: text" becomes a
row named Area; the docs page about that area gives the link.
"""
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = "fhazal/BeeIRCd"
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()

# Words in a row's name -> (icon on the home page, docs page, its title).
TOPICS = [
    (r"anope|unreal|moving|import", "move", "start/moving", "Moving from Anope"),
    (r"spam", "filter", "run/spam-filter", "Spam filter"),
    (r"oper", "key", "ref/opers", "Oper flags and classes"),
    (r"hive panel|panel", "panel", "run/hive-panel", "Hive Panel"),
    (r"session|exception", "users", "ref/operserv", "OperServ"),
    (r"link", "link", "run/linking", "Linking servers"),
    (r"beeroom|web chat", "chat", "run/beeroom", "BeeRoom web chat"),
    (r"docker", "download", "start/docker", "Docker"),
    (r"install", "download", "start/install", "Install"),
    (r"update", "download", "run/updates", "Updates"),
    (r"backup", "download", "run/backups", "Backups"),
    (r"security", "shield", "run/security", "Security notes"),
    (r"nickserv|chanserv|memoserv|hostserv|botserv|operserv|adminserv|services", "user", "ref/nickserv", "Services reference"),
]

def gh(*args):
    return json.loads(subprocess.check_output(["gh", *args, "--repo", REPO], text=True, encoding="utf-8"))

def vkey(tag):
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?", tag)
    a, b, c, rc = m.groups()
    return (int(a), int(b), int(c), int(rc) if rc else 10**6)

def nice_date(iso):
    y, m, d = iso[:10].split("-")
    return "%d %s %s" % (int(d), MONTHS[int(m) - 1], y)

def topic(name):
    low = name.lower()
    for rx, icon, slug, title in TOPICS:
        if re.search(rx, low):
            return icon, "/docs/" + slug + "/", title
    return "hex", None, None

def rows(body, tag):
    out = []
    for line in body.split("\n"):
        line = line.strip().lstrip("·•-* ").strip()
        # "⚠ ..." lines are upgrade warnings, not new things
        if not line or line.startswith("⚠"):
            continue
        named = True
        m = re.match(r"^([^:]{2,40}):\s+(.*)$", line)
        if m:
            name, text = m.group(1).strip(), m.group(2).strip()
        else:
            # "Install with one command; signed updates ..." -> name, rest
            head, sep, rest = line.partition("; ")
            if sep and len(head) <= 40:
                name, text = head, rest
            else:
                # no name of its own: its first clause, or its first words
                named = False
                clause = re.split(r" \(|, | that | so ", line)[0]
                name = clause if len(clause) <= 40 else " ".join(line.split(" ")[:5]) + "…"
                text = line
        # capital first letter, but never inside a command or setting name
        # ("beeircd import-anope ...", "/oper ...", "find_place_by_ip ...")
        first = text.split(" ", 1)[0]
        if not (first in ("beeircd", "import-anope") or first.startswith("/") or re.search(r"[-_.]", first)):
            text = text[:1].upper() + text[1:]
        if not text.endswith("."):
            text += "."
        if name.startswith("BeeIRCd"):
            icon, docs, docs_title = "hex", "/docs/", "What BeeIRCd is"
        else:
            icon, docs, docs_title = topic(name)
        out.append((not named, {"icon": icon, "title": name, "text": text,
                    "docs": docs or "/docs/help/changelog/#" + tag.replace(".", "-"),
                    "docs_title": docs_title or "Change log"}))
    # rows with a name of their own first, in release-note order
    return [r for _, r in sorted(out, key=lambda x: x[0])][:5]

def main():
    rels = [r for r in gh("release", "list", "--limit", "50", "--json", "tagName,isDraft,isPrerelease,publishedAt")
            if not r["isDraft"]]
    full = {}
    for r in rels:
        v = gh("release", "view", r["tagName"], "--json", "tagName,publishedAt,body,isPrerelease")
        full[r["tagName"]] = v
        with open(os.path.join(HERE, "data", "rel-%s.json" % r["tagName"]), "w", encoding="utf-8", newline="\n") as f:
            json.dump(v, f, ensure_ascii=False, indent=1)
    stable = sorted([t for t, v in full.items() if not v["isPrerelease"]], key=vkey, reverse=True)
    tests = sorted([t for t, v in full.items() if v["isPrerelease"]], key=vkey, reverse=True)
    if not stable:
        sys.exit("no stable release yet")
    cur = full[stable[0]]
    out = {
        "release": {"tag": cur["tagName"], "version": cur["tagName"][1:], "date": nice_date(cur["publishedAt"]),
                    "url": "https://github.com/%s/releases/tag/%s" % (REPO, cur["tagName"]),
                    "changelog": "/docs/help/changelog/#" + cur["tagName"].replace(".", "-")},
        "items": rows(cur["body"], cur["tagName"]),
        "testing": None,
        "earlier": None,
    }
    if tests and vkey(tests[0]) > vkey(stable[0]):
        t = tests[0]
        # test versions are not in the docs change log: link to their GitHub notes
        out["testing"] = {"version": t[1:], "changelog": "https://github.com/%s/releases/tag/%s" % (REPO, t)}
    if len(stable) > 1:
        e = full[stable[1]]
        out["earlier"] = {"version": e["tagName"][1:], "date": nice_date(e["publishedAt"]),
                          "changelog": "/docs/help/changelog/#" + e["tagName"].replace(".", "-")}
    with open(os.path.join(HERE, "..", "whatsnew.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("whatsnew.json:", out["release"]["version"], len(out["items"]), "rows",
          "| testing", out["testing"] and out["testing"]["version"], "| earlier", out["earlier"] and out["earlier"]["version"])
    # The hero pill's own text, for visitors and search engines without
    # JavaScript (the script sets the same words once whatsnew.json loads).
    page = os.path.join(HERE, "..", "index.html")
    with open(page, encoding="utf-8") as f:
        html = f.read()
    new = re.sub(r"(<a class=\"state out\" id=\"state\"[^>]*><i></i>(?:<s></s>)?<span><b>)BeeIRCd [^<]* is out\.(</b>)",
                 lambda m: m.group(1) + "BeeIRCd " + out["release"]["version"] + " is out." + m.group(2), html, count=1)
    if new == html and ("BeeIRCd " + out["release"]["version"] + " is out.") not in html:
        print("warning: the hero pill in index.html was not found; its text stays as it is")
    elif new != html:
        with open(page, "w", encoding="utf-8", newline="") as f:
            f.write(new)
        print("index.html: hero pill says BeeIRCd", out["release"]["version"])

if __name__ == "__main__":
    main()
