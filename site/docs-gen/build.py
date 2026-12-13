#!/usr/bin/env python3
"""Build beeircd.org/docs from the BeeIRCd repo's own docs.

  python build.py <repo> [out]

<repo> is a BeeIRCd checkout (docs/*.md, internal/server/*.go). The pages
for the current version come from it; the 1.0 pages come from data/1.0
(a copy of the v1.0.0 files). Services help comes from data/<ver>/help.json,
captured from a running server. Output: <out> (default ../docs), served as
https://beeircd.org/docs/.
"""
import html, json, os, posixpath, re, shutil, subprocess, sys, glob

HERE = os.path.dirname(os.path.abspath(__file__))
GH = "https://github.com/fhazal/BeeIRCd"
CURRENT = None      # set in main(): data/current.txt or --current
VERSIONS = []       # newest first: (ver, base url)

# ---------------------------------------------------------------- markdown

def gh_slug(t):
    """GitHub's heading anchor: lower case, drop punctuation, spaces to -."""
    t = re.sub(r"<[^>]+>", "", t).strip().lower()
    t = re.sub(r"[^\w\- ]", "", t)
    return t.replace(" ", "-")

def esc(s):
    return html.escape(s, quote=False)

def inline(s, link):
    """Inline Markdown: code, bold, italic, links. link(url) rewrites URLs."""
    # code spans become placeholders first, so bold may hold code
    # (**Edit `beeircd.conf`**) and stars inside code stay stars
    out, codes = [], []
    for p in re.split(r"(`[^`]+`)", s):
        if p.startswith("`") and p.endswith("`") and len(p) > 1:
            codes.append("<code>" + esc(p[1:-1]) + "</code>")
            out.append("\x00%d\x00" % (len(codes) - 1))
        else:
            out.append(esc(p))
    s = "".join(out)
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<![\w*])\*([^*\s][^*]*?)\*(?![\w*])", r"<em>\1</em>", s)
    s = re.sub("\x00(\\d+)\x00", lambda m: codes[int(m.group(1))], s)
    # links last, so their text keeps its code/bold
    def lk(m):
        url = html.unescape(m.group(2))
        target = link(url)
        text = m.group(1)
        if re.fullmatch(r"(?:docs/)?[A-Z-]+\.md", text) and hasattr(link, "__self__"):
            text = esc(link.__self__.titles.get(target.split("#")[0], text))
        return '<a href="%s">%s</a>' % (html.escape(target), text)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lk, s)
    s = s.replace("\\|", "|")
    return s

def split_row(l):
    l = l.strip()
    if l.startswith("|"): l = l[1:]
    if l.endswith("|") and not l.endswith("\\|"): l = l[:-1]
    cells = re.split(r"(?<!\\)\|", l)
    return [c.strip().replace("\\|", "|") for c in cells]

def blocks(md):
    """Markdown text -> list of blocks (kind, data)."""
    lines = md.split("\n")
    out, i, n = [], 0, len(lines)
    while i < n:
        l = lines[i]
        if not l.strip():
            i += 1; continue
        m = re.match(r"^(#{1,6})\s+(.*)$", l)
        if m:
            out.append(("h", (len(m.group(1)), m.group(2).strip()))); i += 1; continue
        if l.startswith("```"):
            lang = l[3:].strip(); i += 1; buf = []
            while i < n and not lines[i].startswith("```"):
                buf.append(lines[i]); i += 1
            i += 1
            out.append(("code", (lang, "\n".join(buf)))); continue
        if l.startswith("    ") and (not out or out[-1][0] != "list"):
            buf = []
            while i < n and (lines[i].startswith("    ") or not lines[i].strip()):
                buf.append(lines[i][4:]); i += 1
            while buf and not buf[-1].strip(): buf.pop()
            out.append(("code", ("", "\n".join(buf)))); continue
        if l.lstrip().startswith("|") and i + 1 < n and re.match(r"^\s*\|?\s*:?-{3,}", lines[i + 1]):
            head = split_row(l); i += 2; rows = []
            while i < n and lines[i].lstrip().startswith("|"):
                rows.append(split_row(lines[i])); i += 1
            out.append(("table", (head, rows))); continue
        if l.startswith(">"):
            buf = []
            while i < n and lines[i].startswith(">"):
                buf.append(lines[i][1:].strip()); i += 1
            out.append(("quote", " ".join(buf))); continue
        m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", l)
        if m:
            # An item keeps its continuation lines (dedented to the item's
            # text), blank lines and fenced blocks too, as GitHub does.
            ordered = m.group(2)[0].isdigit(); items = []; off = 2
            while i < n:
                m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", lines[i])
                if m and len(m.group(1)) < 2:
                    items.append([m.group(3)]); off = m.start(3); i += 1; continue
                if lines[i].strip() and (lines[i].startswith("  ") or lines[i].startswith("\t")):
                    l = lines[i].replace("\t", "    ")
                    items[-1].append(l[min(off, len(l) - len(l.lstrip())):]); i += 1; continue
                if not lines[i].strip():
                    j = i
                    while j < n and not lines[j].strip(): j += 1
                    nm = j < n and re.match(r"^(\s*)([-*]|\d+\.)\s+", lines[j])
                    if nm and len(nm.group(1)) < 2:
                        i = j; continue
                    if j < n and lines[j].startswith("  "):
                        items[-1].append(""); i += 1; continue
                break
            out.append(("list", (ordered, ["\n".join(x).strip("\n") for x in items]))); continue
        buf = []
        while i < n and lines[i].strip() and not re.match(r"^(#{1,6}\s|```|\s*\|)", lines[i]) \
                and not re.match(r"^([-*]|\d+\.)\s+", lines[i]):
            buf.append(lines[i].strip()); i += 1
        out.append(("p", " ".join(buf)))
    return out

def sections(md):
    """Split a file at its headings: list of (level, title, body_md)."""
    res, cur, buf, fence = [], (0, ""), [], False
    for l in md.split("\n"):
        if l.startswith("```"): fence = not fence
        m = None if fence else re.match(r"^(#{1,6})\s+(.*)$", l)
        if m:
            res.append((cur[0], cur[1], "\n".join(buf))); cur = (len(m.group(1)), m.group(2).strip()); buf = []
        else:
            buf.append(l)
    res.append((cur[0], cur[1], "\n".join(buf)))
    return res

def get(md, title, sub=True, skip=()):
    """Body of the heading `title`, with its subsections when sub (not those in skip)."""
    secs = sections(md)
    for k, (lv, t, body) in enumerate(secs):
        if t == title:
            parts = [body]
            if sub:
                cut = None
                for lv2, t2, b2 in secs[k + 1:]:
                    if lv2 <= lv: break
                    if cut is not None and lv2 > cut: continue
                    cut = lv2 if t2 in skip else None
                    if cut is not None: continue
                    parts.append("#" * lv2 + " " + t2 + "\n" + b2)
            return "\n".join(parts)
    return None

def has(md, title):
    return any(t == title for _, t, _ in sections(md))

# ---------------------------------------------------------------- icons

ICONS = {
 "hex": '<path d="M12 2.8 20 7.4v9.2l-8 4.6-8-4.6V7.4z"/><path d="M12 8.2 15.3 10v4L12 15.8 8.7 14v-4z"/>',
 "search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
 "down": '<path d="m6 9 6 6 6-6"/>',
 "rocket": '<path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/>',
 "sliders": '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
 "server": '<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/>',
 "book": '<path d="M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20"/>',
 "help": '<circle cx="12" cy="12" r="10"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"/>',
 "copy": '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
 "check": '<path d="M20 6 9 17l-5-5"/>',
 "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
 "edit": '<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
 "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>',
 "x": '<path d="M18 6 6 18M6 6l12 12"/>',
 "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5M12 15V3"/>',
 "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2m-7.07-17.07 1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>',
 "moon": '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
}
# The BeeIRCd logo as a symbol (same as the home page), so its wordmark follows the light / dark switch
LOGO = '<symbol id="hd-logo" viewBox="0 0 690 200"><polygon points="100.0,18.0 171.0,59.0 171.0,141.0 100.0,182.0 29.0,141.0 29.0,59.0" fill="#FFC72C" stroke="#FFC72C" stroke-width="18" stroke-linejoin="round"/><g fill="none" stroke="#111110" stroke-width="5.5" stroke-linecap="round"><path d="M95 64 Q87.0 50 78 46"/><path d="M105 64 Q113.0 50 122 46"/></g><circle cx="78" cy="46" r="5" fill="#111110"/><circle cx="122" cy="46" r="5" fill="#111110"/><g fill="none" stroke="#111110" stroke-width="7"><ellipse cx="66" cy="86" rx="27" ry="15" transform="rotate(-22 66 86)"/><ellipse cx="134" cy="86" rx="27" ry="15" transform="rotate(22 134 86)"/></g><clipPath id="a1FFC72C"><ellipse cx="100" cy="118" rx="23" ry="32"/></clipPath><polygon points="94,146 106,146 100,158" fill="#111110" stroke="#111110" stroke-width="3" stroke-linejoin="round"/><ellipse cx="100" cy="118" rx="23" ry="32" fill="#111110" stroke="#FFC72C" stroke-width="5" paint-order="stroke"/><g clip-path="url(#a1FFC72C)" fill="#FFC72C"><rect x="70" y="108" width="60" height="7"/><rect x="70" y="125" width="60" height="7"/></g><circle cx="100" cy="74" r="14" fill="#111110" stroke="#FFC72C" stroke-width="5" paint-order="stroke"/><path class="lg-w" d="M256.336 137.624V122.856H273.08Q277.344 122.856 279.424 120.672Q281.504 118.488 281.504 114.328Q281.504 110.168 279.424 108.036Q277.344 105.904 273.08 105.904H256.336V94.464H272.456Q280.464 94.464 286.808 96.388Q293.152 98.31200000000001 296.79200000000003 102.68Q300.432 107.048 300.432 114.328V115.784Q300.432 122.648 297.20799999999997 127.536Q293.984 132.424 287.744 135.024Q281.504 137.624 272.456 137.624ZM239.696 137.624V60.456H258.416V137.624ZM256.336 102.992V91.55199999999999H270.272Q274.536 91.55199999999999 276.46000000000004 89.42Q278.384 87.28800000000001 278.384 83.44Q278.384 79.488 276.46000000000004 77.356Q274.536 75.224 270.272 75.224H256.336V60.456H269.44Q282.752 60.456 290.03200000000004 66.02000000000001Q297.312 71.584 297.312 81.88V83.44Q297.312 90.616 293.62 94.932Q289.928 99.248 283.63599999999997 101.12Q277.344 102.992 269.44 102.992ZM335.064 139.08Q327.784 139.08 322.168 136.584Q316.552 134.088 312.704 129.824Q308.856 125.56 306.828 120.256Q304.8 114.952 304.8 109.336V107.256Q304.8 101.432 306.828 96.076Q308.856 90.72 312.65200000000004 86.56Q316.44800000000004 82.4 321.96000000000004 79.956Q327.472 77.512 334.44 77.512Q343.696 77.512 350.144 81.672Q356.592 85.832 360.024 92.644Q363.456 99.456 363.456 107.464V113.49600000000001H312.704V103.304H352.536L345.98400000000004 107.88Q345.98400000000004 102.992 344.684 99.612Q343.384 96.232 340.836 94.464Q338.288 92.696 334.44 92.696Q330.696 92.696 327.94000000000005 94.412Q325.184 96.128 323.728 99.612Q322.272 103.096 322.272 108.4Q322.272 113.184 323.624 116.668Q324.976 120.152 327.784 122.024Q330.592 123.896 335.064 123.896Q339.016 123.896 341.564 122.54400000000001Q344.112 121.19200000000001 345.152 118.904H362.416Q361.168 124.728 357.476 129.304Q353.784 133.88 348.116 136.48000000000002Q342.448 139.08 335.064 139.08ZM397.25600000000003 139.08Q389.976 139.08 384.36 136.584Q378.744 134.088 374.896 129.824Q371.048 125.56 369.02 120.256Q366.992 114.952 366.992 109.336V107.256Q366.992 101.432 369.02 96.076Q371.048 90.72 374.84400000000005 86.56Q378.64000000000004 82.4 384.15200000000004 79.956Q389.664 77.512 396.632 77.512Q405.88800000000003 77.512 412.336 81.672Q418.784 85.832 422.216 92.644Q425.648 99.456 425.648 107.464V113.49600000000001H374.896V103.304H414.728L408.17600000000004 107.88Q408.17600000000004 102.992 406.87600000000003 99.612Q405.576 96.232 403.028 94.464Q400.48 92.696 396.632 92.696Q392.88800000000003 92.696 390.13200000000006 94.412Q387.37600000000003 96.128 385.92 99.612Q384.464 103.096 384.464 108.4Q384.464 113.184 385.81600000000003 116.668Q387.168 120.152 389.976 122.024Q392.784 123.896 397.25600000000003 123.896Q401.208 123.896 403.75600000000003 122.54400000000001Q406.30400000000003 121.19200000000001 407.344 118.904H424.608Q423.36 124.728 419.668 129.304Q415.976 133.88 410.308 136.48000000000002Q404.64 139.08 397.25600000000003 139.08Z"/><path class="lg-h" d="M433.552 137.0V61.08H452.896V137.0ZM465.37600000000003 137.0V60.456H484.72V137.0ZM511.136 137.0 489.81600000000003 104.75999999999999H510.824L533.392 137.0ZM479.832 113.70400000000001V98.832H498.032Q501.464 98.832 503.96000000000004 97.47999999999999Q506.456 96.128 507.86 93.632Q509.264 91.136 509.264 87.80799999999999Q509.264 84.376 507.86 81.88Q506.456 79.384 503.96000000000004 78.03200000000001Q501.464 76.68 498.032 76.68H479.832V60.456H496.88800000000003Q506.76800000000003 60.456 513.944 63.42Q521.12 66.384 524.9680000000001 72.156Q528.816 77.928 528.816 86.456V88.12Q528.816 96.648 524.9159999999999 102.316Q521.016 107.98400000000001 513.892 110.84400000000001Q506.76800000000003 113.70400000000001 496.88800000000003 113.70400000000001ZM574.68 139.08Q564.384 139.08 557.0 135.49200000000002Q549.616 131.904 544.832 126.02799999999999Q540.048 120.152 537.76 113.28800000000001Q535.472 106.424 535.472 99.976V97.688Q535.472 90.512 537.8119999999999 83.596Q540.1519999999999 76.68 544.9879999999999 71.06400000000001Q549.824 65.44800000000001 557.104 62.120000000000005Q564.384 58.792 574.16 58.792Q584.56 58.792 592.6199999999999 62.692Q600.68 66.592 605.568 73.612Q610.456 80.632 611.288 89.888H591.944Q591.216 85.936 588.8240000000001 83.024Q586.432 80.112 582.688 78.5Q578.944 76.888 574.16 76.888Q569.688 76.888 566.0999999999999 78.44800000000001Q562.512 80.00800000000001 560.068 82.86800000000001Q557.624 85.72800000000001 556.3240000000001 89.784Q555.024 93.84 555.024 98.936Q555.024 104.03200000000001 556.3240000000001 108.08800000000001Q557.624 112.144 560.172 115.05600000000001Q562.72 117.968 566.36 119.476Q570.0 120.98400000000001 574.68 120.98400000000001Q581.96 120.98400000000001 587.004 117.44800000000001Q592.048 113.912 593.088 107.98400000000001H612.432Q611.496 116.512 606.712 123.584Q601.928 130.656 593.816 134.868Q585.704 139.08 574.68 139.08ZM642.28 138.872Q636.248 138.872 631.308 136.688Q626.3679999999999 134.504 622.78 130.60399999999998Q619.192 126.70400000000001 617.268 121.4Q615.3439999999999 116.096 615.3439999999999 109.856V107.36Q615.3439999999999 101.12 617.164 95.76400000000001Q618.984 90.408 622.4159999999999 86.404Q625.848 82.4 630.736 80.164Q635.624 77.928 641.656 77.928Q648.624 77.928 653.5640000000001 80.996Q658.504 84.064 661.156 89.888Q663.808 95.712 664.016 104.03200000000001L659.648 100.80799999999999V61.08H678.576V137.0H663.6V113.70400000000001H665.68Q665.472 121.4 662.56 127.068Q659.648 132.736 654.5 135.804Q649.352 138.872 642.28 138.872ZM647.376 123.272Q650.808 123.272 653.668 121.712Q656.528 120.152 658.296 117.136Q660.064 114.12 660.064 109.856V106.32Q660.064 102.16 658.2439999999999 99.352Q656.424 96.54400000000001 653.564 95.036Q650.704 93.52799999999999 647.376 93.52799999999999Q643.632 93.52799999999999 640.6679999999999 95.452Q637.704 97.376 635.9879999999999 100.756Q634.2719999999999 104.136 634.2719999999999 108.608Q634.2719999999999 113.08 635.9879999999999 116.356Q637.704 119.632 640.6679999999999 121.452Q643.632 123.272 647.376 123.272Z"/></symbol>'
def sprite():
    return '<svg width="0" height="0" style="position:absolute" aria-hidden="true">' + "".join(
        '<symbol id="i-%s" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">%s</symbol>' % (k, v)
        for k, v in ICONS.items()) + LOGO + "</svg>"
def ic(name):
    return '<svg aria-hidden="true"><use href="#i-%s"/></svg>' % name

# ---------------------------------------------------------------- the build

class Build:
    def __init__(self, ver, files, gosrc, help_json, base, edit_ref, older=None, docs_dir="docs"):
        self.docs_dir = docs_dir
        self.ver, self.f, self.go, self.base = ver, files, gosrc, base
        self.help = json.load(open(help_json, encoding="utf-8")) if help_json and os.path.exists(help_json) else {}
        self.edit_ref = edit_ref          # ("edit","main") or ("blob","v1.0.0")
        self.older = older                # the previous version's docs, for "New in"
        self.old_code_keys = set()        # every toml name the previous version's code knew
        self.pages = []                   # dicts, in sidebar order
        self.anchor = {}                  # (file, gh-slug) -> url
        self.cur_file = None
        self.titles = {}

    # -- links
    def url(self, slug, frag=""):
        return self.base + (slug + "/" if slug else "") + (("#" + frag) if frag else "")

    def link(self, u):
        if u.startswith("@"):
            slug, _, frag = u[1:].partition("#")
            return self.url(slug.rstrip("/"), frag)
        if re.match(r"^(https?:|mailto:)", u):
            return u
        f, _, frag = u.partition("#")
        f = os.path.basename(f) or self.cur_file
        if f in ("ADMIN.md", "INSTALL.md", "FEATURES.md"):
            hit = self.anchor.get((f, frag)) or self.anchor.get((f, ""))
            if hit: return hit
        whole = {"ADMIN.md": "run/command", "INSTALL.md": "start/install", "FEATURES.md": ""}
        if f in whole and not frag:
            return self.url(whole[f])
        if u.startswith("#"):
            return "#" + frag
        ref = self.edit_ref[1]
        here = self.docs_dir
        path = posixpath.normpath(posixpath.join(here, u))
        return "%s/blob/%s/%s" % (GH, ref, path)

    # -- markdown -> html, collecting the TOC
    def render(self, md, toc, shift=0, file=None):
        if file: self.cur_file = file
        L = lambda s: inline(s, self.link)
        out = []
        for kind, d in blocks(md):
            if kind == "h":
                lv, t = d
                lv = max(2, lv - shift)
                hid = gh_slug(t)
                tag = "h2" if lv <= 2 else "h3" if lv == 3 else "h4"
                out.append('<%s id="%s">%s</%s>' % (tag, hid, L(t), tag))
                if tag in ("h2", "h3"): toc.append((1 if tag == "h2" else 2, hid, L(t)))
            elif kind == "p":
                m = re.match(r"^\*\*([^*]+?)\.\*\*\s+(.*)$", d)
                if m and len(m.group(1)) < 60:
                    hid = gh_slug(m.group(1))
                    out.append('<h3 id="%s">%s</h3>' % (hid, L(m.group(1))))
                    toc.append((2, hid, L(m.group(1))))
                    out.append("<p>%s</p>" % L(m.group(2)))
                else:
                    out.append("<p>%s</p>" % L(d))
            elif kind == "code":
                lang, code = d
                out.append(codeblock(code, lang))
            elif kind == "table":
                head, rows = d
                out.append('<div class="tw"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (
                    "".join("<th>%s</th>" % L(h) for h in head),
                    "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % L(c) for c in r) for r in rows)))
            elif kind == "list":
                ordered, items = d
                t = "ol" if ordered else "ul"
                out.append("<%s>%s</%s>" % (t, "".join("<li>%s</li>" % self.list_item(x) for x in items), t))
            elif kind == "quote":
                q = re.sub(r"^\[!(NOTE|TIP|WARNING)\]\s*", "", d)
                out.append(note(L(q)))
        return "\n".join(out)

    def list_item(self, x):
        """One list item: inline text, or paragraphs and code blocks when the
        item has a blank line or a fenced block in it."""
        L = lambda s: inline(s, self.link)
        if "\n\n" not in x and "```" not in x:
            return L(" ".join(l.strip() for l in x.split("\n")))
        parts = []
        for kind, d in blocks(x):
            if kind == "code": parts.append(codeblock(d[1], d[0]))
            elif kind == "p": parts.append("<p>%s</p>" % L(d))
            else: parts.append(self.render(md_of([(kind, d)]), []))
        return "".join(parts)

    # -- pages
    def add(self, group, slug, title, body, lead="", toc=None, src=None, label=None, new=False, crumb=None):
        self.pages.append(dict(group=group, slug=slug, title=title, label=label or title, body=body,
                               lead=lead, toc=toc or [], src=src, new=new, crumb=crumb or group))

    def md_page(self, group, slug, title, file, heads, lead=None, label=None, shift=1, extra="", skip=()):
        """A page made of whole sections of one file. heads: titles, in order."""
        md = self.f[file]
        chunks = []
        for h in heads:
            if not has(md, h): continue
            body = get(md, h, skip=skip)
            lvl = next(lv for lv, t, _ in sections(md) if t == h)
            chunks.append((lvl, h, body))
        if not chunks: return
        toc, html_ = [], []
        first = True
        for lvl, h, body in chunks:
            if len(chunks) == 1:
                # the page's own heading is the h1; its first paragraph is the lead
                bl = blocks(body)
                if lead is None and bl and bl[0][0] == "p":
                    lead = bl[0][1]; bl = bl[1:]
                # subsections one level under the page heading become h2
                bl = [("h", (d[0] - (lvl - 1), d[1])) if k == "h" else (k, d) for k, d in bl]
                html_.append(self.render(md_of(bl), toc, file=file))
            else:
                bl = blocks(body)
                bl = [("h", (d[0] - (lvl - 2), d[1])) if k == "h" else (k, d) for k, d in bl]
                html_.append(self.render("## " + h + "\n\n" + md_of(bl), toc, file=file))
        self.add(group, slug, title, "\n".join(html_) + extra, lead=self.render_inline(lead or ""), toc=toc,
                 src=file, label=label)
        for lvl, h, _ in chunks:
            self.anchor[(file, gh_slug(h))] = self.url(slug, "" if len(chunks) == 1 else gh_slug(h))
            for lv2, t2, _ in self.subsecs(md, h):
                self.anchor[(file, gh_slug(t2))] = self.url(slug, gh_slug(t2))

    def subsecs(self, md, h):
        secs = sections(md)
        for k, (lv, t, _) in enumerate(secs):
            if t == h:
                for s in secs[k + 1:]:
                    if s[0] <= lv: return
                    yield s
                return
        return

    def render_inline(self, s):
        return inline(s, self.link)

    # -- config pages
    def config(self):
        md = self.f["ADMIN.md"]
        old = self.older["ADMIN.md"] if self.older else None
        conf = get(md, "beeircd.conf", sub=False)
        secs = [t for lv, t, _ in sections(md) if lv == 3 and re.match(r"^`?\[\[?[a-z]+\]\]?`?$", t)
                and t in self.conf_titles(md)]
        intro_toc = []
        changing = get(md, "Changing settings")
        body = self.render(conf, intro_toc, file="ADMIN.md")
        rows = "".join('<li><a href="%s"><code>%s</code></a></li>' % (self.url("config/" + cslug(t)), esc(t.strip("`"))) for t in secs)
        body += '<h2 id="sections">The sections</h2><ul class="cols3">%s</ul>' % rows
        intro_toc.append((1, "sections", "The sections"))
        if changing:
            body += self.render("## Changing settings\n" + changing, intro_toc, file="ADMIN.md")
        self.add("Configure", "config", "How beeircd.conf works", body,
                 lead="One file holds every setting: <code>/etc/beeircd/beeircd.conf</code>. Each section below has its own page with the settings, their defaults and an example.",
                 toc=intro_toc, src="ADMIN.md")
        self.anchor[("ADMIN.md", "beeircdconf")] = self.url("config")
        self.anchor[("ADMIN.md", "changing-settings")] = self.url("config", "changing-settings")
        # a plain ### heading among the sections (like "Phone notifications"
        # after [server]) belongs to the section page before it
        extra, cur, on = {}, None, False
        for lv, t, _ in sections(md):
            if lv == 2: on = (t == "beeircd.conf"); cur = None
            elif lv == 3 and on:
                if t in secs: cur = t
                elif cur: extra.setdefault(cur, []).append(t)
        for t in secs:
            body = get(md, t) or ""
            for t2 in extra.get(t, []):
                body += "\n\n## %s\n%s" % (t2, get(md, t2) or "")
            self.config_page(t, body, old)

    def conf_titles(self, md):
        res, on = [], False
        for lv, t, _ in sections(md):
            if lv == 2: on = (t == "beeircd.conf")
            elif lv == 3 and on: res.append(t)
        return res

    def config_page(self, title, body, old):
        name = title.strip("`")
        slug = "config/" + cslug(title)
        oldbody = get(old, title) if old else None
        # new = missing from the old docs AND from the old code (a setting
        # documented late is not new)
        sec_new = old is not None and oldbody is None and cslug(title).split("-")[0] not in self.old_code_keys
        oldkeys = set()
        if oldbody:
            for k, (kind, d) in enumerate(blocks(oldbody)):
                if kind == "table":
                    for r in d[1]: oldkeys |= set(re.findall(r"`([a-z0-9_]+)`", r[0]))
        bl = blocks(body)
        lead = ""
        if bl and bl[0][0] == "p":
            lead = bl[0][1]; bl = bl[1:]
        toc = [(1, "the-file", "The file")]
        html_, tables, first_table = [], 0, True
        conf_lines = []
        pending = []
        for kind, d in bl:
            if kind == "table" and d[0] and d[0][0] == "Setting":
                head, rows = d
                block_name = {"[map]": "[[map.place]]"}.get(name, name)
                if not first_table and name == "[link]":
                    block_name = "[[link.server]]"
                sub = "settings" if first_table else gh_slug(block_name) or "more"
                tid = "settings" if first_table else "link-server"
                ttitle = "Settings" if first_table else "<code>%s</code> blocks" % esc(block_name)
                toc.append((1, tid, re.sub(r"<[^>]+>", "", ttitle) if first_table else "<code>%s</code>" % esc(block_name)))
                trs = []
                conf_lines.append(("sec", block_name))
                for r in rows:
                    keys = re.findall(r"`([a-z0-9_]+)`", r[0]) or [r[0]]
                    has_def = len(head) >= 3 and head[1] == "Default"
                    default = r[1] if has_def else ""
                    meaning = r[2] if has_def else (r[1] if len(r) > 1 else "")
                    restart = bool(re.search(r"\(restart\)", meaning))
                    meaning = re.sub(r"\s*\(restart\)", "", meaning).strip()
                    meaning = re.sub(r"^\s*\.\s*", "", meaning)
                    if meaning.startswith(". "): meaning = meaning[2:]
                    is_new = old is not None and not sec_new and not any(k in oldkeys or k in self.old_code_keys for k in keys)
                    pid = ("ls-" if tid == "link-server" else "") + keys[0]
                    tags = []
                    if restart: tags.append('<span class="tag re">Restart</span>')
                    if is_new: tags.append('<a class="tag nw" href="%s">New in %s</a>' % (self.url("help/changelog"), self.ver))
                    extra_ids = "".join('<span id="%s%s" class="aid"></span>' % ("ls-" if tid == "link-server" else "", k) for k in keys[1:])
                    keycell = " ".join("<code>%s</code>" % esc(k) for k in keys) if keys != [r[0]] else self.render_inline(r[0])
                    dflt = self.render_inline(default) if default not in ("–", "-", "") else '<span class="none">none</span>'
                    trs.append('<tr id="%s"><td class="key">%s%s</td>%s<td>%s%s</td></tr>' % (
                        pid, extra_ids, keycell, ('<td class="def">%s</td>' % dflt) if has_def else "",
                        self.render_inline(meaning) or '<span class="none">See the default.</span>',
                        ('<div class="tags">%s</div>' % "".join(tags)) if tags else ""))
                    toc.append((2, pid, "<code>%s</code>" % esc(keys[0])))
                    parts = [x.strip() for x in re.split(r",\s+(?=`|–|-)", default)] if len(keys) > 1 else []
                    dks = [parts[i] if len(parts) == len(keys) else default for i in range(len(keys))]
                    # a pair is set only when every part is a plain default
                    loose = not all(example_value(x, meaning)[1] for x in dks)
                    for k, d_k in zip(keys, dks):
                        conf_lines.append(("kv", k, pid, d_k, meaning, loose))
                head_html = '<th class="c1">Setting</th>' + ('<th class="c2">Default</th>' if len(head) >= 3 else "") + "<th>What it does</th>"
                html_.append(('<h2 id="%s">%s</h2>' % (tid, ttitle)) +
                             '<div class="tw"><table class="set"><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (head_html, "".join(trs)))
                first_table = False
            else:
                part = []
                html_.append(self.render(md_of([(kind, d)]), part, file="ADMIN.md"))
                toc.extend(part)
        intro = "".join(html_[:0])
        file_html = conf_block(conf_lines, name)
        body_html = ('<h2 id="the-file" class="vh">The file</h2>' + file_html +
                     '<p class="hint">Click a setting to jump to it. A setting you leave out keeps its default; lines starting with <code>#</code> are examples to fill in.</p>' +
                     "\n".join(html_))
        label = "<code>%s</code>" % esc(name)
        self.add("Configure", slug, name, body_html, lead=self.render_inline(lead), toc=toc, src="ADMIN.md",
                 label=label, new=sec_new)
        self.anchor[("ADMIN.md", gh_slug(title))] = self.url(slug)

    # -- reference pages from help.json
    def service(self, svc, slug, intro_md=None, intro_file="ADMIN.md", intro_head=None):
        h = self.help.get(svc)
        if not h or not h.get("commands"): return
        toc, out = [], []
        lead = h["index"][0] if h.get("index") else ""
        lead = re.sub(r"\s*Commands:$", ".", lead).replace("..", ".")
        if intro_md:
            out.append(self.render(intro_md, toc, shift=0, file=intro_file))
        groups = []
        for c, desc, g in h["commands"]:
            if not groups or groups[-1][0] != g: groups.append((g, []))
            groups[-1][1].append((c, desc))
        short = svc[:-4].lower() if svc.endswith("Serv") else svc.lower()
        alias = {"NickServ": "/ns", "ChanServ": "/cs", "MemoServ": "/ms", "HostServ": "/hs", "BotServ": "/bs",
                 "OperServ": "/os", "AdminServ": "/as"}.get(svc, "/msg " + svc)
        out.append('<h2 id="commands">Commands</h2>')
        toc.append((1, "commands", "Commands"))
        out.append('<p>Type <code>%s help &lt;command&gt;</code> on IRC for the same text. Opers see more commands than other people.</p>' % alias)
        rows = []
        for g, cmds in groups:
            gname = re.sub(r"^(All commands of \w+|Commands)$", "", g).strip()
            if gname and len(groups) > 1:
                rows.append('<tr class="grp"><td colspan="2">%s</td></tr>' % esc(gname))
            for c, desc in cmds:
                rows.append('<tr><td class="key"><a href="#%s"><code>%s</code></a></td><td>%s</td></tr>' % (c.lower(), c, esc(desc)))
        out.append('<div class="tw"><table class="cmds"><tbody>%s</tbody></table></div>' % "".join(rows))
        for c, desc in [x for g in groups for x in g[1]]:
            lines = h["help"].get(c) or []
            toc.append((2, c.lower(), "<code>%s</code>" % c))
            out.append('<h3 id="%s" class="cmd"><code>%s</code></h3>' % (c.lower(), c))
            out.append(help_text(lines))
        self.add("Reference", slug, svc, "\n".join(out), lead=esc(lead), toc=toc, src=None)

    def irc_commands(self):
        topics = go_map(self.go, "helpTopics")
        if not topics: return
        toc, out = [], []
        user, oper = [], []
        for k in sorted(topics):
            if k in ("CHMODES", "UMODES") or not isinstance(topics[k], list): continue
            v = topics[k]
            (oper if re.search(r"\(opers", " ".join(v)) else user).append((k, v))
        for title, hid, lst in (("Everyone", "everyone", user), ("Opers", "opers", oper)):
            out.append('<h2 id="%s">%s</h2>' % (hid, title)); toc.append((1, hid, title))
            rows = []
            for k, v in lst:
                rows.append('<tr id="%s"><td class="key"><code>%s</code></td><td><code class="syn">%s</code><div>%s</div></td></tr>' % (
                    k.lower(), k, esc(v[0]), " ".join(esc(x) for x in v[1:])))
            out.append('<div class="tw"><table class="cmds"><tbody>%s</tbody></table></div>' % "".join(rows))
        self.add("Reference", "ref/irc-commands", "IRC commands", "\n".join(out),
                 lead="Every command the server itself answers, from <code>/help</code>. The services have their own pages.",
                 toc=toc, label="IRC commands")

    def modes(self):
        ch, um = go_list(self.go, "chmodesHelp"), go_list(self.go, "umodesHelp")
        if not ch and not um: return
        toc, out = [], []
        if ch:
            out.append('<h2 id="channel-modes">Channel modes</h2>'); toc.append((1, "channel-modes", "Channel modes"))
            out.append("<p>From <code>/help chmodes</code>. With <code>prefixes = \"@+\"</code> (the default) there is no owner, admin or halfop.</p>")
            out.append(help_text(ch[1:]))
        if um:
            out.append('<h2 id="user-modes">User modes</h2>'); toc.append((1, "user-modes", "User modes"))
            out.append("<p>From <code>/help umodes</code>.</p>")
            out.append(help_text(um[1:]))
        self.add("Reference", "ref/modes", "Channel and user modes", "\n".join(out),
                 lead="The letters for <code>/mode</code>, as the server explains them.", toc=toc)

    def faq(self):
        md = open(os.path.join(HERE, "faq.md"), encoding="utf-8").read()
        toc, out = [], []
        cur = None
        for lv, t, body in sections(md):
            if lv == 2:
                hid = gh_slug(t); out.append('<h2 id="%s">%s</h2>' % (hid, esc(t))); toc.append((1, hid, esc(t)))
            elif lv == 3:
                m = re.match(r"^(.*?)\s*\{([\d.]+)\}$", t)
                if m:
                    if vkey(self.ver) < vkey(m.group(2)): continue
                    t = m.group(1)
                hid = gh_slug(t)
                out.append('<details id="%s"><summary>%s</summary>%s</details>' % (hid, esc(t), self.render(body, [], file="faq")))
        self.add("Help", "help/faq", "Questions and answers", "\n".join(out),
                 lead="Short answers, each with a link to the page that has the rest.", toc=toc)

    def changelog(self):
        rels = []
        for p in glob.glob(os.path.join(HERE, "data", "rel-*.json")):
            r = json.load(open(p, encoding="utf-8"))
            if vkey(r["tagName"][1:].split("-")[0]) > vkey(self.ver + ".99"): continue
            rels.append(r)
        rels.sort(key=lambda r: r["publishedAt"], reverse=True)
        toc, out = [], []
        for r in rels:
            tag = r["tagName"]; hid = tag.replace(".", "-")
            kind = "Test version" if r.get("isPrerelease") else "Release"
            toc.append((1, hid, esc(tag)))
            items = [l.lstrip("·•-* ").strip() for l in r["body"].split("\n") if l.strip()]
            out.append('<section class="rel" id="%s"><h2><code>%s</code></h2><p class="when">%s, %s</p><ul>%s</ul>'
                       '<p class="dl"><a href="%s/releases/tag/%s">Downloads and notes on GitHub</a></p></section>' % (
                hid, esc(tag), kind, r["publishedAt"][:10],
                "".join("<li>%s</li>" % self.render_inline(i) for i in items), GH, tag))
        self.add("Help", "help/changelog", "Change log", "\n".join(out),
                 lead="What each version brought, newest first. Test versions (rc) come before each release.", toc=toc)

    # -- assemble
    def build(self):
        I, A, F = "INSTALL.md", "ADMIN.md", "FEATURES.md"
        why = ""
        self.md_page("Get started", "", "BeeIRCd docs", F, [h1(self.f[F])], label="What BeeIRCd is",
                     lead="BeeIRCd is one program that runs an IRC server and its services. This is everything it does today, and what is planned.")
        # The landing page is the features list plus where to go next.
        self.pages[-1]["title"] = "What BeeIRCd is"
        self.pages[-1]["body"] = start_cards(self) + self.pages[-1]["body"]
        self.md_page("Get started", "start/install", "Install", I, ["What you need", "Install"], skip=("First steps on IRC",),
                     lead="One command and nine questions. The installer writes the files, starts the service and tells you what to do next.")
        self.md_page("Get started", "start/first-steps", "First steps on IRC", I, ["Check it works", "First steps on IRC"],
                     lead="Your server runs. Make sure people can reach it, then sign in as the admin.")
        self.md_page("Get started", "start/firewall-certs", "Firewall and certificates", I, ["Firewall", "Certificates"],
                     lead="Open the ports people use, and give the server a certificate their clients trust.")
        self.md_page("Get started", "start/proxy", "Behind a proxy or tunnel", I, ["Behind a proxy or a tunnel"])
        self.md_page("Get started", "start/websocket", "WebSocket for web clients", I, ["WebSocket for web clients"])
        self.md_page("Get started", "start/docker", "Docker", I, ["Docker"])
        self.md_page("Get started", "start/without-systemd", "Without systemd", I, ["Without systemd"])
        self.md_page("Get started", "start/moving", "Moving from Anope or UnrealIRCd", A, ["Moving from Anope"])
        self.md_page("Get started", "start/uninstall", "Uninstall", I, ["Uninstall"])
        self.config()
        self.md_page("Run it", "run/command", "The beeircd command", A, ["The `beeircd` command"])
        self.md_page("Run it", "run/changing-settings", "Changing settings", A, ["Changing settings"])
        self.md_page("Run it", "run/updates", "Updates", A, ["Updates"])
        self.md_page("Run it", "run/backups", "Backups", A, ["Backups"])
        self.md_page("Run it", "run/hive-panel", "Hive Panel", A, ["Hive Panel (web admin)"])
        self.md_page("Run it", "run/linking", "Linking servers", A, ["Linking servers"])
        self.md_page("Run it", "run/spam-filter", "Spam filter", A, ["Spam filter"])
        self.md_page("Run it", "run/channel-bans", "Channel bans and extbans", A, ["Channel bans and extbans"])
        self.md_page("Run it", "run/beeroom", "BeeRoom web chat", I, ["BeeRoom (web chat)"])
        self.md_page("Run it", "run/security", "Security notes", A, ["Security notes"])
        for svc in ("NickServ", "ChanServ", "MemoServ", "HostServ"):
            self.service(svc, "ref/" + svc.lower())
        self.service("BotServ", "ref/botserv", get(self.f[A], "Channel bots (BotServ)"))
        self.service("OperServ", "ref/operserv")
        self.service("AdminServ", "ref/adminserv", get(self.f[A], "AdminServ", sub=False))
        self.md_page("Reference", "ref/opers", "Oper flags and classes", A, ["Opers", "Admin roles"])
        self.irc_commands()
        self.modes()
        self.md_page("Reference", "ref/ircv3", "IRCv3 support", F, ["IRCv3"])
        self.faq()
        self.changelog()
        # anchors for the services pages
        for p in self.pages:
            if p["group"] == "Reference" and p["slug"].startswith("ref/") and p["slug"][4:] in ("botserv", "adminserv"):
                self.anchor[("ADMIN.md", "channel-bots-botserv" if "bot" in p["slug"] else "adminserv")] = self.url(p["slug"])
        # services pages were added after md_page anchors were made; re-render anchors don't matter
        # (renders above already ran). Second pass: re-render pages whose links hit later anchors.
        return self.pages

def h1(md):
    return next(t for lv, t, _ in sections(md) if lv == 1)

def cslug(title):
    return title.strip("`[]").replace(".", "-")

def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))

def md_of(bl):
    """Turn parsed blocks back into Markdown (for render())."""
    out = []
    for kind, d in bl:
        if kind == "p": out.append(d)
        elif kind == "h": out.append("#" * d[0] + " " + d[1])
        elif kind == "code": out.append("```" + d[0] + "\n" + d[1] + "\n```")
        elif kind == "table":
            out.append("| " + " | ".join(d[0]) + " |\n|" + "---|" * len(d[0]) + "\n" +
                       "\n".join("| " + " | ".join(c.replace("|", "\\|") for c in r) + " |" for r in d[1]))
        elif kind == "list":
            out.append("\n".join(("1. " if d[0] else "- ") + x.replace("\n", "\n  ") for x in d[1]))
        elif kind == "quote": out.append("> " + d)
    return "\n\n".join(out)

def note(inner):
    return '<div class="note">%s<div>%s</div></div>' % (ic("info"), inner)

def codeblock(code, lang=""):
    label = {"sh": "shell", "toml": "beeircd.conf", "yaml": "compose.yaml"}.get(lang, lang or "")
    return ('<div class="code"><div class="bar"><span>%s</span><button class="copy" type="button">%s<span>Copy</span></button></div>'
            '<pre><code>%s</code></pre></div>') % (esc(label), ic("copy"), hl(code, lang))

def hl(code, lang):
    """Light highlighting: comments dim, strings green, TOML sections honey."""
    out = []
    for line in code.split("\n"):
        e = esc(line)
        if lang in ("sh", "toml", "") and re.match(r"^\s*#", line):
            out.append('<span class="c">%s</span>' % e); continue
        if lang == "toml" and re.match(r"^\s*\[", line):
            out.append('<span class="sec">%s</span>' % e); continue
        m = re.search(r"\s#\s", e) if lang in ("sh", "toml") else None
        if m:
            e = e[:m.start()] + '<span class="c">' + e[m.start():] + "</span>"
        out.append(e)
    return "\n".join(out)

def help_text(lines):
    """Services/server help lines -> syntax line + text + examples."""
    if not lines: return ""
    out, para = [], []
    syn = []
    for l in lines:
        s = l.strip()
        if s.startswith("Syntax:"):
            syn.append(s[7:].strip()); continue
        if len(syn) and l.startswith("  ") and re.match(r"^[A-Z]{2,}( |$)", s) and not para:
            syn.append(s); continue
        para.append(l)
    if syn:
        out.append('<pre class="syn">%s</pre>' % esc("\n".join(syn)))
    body = "\n".join(x[2:] if x.startswith("  ") else x for x in para).rstrip()
    if body:
        ex = []
        txt = []
        for l in body.split("\n"):
            if re.match(r"^\s*Examples?:", l) or (ex and l.startswith(" ")):
                ex.append(re.sub(r"^\s*Examples?:\s*", "", l).strip())
            else:
                txt.append(l)
        t = "\n".join(txt).strip()
        if t:
            if re.search(r"\n {2,}\S|\s{3,}\S", t):
                out.append('<pre class="txt">%s</pre>' % esc(t))
            else:
                out.append("<p>%s</p>" % esc(" ".join(x.strip() for x in t.split("\n"))))
        ex = [e for e in ex if e]
        if ex:
            out.append('<pre class="ex">%s</pre>' % esc("\n".join(ex)))
    return "\n".join(out)

def go_strings(body):
    return [json.loads(m) for m in re.findall(r'"(?:[^"\\]|\\.)*"', body)]

def go_list(src, name):
    m = re.search(r"var %s = \[\]string\{(.*?)\n\}" % name, src, re.S)
    return go_strings(m.group(1)) if m else []

def go_map(src, name):
    m = re.search(r"var %s = map\[string\]\[\]string\{(.*?)\n\}" % name, src, re.S)
    if not m: return {}
    res, entries = {}, []
    for line in m.group(1).split("\n"):
        # an entry may go on over several lines until its closing },
        if entries and entries[-1].lstrip().startswith('"') and "{" in entries[-1] \
                and not entries[-1].rstrip().endswith(("},", "}")):
            entries[-1] += " " + line.strip()
        else:
            entries.append(line)
    for line in entries:
        mm = re.match(r'\s*"([A-Z]+)":\s*(\{.*\}|\w+),?\s*$', line)
        if mm:
            v = mm.group(2)
            res[mm.group(1)] = go_strings(v) if v.startswith("{") else v
    return res

def example_value(default, meaning):
    """A value for the annotated file: the default when it is a literal,
    else an example from the text ('like `x`'), else None."""
    d = default.strip()
    m = re.fullmatch(r"`([^`]+)`", d)
    if m:
        v = m.group(1)
        return toml_val(v), True
    m = re.match(r"^`([^`]+)`", d) or re.search(r"like `([^`]+)`", meaning) or re.search(r"like `([^`]+)`", d)
    if m:
        return toml_val(m.group(1)), False
    return None, False

def toml_val(v):
    if re.fullmatch(r"(true|false|-?\d+(\.\d+)?)", v): return v
    if v.startswith(('"', "[")): return v
    if re.fullmatch(r"\d+[smhd]", v): return '"%s"' % v
    return '"%s"' % v

def conf_block(lines, name):
    """The annotated beeircd.conf block for a section page."""
    out, n = [], 0
    def row(content, cls="", pid=None):
        nonlocal n
        n += 1
        return '<span class="l%s"%s><i>%d</i><span>%s</span></span>' % (
            (" " + cls) if cls else "", (' data-k="%s"' % pid) if pid else "", n, content)
    for item in lines:
        if item[0] == "sec":
            if out: out.append(row(""))
            out.append(row('<span class="sec">%s</span>' % esc(item[1])))
            continue
        _, k, pid, default, meaning, loose = item
        val, is_default = example_value(default, meaning)
        is_default = is_default and not loose
        key = '<a class="k" href="#%s">%s</a>' % (pid, esc(k))
        if val is None:
            out.append(row('<span class="c"># </span>%s<span class="c"> = …</span>' % key, "off", pid))
        elif is_default:
            out.append(row('%s = %s' % (key, colour(val)), "", pid))
        else:
            out.append(row('<span class="c"># </span>%s = %s' % (key, colour(val)), "off", pid))
    text = "\n".join(re.sub(r"<[^>]+>", "", html.unescape(x)) for x in out)
    return ('<div class="conf"><div class="bar"><span>/etc/beeircd/beeircd.conf</span>'
            '<button class="copy" type="button" data-copy="conf">%s<span>Copy</span></button></div><pre>%s</pre></div>') % (ic("copy"), "".join(out))

def colour(v):
    if v.startswith('"'): return '<span class="s">%s</span>' % esc(v)
    if v.startswith("["): return re.sub(r'(&quot;|")[^"]*?("|&quot;)', lambda m: '<span class="s">%s</span>' % m.group(0), esc(v))
    return '<span class="v">%s</span>' % esc(v)

def start_cards(b):
    cards = [("rocket", "Install", "start/install", "One command and nine questions."),
             ("sliders", "Configure", "config", "Every setting in beeircd.conf, one page per section."),
             ("server", "Run it", "run/command", "Updates, backups, the Hive Panel, linking."),
             ("book", "Reference", "ref/nickserv", "Every services and IRC command.")]
    return '<div class="cards">%s</div><h2 id="features">Features</h2>' % "".join(
        '<a class="card" href="%s">%s<b>%s</b><span>%s</span></a>' % (b.url(s), ic(i), t, d) for i, t, s, d in cards)

# ---------------------------------------------------------------- html shell

GROUPS = [("Get started", "rocket"), ("Configure", "sliders"), ("Run it", "server"), ("Reference", "book"), ("Help", "help")]

def page_html(b, p, prev, nxt, versions):
    side = []
    for g, icon in GROUPS:
        items = [q for q in b.pages if q["group"] == g]
        if not items: continue
        side.append('<div class="grp"><p class="gh">%s%s</p>' % (ic(icon), g))
        for q in items:
            on = ' class="on" aria-current="page"' if q is p else ""
            new = '<span class="new">New in %s</span>' % b.ver if q["new"] else ""
            side.append('<a href="%s"%s>%s%s</a>' % (b.url(q["slug"]), on, q["label"], new))
        side.append("</div>")
    toc = "".join('<a href="#%s" class="t%d">%s</a>' % (hid, lv, t) for lv, hid, t in p["toc"])
    pn = '<nav class="pn" aria-label="Previous and next">%s%s</nav>' % (
        ('<a href="%s"><small>Previous</small><b>%s</b></a>' % (b.url(prev["slug"]), prev["label"])) if prev else "<span></span>",
        ('<a class="r" href="%s"><small>Next</small><b>%s</b></a>' % (b.url(nxt["slug"]), nxt["label"])) if nxt else "")
    if p["src"] and p["src"] in ("ADMIN.md", "INSTALL.md", "FEATURES.md"):
        mode, ref = b.edit_ref
        path = (b.docs_dir + "/" if b.docs_dir else "") + p["src"]
        edit = '<a class="edit" href="%s/%s/%s/%s">%s%s</a>' % (GH, mode, ref, path, ic("edit"),
               "Edit this page on GitHub" if mode == "edit" else "View the source on GitHub")
    else:
        edit = ""
    vers = "".join('<a href="%s"%s>%s%s</a>' % (href, ' class="on"' if v == b.ver else "", v,
                   " <small>newest</small>" if v == CURRENT else "") for v, href in versions(p["slug"]))
    title = re.sub(r"<[^>]+>", "", p["title"])
    h1 = ("<code>%s</code>" % esc(p["title"])) if p["group"] == "Configure" and p["slug"] != "config" else esc(p["title"])
    newtag = '<a class="tag nw" href="%s">New in %s</a>' % (b.url("help/changelog"), b.ver) if p["new"] else ""
    old = ('<div class="oldv">%sThese are the docs for BeeIRCd %s. <a href="%s">Read the %s docs</a> for the newest version.</div>'
           % (ic("info"), b.ver, "/docs/" + p["slug"] + ("/" if p["slug"] else ""), CURRENT)) if b.ver != CURRENT else ""
    canon = "https://beeircd.org" + b.url(p["slug"])
    desc = re.sub(r"<[^>]+>", "", p["lead"])[:160] or "BeeIRCd documentation: install, configure and run your IRC server."
    return TEMPLATE.replace("/docs/docs.css", "/docs/docs.css?v=" + ASSET_V).replace("/docs/docs.js", "/docs/docs.js?v=" + ASSET_V).format(
        title=esc(title) + (" | BeeIRCd docs" if p["slug"] else ""), desc=html.escape(desc), canon=canon,
        base=b.base, ver=b.ver, vers=vers, sprite=sprite(), side="".join(side),
        crumb=esc(p["crumb"]), h1=h1, newtag=newtag, lead=('<p class="lead">%s</p>' % p["lead"]) if p["lead"] else "",
        body=p["body"], pn=pn, edit=edit, toc=('<p class="th">On this page</p>' + toc) if toc else "", old=old,
        hex=ic("hex"), search=ic("search"), down=ic("down"), menu=ic("menu"), x=ic("x"), dl=ic("download"), sun=ic("sun"), moon=ic("moon"))

TEMPLATE = open(os.path.join(HERE, "template.html"), encoding="utf-8").read() if os.path.exists(os.path.join(HERE, "template.html")) else ""

def search_index(b):
    idx = []
    for p in b.pages:
        text = re.sub(r'<div class="conf">.*?</pre></div>|<div class="bar">.*?</div>|<h3 class="cmd".*?</h3>', " ", p["body"], flags=re.S)
        text = re.sub(r"<[^>]+>", " ", text)
        text = html.unescape(re.sub(r"\s+", " ", text)).strip()
        heads = [(hid, html.unescape(re.sub(r"<[^>]+>", "", t))) for lv, hid, t in p["toc"]]
        idx.append({"t": html.unescape(re.sub(r"<[^>]+>", "", p["title"])), "u": b.url(p["slug"]), "g": p["group"],
                    "h": heads, "x": text[:6000]})
    return idx

def write(b, out):
    pages = b.pages
    def versions_for(slug):
        res = []
        for v, base in VERSIONS:
            have = slug in SLUGS.get(v, set())
            res.append((v, base + (slug + "/" if slug and have else "")))
        return res
    for k, p in enumerate(pages):
        d = os.path.join(out, p["slug"]) if p["slug"] else out
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "index.html"), "w", encoding="utf-8", newline="\n") as f:
            f.write(page_html(b, p, pages[k - 1] if k else None, pages[k + 1] if k + 1 < len(pages) else None, versions_for))
    with open(os.path.join(out, "search.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(search_index(b), f, ensure_ascii=False, separators=(",", ":"))

SLUGS = {}
import hashlib
ASSET_V = hashlib.sha256(b"".join(open(os.path.join(HERE, n), "rb").read() for n in ("docs.css", "docs.js"))).hexdigest()[:10]

DOCS = ("ADMIN.md", "INSTALL.md", "FEATURES.md")

def load(dirpath):
    return {n: open(os.path.join(dirpath, n), encoding="utf-8").read().replace("\r\n", "\n") for n in DOCS}

def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True, encoding="utf-8")

def freeze(repo, ver):
    """Keep the docs of an older version: its last release's files go to data/<ver>."""
    tags = [t for t in git(repo, "tag", "--list", "v%s.*" % ver).split() if "-" not in t]
    if not tags:
        sys.exit("no release tag for %s to freeze" % ver)
    tag = sorted(tags, key=vkey)[-1]
    d = os.path.join(HERE, "data", ver)
    os.makedirs(d, exist_ok=True)
    docs_dir = "docs" if git(repo, "ls-tree", "--name-only", tag, "docs/ADMIN.md").strip() else ""
    for n in DOCS:
        with open(os.path.join(d, n), "w", encoding="utf-8", newline="\n") as f:
            f.write(git(repo, "show", "%s:%s" % (tag, (docs_dir + "/" if docs_dir else "") + n)))
    gofiles = [x for x in git(repo, "ls-tree", "--name-only", tag, "internal/server/").split()
               if x.endswith(".go") and not x.endswith("_test.go")]
    with open(os.path.join(d, "server.go"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(git(repo, "show", "%s:%s" % (tag, x)) for x in gofiles))
    json.dump({"tag": tag, "docs_dir": docs_dir}, open(os.path.join(d, "meta.json"), "w", encoding="utf-8"))
    if not os.path.exists(os.path.join(d, "help.json")):
        print("warning: no data/%s/help.json, its reference pages are left out" % ver)
    print("froze the %s docs from %s" % (ver, tag))

def code_keys(repo, tag):
    """Every toml name in a tag's internal/config, for "New in"."""
    files = [x for x in git(repo, "ls-tree", "--name-only", tag, "internal/config/").split()
             if x.endswith(".go") and not x.endswith("_test.go")]
    keys = set()
    for x in files:
        keys |= set(re.findall(r'toml:"([a-z_]+)', git(repo, "show", "%s:%s" % (tag, x))))
    return keys

def main():
    global CURRENT
    args = [a for a in sys.argv[1:] if not a.startswith("--current=")]
    cur_arg = [a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--current=")]
    repo = os.path.abspath(args[0])
    out = os.path.abspath(args[1] if len(args) > 1 else os.path.join(HERE, "..", "docs"))
    cur_file = os.path.join(HERE, "data", "current.txt")
    stored = open(cur_file).read().strip() if os.path.exists(cur_file) else None
    CURRENT = cur_arg[0] if cur_arg else stored
    if stored and CURRENT != stored and not os.path.exists(os.path.join(HERE, "data", stored, "ADMIN.md")):
        freeze(repo, stored)        # a new minor version: the old one keeps its own docs
    open(cur_file, "w").write(CURRENT + "\n")
    olds = sorted([v for v in os.listdir(os.path.join(HERE, "data"))
                   if v != CURRENT and os.path.exists(os.path.join(HERE, "data", v, "ADMIN.md"))], key=vkey, reverse=True)
    VERSIONS[:] = [(CURRENT, "/docs/")] + [(v, "/docs/%s/" % v) for v in olds]
    builds = []
    fold = load(os.path.join(HERE, "data", olds[0])) if olds else None
    gocur = "\n".join(open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(repo, "internal", "server", "*.go"))
                      if not p.endswith("_test.go"))
    builds.append(Build(CURRENT, load(os.path.join(repo, "docs")), gocur, os.path.join(HERE, "data", CURRENT, "help.json"),
                        "/docs/", ("edit", "main"), older=fold))
    if olds:
        builds[0].old_code_keys = code_keys(repo, json.load(open(os.path.join(HERE, "data", olds[0], "meta.json")))["tag"])
    for k, v in enumerate(olds):
        d = os.path.join(HERE, "data", v)
        meta = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8"))
        go = "\n".join(open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(d, "*.go")))
        older = load(os.path.join(HERE, "data", olds[k + 1])) if k + 1 < len(olds) else None
        builds.append(Build(v, load(d), go, os.path.join(d, "help.json"), "/docs/%s/" % v, ("blob", meta["tag"]),
                            older=older, docs_dir=meta["docs_dir"]))
        if k + 1 < len(olds):
            builds[-1].old_code_keys = code_keys(repo, json.load(open(os.path.join(HERE, "data", olds[k + 1], "meta.json")))["tag"])
    # two passes: the first finds every page and anchor, the second renders
    # with all cross links known
    for b in builds:
        b.build()
        anchors = b.anchor
        # any heading a page shows can be linked to, also deep ones the
        # section lists above don't name (like ADMIN.md's "Known and new people")
        for p in b.pages:
            if p["src"]:
                for hid in re.findall(r'<h[2-4] id="([^"]+)"', p["body"]):
                    anchors.setdefault((p["src"], hid), b.url(p["slug"], hid))
        b.titles = {b.url(p["slug"]): re.sub(r"<[^>]+>", "", html.unescape(p["title"])) for p in b.pages}
        b.titles[b.url("")] = "Features"
        b.pages = []; b.anchor = anchors
        b.build()
        SLUGS[b.ver] = {p["slug"] for p in b.pages}
    for i, b in enumerate(builds[:-1]):
        prev = SLUGS[builds[i + 1].ver]
        for p in b.pages:
            if p["slug"] not in prev and not p["slug"].startswith("config/"):
                p["new"] = True     # config pages decide by the old code (config_page)
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)
    for b in builds:
        write(b, out if b.ver == CURRENT else os.path.join(out, b.ver))
    for a in ("docs.css", "docs.js"):
        shutil.copy(os.path.join(HERE, a), os.path.join(out, a))
    n = sum(len(b.pages) for b in builds)
    print("built %d pages into %s" % (n, out))
    for b in builds:
        print(" ", b.ver, len(b.pages), "pages")

if __name__ == "__main__":
    main()
