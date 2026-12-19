#!/usr/bin/env python3
"""Generate a static, client-side-searchable website into ./docs for GitHub Pages.

No build dependencies and no server: it emits
  docs/index.html   a polished single-page app (embedded CSS + JS)
  docs/data.json    the entire corpus as structured JSON (also a usable API)
  docs/banner.png   the project banner (used as the social preview image)
  docs/.nojekyll    so Pages serves files verbatim

Run:  python tools/build_site.py
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from codex import CATEGORIES, ROOT, iter_entries, parse

DOCS = ROOT / "docs"
PAGES_URL = "https://jyothendra-offsec.github.io/offsec-codex/"
REPO_URL = "https://github.com/jyothendra-offsec/offsec-codex"
SECTION_RE = re.compile(r"(?m)^##\s+(.+?)\s*$")


def split_sections(body: str) -> dict:
    out, cur, buf = {}, None, []
    for line in body.splitlines():
        m = SECTION_RE.match(line)
        if m:
            if cur is not None:
                out[cur] = "\n".join(buf).strip()
            cur, buf = m.group(1).strip(), []
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        out[cur] = "\n".join(buf).strip()
    return out


def build_data() -> list:
    data = []
    for p in iter_entries():
        meta, body = parse(p.read_text(encoding="utf-8"))
        sec = split_sections(body)
        data.append({
            "id": meta["id"], "title": meta["title"], "category": meta["category"],
            "category_title": CATEGORIES.get(meta["category"], meta["category"]),
            "attack": meta.get("attack", []), "platforms": meta.get("platforms", []),
            "tags": meta.get("tags", []), "tools": meta.get("tools", []),
            "risk": meta.get("risk", ""),
            "overview": sec.get("Overview", ""),
            "commands": sec.get("Commands", ""),
            "opsec": sec.get("Detection & OPSEC", ""),
            "remediation": sec.get("Remediation", ""),
            "references": sec.get("References", ""),
            "path": p.relative_to(ROOT).as_posix(),
        })
    data.sort(key=lambda d: (list(CATEGORIES).index(d["category"]) if d["category"] in CATEGORIES else 99, d["title"]))
    return data


import html as _html

_URL_RE = re.compile(r"\bhttps?://[^\s)]+")


def _esc(s: str) -> str:
    return _html.escape(s or "", quote=True)


def _inline(s: str) -> str:
    s = _esc(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = _URL_RE.sub(lambda m: f'<a href="{m.group(0)}" target="_blank" rel="noopener">{m.group(0)}</a>', s)
    return s


def _codeblock(raw: str) -> str:
    raw = re.sub(r"^```[a-z]*\n?", "", raw or "")
    raw = re.sub(r"```\s*$", "", raw).strip()
    lines = [f'<span class="cmt">{_esc(l)}</span>' if l.strip().startswith("#") else _esc(l)
             for l in raw.split("\n")]
    return f'<div class="code"><button class="copy">Copy</button><pre><code>{chr(10).join(lines)}</code></pre></div>'


def _md(src: str) -> str:
    if not src:
        return ""
    lines = src.split("\n")
    out, i = [], 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            b = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                b.append(lines[i]); i += 1
            i += 1
            out.append(_codeblock("\n".join(b)))
            continue
        if re.match(r"^\s*-\s+", ln):
            it = []
            while i < len(lines) and re.match(r"^\s*-\s+", lines[i]):
                it.append("<li>" + _inline(re.sub(r"^\s*-\s+", "", lines[i])) + "</li>"); i += 1
            out.append("<ul>" + "".join(it) + "</ul>")
            continue
        if ln.strip() == "":
            i += 1
            continue
        out.append("<p>" + _inline(ln) + "</p>"); i += 1
    return "".join(out)


def _attack_url(a: str):
    m = re.match(r"^T(\d{4})(?:\.(\d{3}))?$", a)
    if not m:
        return None
    return "https://attack.mitre.org/techniques/T" + m.group(1) + ("/" + m.group(2) if m.group(2) else "") + "/"


def render_card(d: dict) -> str:
    """Server-side render one technique card (mirrors the client JS) so the
    static HTML contains the full, indexable content."""
    def al(a):
        u = _attack_url(a)
        return (f'<a class="tag atk" href="{u}" target="_blank" rel="noopener" onclick="event.stopPropagation()">{_esc(a)}</a>'
                if u else f'<span class="tag atk">{_esc(a)}</span>')
    atk = d.get("attack", []) or []
    atk3 = "".join(al(a) for a in atk[:3])
    more = f'<span class="more">+{len(atk) - 3}</span>' if len(atk) > 3 else ""
    plat = d.get("platforms", []) or []
    platline = f'<span class="sep">·</span><span class="plat">{_esc(", ".join(plat))}</span>' if plat else ""
    allatk = "".join(al(a) for a in atk)
    chips = "".join(f'<span class="tag">{_esc(t)}</span>' for t in (d.get("tags", []) or []))
    rk = d["risk"] if d.get("risk") in ("low", "medium", "high") else ""
    return (
        f'<details class="card" id="{_esc(d["id"])}">'
        f'<summary><svg class="caret" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M9 6l6 6-6 6"/></svg>'
        f'<div class="su-main"><div class="su-top"><span class="ttl">{_esc(d["title"])}</span>'
        f'<span class="risk {rk}">{_esc(d["risk"])}</span></div>'
        f'<div class="su-meta"><span class="tag cat">{_esc(d["category_title"])}</span>{atk3}{more}{platline}</div>'
        f'</div></summary>'
        f'<div class="body"><div class="chips">{allatk}{chips}</div>'
        f'<h3 class="sec">Overview</h3>{_md(d["overview"])}'
        f'<h3 class="sec">Commands</h3>{_md(d["commands"])}'
        f'<h3 class="sec">Detection &amp; OPSEC</h3>{_md(d["opsec"])}'
        f'<h3 class="sec">Remediation</h3>{_md(d["remediation"])}'
        f'<h3 class="sec">References</h3>{_md(d["references"])}</div></details>'
    )


def main() -> int:
    DOCS.mkdir(exist_ok=True)
    data = build_data()
    attack_ids = sorted({a for d in data for a in d["attack"]})
    cats = [{"key": k, "title": t, "n": sum(1 for d in data if d["category"] == k)}
            for k, t in CATEGORIES.items() if any(d["category"] == k for d in data)]
    meta = {"entries": len(data), "categories": len(cats), "attack": len(attack_ids)}

    (DOCS / "data.json").write_text(json.dumps({"meta": meta, "categories": cats, "techniques": data},
                                               ensure_ascii=False, indent=1), encoding="utf-8")
    (DOCS / ".nojekyll").write_text("")
    # SEO: let crawlers index the site and find the sitemap.
    (DOCS / "robots.txt").write_text(
        f"User-agent: *\nAllow: /\nSitemap: {PAGES_URL}sitemap.xml\n", encoding="utf-8")
    (DOCS / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f'  <url><loc>{PAGES_URL}</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n'
        f'  <url><loc>{PAGES_URL}data.json</loc><changefreq>weekly</changefreq><priority>0.5</priority></url>\n'
        '</urlset>\n', encoding="utf-8")
    banner = ROOT / "assets" / "banner.png"
    if banner.exists():
        shutil.copy2(banner, DOCS / "banner.png")
    list_html = "".join(render_card(d) for d in data)
    page = INDEX_HTML.replace("__LIST__", list_html).replace("__TOTAL__", str(meta["entries"]))
    (DOCS / "index.html").write_text(page, encoding="utf-8")
    print(f"wrote {DOCS}/  ({meta['entries']} entries, {meta['categories']} categories, {meta['attack']} ATT&CK IDs)")
    return 0


FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
           "%3Crect width='32' height='32' rx='7' fill='%230b0e14'/%3E"
           "%3Cpath d='M9 11l5 5-5 5' stroke='%23e23c3c' stroke-width='2.4' fill='none' "
           "stroke-linecap='round' stroke-linejoin='round'/%3E"
           "%3Cline x1='17' y1='22' x2='24' y2='22' stroke='%23e6edf3' stroke-width='2.4' "
           "stroke-linecap='round'/%3E%3C/svg%3E")

INDEX_HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Offensive Security Cheat Sheet · 167 MITRE ATT&CK Techniques — offsec-codex</title>
<meta name="description" content="A structured, MITRE ATT&CK-mapped offensive security field manual. 167 searchable techniques for red team, pentest and VAPT — every entry with copy-paste commands, detection and remediation.">
<meta name="keywords" content="offensive security, penetration testing, red team, VAPT, MITRE ATT&CK, ATT&CK techniques, pentest cheat sheet, OSCP, OSCP notes, hacking techniques, privilege escalation, active directory attacks, red team cheatsheet, security field manual, cybersecurity">
<meta name="author" content="jyothendra-offsec">
<meta name="robots" content="index, follow">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'none'; object-src 'none'">
<link rel="canonical" href="__PAGES_URL__">
<link rel="icon" href="__FAVICON__">
<meta property="og:type" content="website">
<meta property="og:title" content="Offensive Security Cheat Sheet — 167 MITRE ATT&CK Techniques">
<meta property="og:description" content="A structured offensive security field manual: 167 red team / pentest / VAPT techniques mapped to MITRE ATT&CK, each with commands, detection and remediation.">
<meta property="og:url" content="__PAGES_URL__">
<meta property="og:site_name" content="offsec-codex">
<meta property="og:image" content="__PAGES_URL__banner.png">
<meta property="og:image:alt" content="offsec-codex — ATT&CK-mapped offensive security field manual">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Offensive Security Cheat Sheet — 167 ATT&CK Techniques">
<meta name="twitter:description" content="A structured, MITRE ATT&CK-mapped offensive security field manual — commands, detection and remediation on every entry.">
<meta name="twitter:image" content="__PAGES_URL__banner.png">
<script type="application/ld+json">
{"@context":"https://schema.org","@type":"WebSite","name":"offsec-codex","alternateName":"Offensive Security Codex","url":"__PAGES_URL__","description":"A structured, MITRE ATT&CK-mapped offensive security field manual \u2014 167 techniques for red team, pentest and VAPT with commands, detection and remediation.","keywords":"offensive security, red team, penetration testing, VAPT, MITRE ATT&CK, OSCP, pentest cheat sheet","potentialAction":{"@type":"SearchAction","target":{"@type":"EntryPoint","urlTemplate":"__PAGES_URL__?q={search_term_string}"},"query-input":"required name=search_term_string"}}
</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#0a0c12;--bg2:#0e1119;--panel:#11151f;--panel2:#141925;--line:#222a38;--line2:#2b3444;
  --txt:#e9eef5;--mut:#8b94a3;--mut2:#6b7484;--acc:#f0463f;--acc2:#ff6a63;--grn:#49c26a;
  --amber:#e0a648;--cyan:#56b6c2;--code:#9ecbff;--link:#74a7ff;
  --r:12px;--sp:16px;--mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--txt);font-family:'Inter',-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;font-size:15px;line-height:1.6;-webkit-font-smoothing:antialiased}
a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}
::selection{background:rgba(240,70,63,.3)}
::-webkit-scrollbar{width:11px;height:11px}::-webkit-scrollbar-thumb{background:#1f2633;border-radius:6px;border:2px solid var(--bg)}::-webkit-scrollbar-thumb:hover{background:#2b3444}

/* top bar */
.top{position:sticky;top:0;z-index:30;background:rgba(10,12,18,.82);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.top-in{max-width:1280px;margin:0 auto;padding:12px 20px;display:flex;align-items:center;gap:18px}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:19px;letter-spacing:-.4px;white-space:nowrap}
.logo .mark{width:26px;height:26px;border-radius:7px;background:linear-gradient(135deg,var(--acc),#b32620);display:grid;place-items:center;color:#fff;font-family:var(--mono);font-size:15px;font-weight:700}
.logo .acc{color:var(--acc)}
.search{flex:1;position:relative;max-width:620px}
.search svg{position:absolute;left:13px;top:50%;transform:translateY(-50%);opacity:.5}
#q{width:100%;padding:11px 14px 11px 40px;font-size:14.5px;border-radius:10px;border:1px solid var(--line2);background:#0c0f16;color:var(--txt);font-family:inherit}
#q:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 3px rgba(240,70,63,.15)}
.kbd{position:absolute;right:10px;top:50%;transform:translateY(-50%);font-family:var(--mono);font-size:11px;color:var(--mut2);border:1px solid var(--line2);border-radius:5px;padding:1px 6px}
.top .stat{color:var(--mut);font-size:13px;white-space:nowrap}.top .stat b{color:var(--txt)}
.gh{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line2);border-radius:9px;padding:8px 12px;color:var(--txt);font-size:13.5px;font-weight:500}
.gh:hover{border-color:var(--acc);text-decoration:none}
.only-wide{display:inline}

/* intro / SEO hero */
.intro{border-bottom:1px solid var(--line);background:var(--bg2)}
.intro-in{max-width:1280px;margin:0 auto;padding:18px 20px}
.intro h1{font-size:19px;margin:0 0 5px;letter-spacing:-.3px;color:var(--txt)}
.intro p{margin:0;color:var(--mut);font-size:13.5px;max-width:880px}
.intro strong{color:var(--txt);font-weight:600}

/* layout */
.layout{max-width:1280px;margin:0 auto;padding:0 20px;display:grid;grid-template-columns:232px 1fr;gap:28px;align-items:start}
aside{position:sticky;top:74px;max-height:calc(100vh - 90px);overflow:auto;padding:22px 0 40px}
.side-h{font-size:11px;letter-spacing:.9px;text-transform:uppercase;color:var(--mut2);margin:20px 4px 8px;font-weight:600}
.side-h:first-child{margin-top:4px}
.nav a{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 10px;border-radius:8px;color:var(--mut);font-size:13.5px;cursor:pointer}
.nav a:hover{background:var(--panel);color:var(--txt);text-decoration:none}
.nav a.on{background:rgba(240,70,63,.14);color:var(--txt);font-weight:500;box-shadow:inset 2px 0 0 var(--acc)}
.nav a .n{font-size:11.5px;color:var(--mut2);font-family:var(--mono)}
.fil{display:flex;flex-wrap:wrap;gap:6px;padding:0 4px}
.pill{font-size:12px;padding:4px 10px;border-radius:13px;border:1px solid var(--line2);background:var(--panel);color:var(--mut);cursor:pointer;user-select:none;text-transform:capitalize}
.pill:hover{border-color:#3a4557;color:var(--txt)}.pill.on{background:var(--acc);border-color:var(--acc);color:#fff}
.clear{margin:14px 4px 0;font-size:12.5px;color:var(--mut);cursor:pointer}.clear:hover{color:var(--acc)}

/* content */
main{padding:26px 0 80px;min-width:0}
.count{color:var(--mut);font-size:13px;margin:0 0 16px}.count b{color:var(--txt)}
.card{border:1px solid var(--line);border-radius:var(--r);background:var(--panel);margin:12px 0;overflow:hidden;transition:border-color .15s}
.card:hover{border-color:var(--line2)}
.card[open]{border-color:var(--line2);box-shadow:0 8px 30px rgba(0,0,0,.25)}
summary{list-style:none;cursor:pointer;padding:15px 18px;display:flex;align-items:flex-start;gap:12px}
summary::-webkit-details-marker{display:none}
summary:hover{background:var(--panel2)}
.card[open] summary{border-bottom:1px solid var(--line);background:var(--panel2)}
.caret{color:var(--mut2);transition:transform .18s;flex:none;margin-top:4px}
.card[open] .caret{transform:rotate(90deg)}
.su-main{flex:1;min-width:0;display:flex;flex-direction:column;gap:8px}
.su-top{display:flex;align-items:center;gap:12px}
.ttl{font-weight:600;font-size:15.5px;color:var(--txt);flex:1;min-width:0;letter-spacing:-.1px}
.su-meta{display:flex;flex-wrap:wrap;align-items:center;gap:7px;font-size:12px;color:var(--mut)}
.su-meta .sep{color:var(--line2)}
.su-meta .plat{color:var(--mut2);font-size:11.5px;text-transform:capitalize}
.tag{font-size:11px;padding:2px 9px;border-radius:11px;border:1px solid var(--line2);color:var(--mut);white-space:nowrap;font-weight:500}
.tag.cat{color:#cdd6e2;background:#1a2130;border-color:#28313f}
.tag.atk{color:var(--cyan);font-family:var(--mono);font-size:10.5px;padding:1.5px 7px}
.tag.atk:hover{border-color:var(--cyan);text-decoration:none}
.more{color:var(--mut2);font-size:11px;font-family:var(--mono)}
.risk{flex:none;font-size:10px;letter-spacing:.6px;text-transform:uppercase;font-weight:700;padding:3px 9px;border-radius:11px}
.risk.low{color:var(--grn);background:rgba(73,194,106,.12)}
.risk.medium{color:var(--amber);background:rgba(224,166,72,.12)}
.risk.high{color:var(--acc2);background:rgba(240,70,63,.14)}
.body{padding:6px 20px 22px}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0 4px}
.chips .tag{color:var(--mut2);text-transform:none}
h3.sec{font-size:11px;letter-spacing:.8px;text-transform:uppercase;color:var(--acc);margin:22px 0 8px;font-weight:700;display:flex;align-items:center;gap:8px}
h3.sec::after{content:"";height:1px;flex:1;background:var(--line)}
.body p{margin:.5em 0}.body ul{margin:.4em 0;padding-left:20px}.body li{margin:.2em 0}
mark{background:rgba(240,70,63,.28);color:#fff;border-radius:3px;padding:0 1px}
/* code */
.code{position:relative;background:#0b0e15;border:1px solid var(--line);border-radius:10px;margin:6px 0}
.code pre{margin:0;padding:14px 16px;overflow:auto}
.code code{font-family:var(--mono);font-size:12.9px;line-height:1.75;color:#c9d4e3;white-space:pre}
.code .cmt{color:#5c6773;font-style:italic}
.copy{position:absolute;top:8px;right:8px;font-size:11px;font-family:inherit;border:1px solid var(--line2);background:var(--panel);color:var(--mut);border-radius:7px;padding:4px 9px;cursor:pointer;opacity:0;transition:opacity .15s}
.code:hover .copy{opacity:1}.copy:hover{border-color:var(--acc);color:var(--txt)}.copy.done{color:var(--grn);border-color:var(--grn)}
:not(.code)>code{background:#0b0e15;border:1px solid var(--line);border-radius:5px;padding:1px 6px;font-family:var(--mono);font-size:12.5px;color:var(--code)}
.empty{text-align:center;color:var(--mut);padding:70px 0}
.empty button{margin-top:12px;background:var(--acc);color:#fff;border:0;border-radius:8px;padding:9px 16px;cursor:pointer;font:inherit}

footer{border-top:1px solid var(--line);margin-top:40px}
.foot-in{max-width:1280px;margin:0 auto;padding:26px 20px 60px;color:var(--mut);font-size:13px}
.foot-in .warn{color:var(--amber)}

@media(max-width:860px){
  .layout{grid-template-columns:1fr;gap:0}
  aside{position:static;max-height:none;overflow:visible;padding:14px 0;border-bottom:1px solid var(--line)}
  .nav{display:flex;flex-wrap:wrap;gap:6px}.nav a{background:var(--panel);padding:5px 10px}.nav a.on{box-shadow:none}.nav a .n{display:none}
  .only-wide{display:none}
  .top-in{flex-wrap:wrap}.search{order:3;max-width:none;flex-basis:100%}
}
</style></head>
<body>
<div class="top"><div class="top-in">
  <span class="logo"><span class="mark">&gt;_</span>offsec<span class="acc">codex</span></span>
  <div class="search">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#8b94a3" stroke-width="2"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
    <input id="q" type="search" placeholder="Search techniques, commands, tools, ATT&amp;CK IDs…" autocomplete="off">
    <span class="kbd">/</span>
  </div>
  <span class="stat only-wide"><b id="s-e">0</b> techniques · <b id="s-a">0</b> ATT&amp;CK</span>
  <a class="gh" href="__REPO_URL__" target="_blank" rel="noopener">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M12 .5A12 12 0 0 0 8.2 23.9c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.3-1.8-1.3-1.8-1.1-.7 0-.7 0-.7 1.2 0 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.7-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2 0-.3-.5-1.5.2-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0C17.3 4.7 18.3 5 18.3 5c.7 1.7.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .5Z"/></svg>
    <span class="only-wide">GitHub</span>
  </a>
</div></div>

<section class="intro"><div class="intro-in">
  <h1>Offensive Security Techniques — MITRE ATT&amp;CK-Mapped Field Manual</h1>
  <p>offsec-codex is a free, structured <strong>offensive security cheat sheet</strong> and red-team / penetration-testing field manual: <strong>167 techniques</strong> across reconnaissance, privilege escalation, Active Directory, web-application (VAPT) and cloud — each mapped to <strong>MITRE ATT&amp;CK</strong> with copy-paste commands, detection &amp; OPSEC notes, and remediation. OSCP-friendly, searchable, and open source.</p>
</div></section>

<div class="layout">
  <aside>
    <div class="side-h">Categories</div>
    <nav class="nav" id="cats"></nav>
    <div class="side-h">Platform</div>
    <div class="fil" id="plats"></div>
    <div class="side-h">OPSEC risk</div>
    <div class="fil" id="risks"></div>
    <div class="clear" id="clear" hidden>✕ clear filters</div>
  </aside>
  <main>
    <div class="count" id="count"><b>__TOTAL__</b> techniques</div>
    <div id="list">__LIST__</div>
    <div class="empty" id="empty" hidden>No techniques match.<br><button onclick="resetAll()">Clear filters</button></div>
  </main>
</div>

<footer><div class="foot-in">
  <p class="warn">⚠ For authorized testing, defense and education only. Every entry pairs the technique with detection &amp; remediation.</p>
  <p>Structured, MITRE ATT&amp;CK-mapped. Grab the whole corpus as <a href="data.json">data.json</a> · contribute on <a href="__REPO_URL__" target="_blank" rel="noopener">GitHub</a>.</p>
</div></footer>

<script>
const REPO="__REPO_URL__";
let DATA={techniques:[],categories:[],meta:{}};
const state={q:"",cat:null,plat:null,risk:null};

function esc(s){return (s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
function hl(s){ // highlight query match on already-escaped text
  const q=state.q.trim(); if(!q) return s;
  try{return s.replace(new RegExp("("+q.replace(/[.*+?^${}()|[\]\\]/g,"\\$&")+")","ig"),"<mark>$1</mark>");}catch(e){return s;}
}
function inline(s){
  return esc(s).replace(/`([^`]+)`/g,"<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g,"<strong>$1</strong>")
    .replace(/\bhttps?:\/\/[^\s)]+/g,u=>`<a href="${u}" target="_blank" rel="noopener">${u}</a>`);
}
function attackUrl(a){const m=a.match(/^T(\d{4})(?:\.(\d{3}))?$/);if(!m)return null;return "https://attack.mitre.org/techniques/T"+m[1]+(m[2]?"/"+m[2]:"")+"/";}
function codeBlock(raw){
  raw=(raw||"").replace(/^```[a-z]*\n?/,"").replace(/```\s*$/,"").trim();
  const html=raw.split("\n").map(l=>{
    const e=esc(l);
    return /^\s*#/.test(l)?`<span class="cmt">${e}</span>`:e;
  }).join("\n");
  return `<div class="code"><button class="copy">Copy</button><pre><code>${html}</code></pre></div>`;
}
function md(src){ // minimal markdown for prose sections
  if(!src)return "";
  const lines=src.split("\n");let out=[],i=0;
  while(i<lines.length){
    let ln=lines[i];
    if(ln.startsWith("```")){let b=[];i++;while(i<lines.length&&!lines[i].startsWith("```")){b.push(lines[i]);i++;}i++;out.push(codeBlock(b.join("\n")));continue;}
    if(/^\s*-\s+/.test(ln)){let it=[];while(i<lines.length&&/^\s*-\s+/.test(lines[i])){it.push("<li>"+inline(lines[i].replace(/^\s*-\s+/,""))+"</li>");i++;}out.push("<ul>"+it.join("")+"</ul>");continue;}
    if(ln.trim()===""){i++;continue;}
    out.push("<p>"+inline(ln)+"</p>");i++;
  }
  return out.join("");
}

function matches(d){
  if(state.cat&&d.category!==state.cat)return false;
  if(state.plat&&!(d.platforms||[]).includes(state.plat))return false;
  if(state.risk&&d.risk!==state.risk)return false;
  const q=state.q.toLowerCase().trim();
  if(q){const hay=(d.title+" "+d.overview+" "+(d.tags||[]).join(" ")+" "+(d.tools||[]).join(" ")+" "+(d.attack||[]).join(" ")+" "+d.commands+" "+d.category_title+" "+d.id).toLowerCase();if(!hay.includes(q))return false;}
  return true;
}
function render(){
  const rows=DATA.techniques.filter(matches);
  const active=state.cat||state.plat||state.risk||state.q.trim();
  document.getElementById('clear').hidden=!active;
  document.getElementById('count').innerHTML=`<b>${rows.length}</b> technique${rows.length===1?"":"s"}${active?" matching":""}`;
  document.getElementById('empty').hidden=rows.length>0;
  document.getElementById('list').innerHTML=rows.map(d=>{
    const al=a=>{const u=attackUrl(a);return u?`<a class="tag atk" href="${u}" target="_blank" rel="noopener" onclick="event.stopPropagation()">${esc(a)}</a>`:`<span class="tag atk">${esc(a)}</span>`;};
    const atk3=(d.attack||[]).slice(0,3).map(al).join("");
    const more=(d.attack||[]).length>3?`<span class="more">+${d.attack.length-3}</span>`:"";
    const platline=(d.platforms||[]).length?`<span class="sep">·</span><span class="plat">${esc(d.platforms.join(", "))}</span>`:"";
    const allatk=(d.attack||[]).map(al).join("");
    const chips=(d.tags||[]).map(t=>`<span class="tag">${esc(t)}</span>`).join("");
    const rk=["low","medium","high"].includes(d.risk)?d.risk:"";
    return `<details class="card" id="${esc(d.id)}">
      <summary>
        <svg class="caret" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M9 6l6 6-6 6"/></svg>
        <div class="su-main">
          <div class="su-top"><span class="ttl">${hl(esc(d.title))}</span><span class="risk ${rk}">${esc(d.risk)}</span></div>
          <div class="su-meta"><span class="tag cat">${esc(d.category_title)}</span>${atk3}${more}${platline}</div>
        </div>
      </summary>
      <div class="body">
        <div class="chips">${allatk}${chips}</div>
        <h3 class="sec">Overview</h3>${md(d.overview)}
        <h3 class="sec">Commands</h3>${md(d.commands)}
        <h3 class="sec">Detection &amp; OPSEC</h3>${md(d.opsec)}
        <h3 class="sec">Remediation</h3>${md(d.remediation)}
        <h3 class="sec">References</h3>${md(d.references)}
      </div>
    </details>`;
  }).join("");
}
function navItem(label,n,on,fn){const a=document.createElement('a');a.className=on?"on":"";a.onclick=fn;a.innerHTML=`<span>${label}</span>`+(n!=null?`<span class="n">${n}</span>`:"");return a;}
function pill(label,on,fn){const s=document.createElement('span');s.className="pill"+(on?" on":"");s.textContent=label;s.onclick=fn;return s;}
function buildNav(){
  const cc=document.getElementById('cats');cc.innerHTML="";
  cc.appendChild(navItem("All techniques",DATA.meta.entries,!state.cat,()=>{state.cat=null;refresh();}));
  DATA.categories.forEach(c=>cc.appendChild(navItem(c.title,c.n,state.cat===c.key,()=>{state.cat=state.cat===c.key?null:c.key;refresh();})));
  const pc=document.getElementById('plats');pc.innerHTML="";
  [...new Set(DATA.techniques.flatMap(d=>d.platforms||[]))].sort().forEach(p=>pc.appendChild(pill(p,state.plat===p,()=>{state.plat=state.plat===p?null:p;refresh();})));
  const rc=document.getElementById('risks');rc.innerHTML="";
  ["low","medium","high"].forEach(r=>rc.appendChild(pill(r,state.risk===r,()=>{state.risk=state.risk===r?null:r;refresh();})));
}
function refresh(){buildNav();render();}
function resetAll(){state.q="";state.cat=null;state.plat=null;state.risk=null;document.getElementById('q').value="";refresh();}
window.resetAll=resetAll;

document.addEventListener('click',e=>{
  const b=e.target.closest('.copy');if(!b)return;
  const code=b.parentElement.querySelector('code');
  navigator.clipboard.writeText(code.innerText).then(()=>{b.textContent="Copied";b.classList.add('done');setTimeout(()=>{b.textContent="Copy";b.classList.remove('done');},1400);});
});
const qEl=document.getElementById('q');
qEl.addEventListener('input',e=>{state.q=e.target.value;render();});
document.addEventListener('keydown',e=>{
  if(e.key==="/"&&document.activeElement!==qEl){e.preventDefault();qEl.focus();}
  if(e.key==="Escape"&&document.activeElement===qEl){qEl.blur();}
});
document.getElementById('clear').onclick=resetAll;

fetch('data.json').then(r=>r.json()).then(d=>{
  DATA=d;
  document.getElementById('s-e').textContent=d.meta.entries;
  document.getElementById('s-a').textContent=d.meta.attack;
  const qp=new URLSearchParams(location.search).get('q');
  if(qp){state.q=qp;qEl.value=qp;}
  refresh();
  if(location.hash){const el=document.getElementById(decodeURIComponent(location.hash.slice(1)));if(el){el.open=true;el.scrollIntoView();}}
});
</script>
</body></html>
"""

INDEX_HTML = (INDEX_HTML
              .replace("__FAVICON__", FAVICON)
              .replace("__PAGES_URL__", PAGES_URL)
              .replace("__REPO_URL__", REPO_URL))


if __name__ == "__main__":
    raise SystemExit(main())
