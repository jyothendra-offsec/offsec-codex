#!/usr/bin/env python3
"""Generate a static, client-side-searchable website into ./docs for GitHub Pages.

No build dependencies and no server. It emits:
  docs/index.html   the field-manual site (server-side-rendered + client search)
  docs/data.json    the entire corpus as structured JSON (also a usable API)
  docs/banner.png   social preview image
  docs/robots.txt, docs/sitemap.xml, docs/.nojekyll

Run:  python tools/build_site.py
"""
from __future__ import annotations

import html as _html
import json
import re
import shutil
from pathlib import Path

from codex import CATEGORIES, ROOT, iter_entries, parse

DOCS = ROOT / "docs"
PAGES_URL = "https://jyothendra-offsec.github.io/offsec-codex/"
REPO_URL = "https://github.com/jyothendra-offsec/offsec-codex"
SECTION_RE = re.compile(r"(?m)^##\s+(.+?)\s*$")
_URL_RE = re.compile(r"\bhttps?://[^\s)]+")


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


# --- markdown-ish rendering (mirrors the client JS) --------------------------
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
    return f'<figure class="code"><button class="copy" aria-label="Copy commands">copy</button><pre><code>{chr(10).join(lines)}</code></pre></figure>'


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


def _atk_link(a: str) -> str:
    u = _attack_url(a)
    return (f'<a class="atk" href="{u}" target="_blank" rel="noopener" onclick="event.stopPropagation()">{_esc(a)}</a>'
            if u else f'<span class="atk">{_esc(a)}</span>')


def render_card(d: dict, collapsed: bool = True) -> str:
    """Render one technique as an editorial, risk-striped row. SSR-rendered so
    the full content is in the HTML source (indexable); clipped-closed by CSS."""
    atk = d.get("attack", []) or []
    head_atk = (_atk_link(atk[0]) if atk else "") + (f'<span class="more">+{len(atk) - 1}</span>' if len(atk) > 1 else "")
    all_atk = "".join(_atk_link(a) for a in atk)
    tags = "".join(f'<span class="tg">{_esc(t)}</span>' for t in (d.get("tags", []) or []))
    plat = _esc(" / ".join(d.get("platforms", []) or []))
    rk = d["risk"] if d.get("risk") in ("low", "medium", "high") else "medium"
    cls = "tech collapsed" if collapsed else "tech"
    return (
        f'<article class="{cls}" id="{_esc(d["id"])}">'
        f'<div class="t-head" role="button" tabindex="0" aria-expanded="{str(not collapsed).lower()}">'
        f'<span class="t-stripe r-{rk}"></span>'
        f'<svg class="t-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M9 6l6 6-6 6"/></svg>'
        f'<h3 class="t-name">{_esc(d["title"])}</h3>'
        f'<span class="t-atk">{head_atk}</span>'
        f'<span class="t-right"><span class="t-plat">{plat}</span>'
        f'<span class="t-rk r-{rk}">{_esc(d["risk"])}</span></span></div>'
        f'<div class="t-detail"><div class="t-inner">'
        f'<div class="t-atks">{all_atk}{tags}</div>'
        f'<section class="t-sec"><h4>Overview</h4>{_md(d["overview"])}</section>'
        f'<section class="t-sec"><h4>Commands</h4>{_md(d["commands"])}</section>'
        f'<section class="t-sec"><h4>Detection &amp; OPSEC</h4>{_md(d["opsec"])}</section>'
        f'<section class="t-sec"><h4>Remediation</h4>{_md(d["remediation"])}</section>'
        f'<section class="t-sec"><h4>References</h4>{_md(d["references"])}</section>'
        f'</div></div></article>'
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
    (DOCS / "robots.txt").write_text(
        f"User-agent: *\nAllow: /\nSitemap: {PAGES_URL}sitemap.xml\n", encoding="utf-8")
    (DOCS / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f'  <url><loc>{PAGES_URL}</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n'
        '</urlset>\n', encoding="utf-8")
    banner = ROOT / "assets" / "banner.png"
    if banner.exists():
        shutil.copy2(banner, DOCS / "banner.png")
    parts = []
    for c in cats:
        rows = [d for d in data if d["category"] == c["key"]]
        if not rows:
            continue
        parts.append(f'<div class="grp"><span class="grp-t">{_esc(c["title"])}</span>'
                     f'<span class="grp-n">{len(rows)}</span></div>')
        parts += [render_card(d, collapsed=True) for d in rows]
    list_html = "".join(parts)
    page = (INDEX_HTML.replace("__LIST__", list_html)
            .replace("__TOTAL__", str(meta["entries"]))
            .replace("__ATTACK__", str(meta["attack"]))
            .replace("__CATS__", str(meta["categories"])))
    (DOCS / "index.html").write_text(page, encoding="utf-8")
    print(f"wrote {DOCS}/  ({meta['entries']} entries, {meta['categories']} categories, {meta['attack']} ATT&CK IDs)")
    return 0


FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
           "%3Crect width='32' height='32' rx='6' fill='%2314161b'/%3E"
           "%3Cpath d='M10 10l5 6-5 6' stroke='%23e8ad4e' stroke-width='2.4' fill='none' "
           "stroke-linecap='round' stroke-linejoin='round'/%3E"
           "%3Cline x1='17' y1='22' x2='23' y2='22' stroke='%23ece8df' stroke-width='2.4' "
           "stroke-linecap='round'/%3E%3C/svg%3E")

INDEX_HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Offensive Security Field Manual · 167 MITRE ATT&CK Techniques — offsec-codex</title>
<meta name="description" content="A structured, MITRE ATT&CK-mapped offensive security field manual. 167 searchable red team, pentest and VAPT techniques — each with copy-paste commands, detection and remediation.">
<meta name="keywords" content="offensive security, penetration testing, red team, VAPT, MITRE ATT&CK, pentest cheat sheet, OSCP, OSCP notes, privilege escalation, active directory attacks, red team cheatsheet, security field manual, cybersecurity">
<meta name="author" content="jyothendra-offsec">
<meta name="robots" content="index, follow">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'none'; object-src 'none'">
<link rel="canonical" href="__PAGES_URL__">
<link rel="icon" href="__FAVICON__">
<meta property="og:type" content="website">
<meta property="og:title" content="Offensive Security Field Manual — 167 MITRE ATT&CK Techniques">
<meta property="og:description" content="A structured offensive security field manual: 167 red team / pentest / VAPT techniques mapped to MITRE ATT&CK, each with commands, detection and remediation.">
<meta property="og:url" content="__PAGES_URL__">
<meta property="og:site_name" content="offsec-codex">
<meta property="og:image" content="__PAGES_URL__banner.png">
<meta property="og:image:alt" content="offsec-codex — ATT&CK-mapped offensive security field manual">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Offensive Security Field Manual — 167 ATT&CK Techniques">
<meta name="twitter:description" content="A structured, MITRE ATT&CK-mapped offensive security field manual — commands, detection and remediation on every entry.">
<meta name="twitter:image" content="__PAGES_URL__banner.png">
<script type="application/ld+json">
{"@context":"https://schema.org","@type":"WebSite","name":"offsec-codex","alternateName":"Offensive Security Field Manual","url":"__PAGES_URL__","description":"A structured, MITRE ATT&CK-mapped offensive security field manual \u2014 167 techniques for red team, pentest and VAPT with commands, detection and remediation.","potentialAction":{"@type":"SearchAction","target":{"@type":"EntryPoint","urlTemplate":"__PAGES_URL__?q={search_term_string}"},"query-input":"required name=search_term_string"}}
</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{
  --ink:#131519;--ink2:#181b21;--raise:#1d2128;--code:#0d0f13;
  --line:#242830;--line2:#323742;
  --paper:#efebe2;--mut:#a4a096;--faint:#716d64;
  --amber:#eab152;--amber2:#f3c070;--amber-dim:#95794a;
  --low:#82b398;--med:#d4a152;--high:#d07a62;
  --sans:'Space Grotesk',-apple-system,BlinkMacSystemFont,sans-serif;
  --mono:'IBM Plex Mono',ui-monospace,Menlo,monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--ink);color:var(--paper);font-family:var(--sans);font-size:15px;line-height:1.62;-webkit-font-smoothing:antialiased}
a{color:var(--amber);text-decoration:none}a:hover{color:var(--amber2)}
::selection{background:rgba(232,173,78,.26);color:#fff}
::-webkit-scrollbar{width:11px;height:11px}
::-webkit-scrollbar-thumb{background:#242830;border-radius:0;border:3px solid var(--ink)}
::-webkit-scrollbar-thumb:hover{background:#333842}
:focus-visible{outline:2px solid var(--amber);outline-offset:2px}

/* top bar */
.bar{position:sticky;top:0;z-index:40;background:rgba(20,22,27,.86);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.bar-in{max-width:1180px;margin:0 auto;padding:11px 24px;display:flex;align-items:center;gap:20px}
.brand{display:flex;align-items:center;gap:11px;font-weight:600;font-size:16px;letter-spacing:.2px;white-space:nowrap}
.brand .mk{width:25px;height:25px;display:grid;place-items:center;border:1px solid var(--amber-dim);color:var(--amber);font-family:var(--mono);font-size:13px;font-weight:500}
.brand b{font-weight:700}.brand .c{color:var(--amber);font-weight:400}
.search{flex:1;position:relative;max-width:560px}
.search .ic{position:absolute;left:0;top:50%;transform:translateY(-50%);color:var(--faint)}
#q{width:100%;padding:9px 12px 9px 26px;font:inherit;font-size:14px;color:var(--paper);background:transparent;border:0;border-bottom:1px solid var(--line2)}
#q:focus{outline:none;border-bottom-color:var(--amber)}
#q::placeholder{color:var(--faint)}
.kbd{position:absolute;right:2px;top:50%;transform:translateY(-50%);font-family:var(--mono);font-size:11px;color:var(--faint);border:1px solid var(--line2);padding:0 5px}
.ghl{display:inline-flex;align-items:center;gap:7px;color:var(--mut);font-size:13.5px;white-space:nowrap}
.ghl:hover{color:var(--paper)}

/* masthead */
.mast{border-bottom:1px solid var(--line)}
.mast-in{max-width:1180px;margin:0 auto;padding:46px 24px 30px}
.mast h1{font-size:clamp(32px,4.4vw,46px);line-height:1.0;font-weight:700;letter-spacing:-1.4px;margin:0;max-width:15ch}
.mast .lede{margin:17px 0 0;color:var(--mut);font-size:15.5px;line-height:1.5;max-width:60ch}
.mast .lede b{color:var(--paper);font-weight:500}
.figures{display:flex;gap:40px;margin-top:26px}
.fig .n{font-size:26px;font-weight:700;letter-spacing:-.5px;line-height:1;font-variant-numeric:tabular-nums}
.fig .l{margin-top:5px;font-size:12.5px;color:var(--mut)}
.fig:first-child .n{color:var(--amber)}

/* body layout */
.wrap{max-width:1180px;margin:0 auto;padding:0 24px;display:grid;grid-template-columns:200px 1fr;gap:40px;align-items:start}
.toc{position:sticky;top:60px;padding:30px 0 50px;max-height:calc(100vh - 70px);overflow:auto}
.toc h2{font-size:12.5px;font-weight:500;color:var(--faint);margin:26px 0 9px;letter-spacing:.2px}
.toc h2:first-child{margin-top:4px}
.toc .ix a{display:flex;justify-content:space-between;gap:10px;padding:5px 0 5px 12px;color:var(--mut);font-size:13.5px;cursor:pointer;border-left:2px solid transparent;line-height:1.3}
.toc .ix a:hover{color:var(--paper)}
.toc .ix a.on{color:var(--paper);border-left-color:var(--amber);font-weight:500}
.toc .ix a .n{color:var(--faint);font-family:var(--mono);font-size:11px}
.fset{display:flex;flex-wrap:wrap;gap:4px 14px;padding-left:12px}
.fset .f{font-size:13px;color:var(--mut);cursor:pointer;line-height:1.7;position:relative}
.fset .f:hover{color:var(--paper)}.fset .f.on{color:var(--amber)}
.clr{margin:22px 0 0 12px;font-size:12.5px;color:var(--faint);cursor:pointer}.clr:hover{color:var(--amber)}

main{padding:30px 0 90px;min-width:0}
.tally{display:flex;justify-content:space-between;align-items:baseline;color:var(--mut);font-size:13px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.tally b{color:var(--paper);font-weight:600;font-variant-numeric:tabular-nums}

/* technique rows */
.tech{border-bottom:1px solid var(--line)}
.grp{display:flex;align-items:baseline;gap:9px;padding:32px 0 11px;margin-top:4px;border-bottom:1px solid var(--line2)}
.grp:first-child{padding-top:8px}
.grp-t{font-size:13.5px;font-weight:600;color:var(--paper);letter-spacing:.2px}
.grp-n{font-family:var(--mono);font-size:11px;color:var(--faint)}
.t-head{position:relative;display:flex;align-items:center;gap:11px;padding:10px 8px 10px 20px;cursor:pointer}
.t-head:hover{background:var(--ink2)}
.t-stripe{position:absolute;left:0;top:0;bottom:0;width:3px}
.r-low .t-stripe,.t-stripe.r-low{background:var(--low)}
.r-medium .t-stripe,.t-stripe.r-medium{background:var(--med)}
.r-high .t-stripe,.t-stripe.r-high{background:var(--high)}
.t-chev{width:14px;height:14px;flex:none;color:var(--faint);transition:transform .28s cubic-bezier(.33,1,.68,1)}
.tech:not(.collapsed) .t-chev{transform:rotate(90deg);color:var(--amber)}
.t-name{margin:0;font-size:14.5px;font-weight:500;letter-spacing:-.15px;color:var(--paper);min-width:0}
.t-atk{font-family:var(--mono);font-size:11px;color:var(--amber-dim);display:flex;gap:6px;align-items:baseline;flex:none}
.t-atk .atk{color:var(--amber-dim)}.t-atk .atk:hover{color:var(--amber)}
.t-atk .more{color:var(--faint)}
.t-right{margin-left:auto;display:flex;align-items:center;gap:18px;flex:none;padding-left:14px}
.t-plat{color:var(--faint);font-family:var(--mono);font-size:11px;white-space:nowrap}
.t-rk{font-size:11.5px;letter-spacing:.3px}
.t-rk.r-low{color:var(--low)}.t-rk.r-medium{color:var(--med)}.t-rk.r-high{color:var(--high)}

.t-detail{display:grid;grid-template-rows:1fr;transition:grid-template-rows .3s cubic-bezier(.33,1,.68,1)}
.tech.collapsed .t-detail{grid-template-rows:0fr}
.t-inner{overflow:hidden;min-height:0}
.t-pad{padding:2px 8px 26px 20px}
.t-atks{display:flex;flex-wrap:wrap;gap:6px 10px;padding:4px 8px 16px 20px}
.t-atks .atk{font-family:var(--mono);font-size:11.5px;color:var(--amber-dim);border:1px solid var(--line2);padding:2px 7px}
.t-atks .atk:hover{border-color:var(--amber-dim);color:var(--amber)}
.t-atks .tg{font-size:11.5px;color:var(--mut);padding:2px 7px;border:1px solid var(--line)}
.t-sec{padding:0 8px 2px 20px}
.t-sec h4{font-family:var(--mono);font-size:11.5px;font-weight:500;color:var(--amber);margin:22px 0 9px;letter-spacing:.3px}
.t-sec p{margin:.5em 0;color:#d8d3c8;max-width:78ch}
.t-sec ul{margin:.4em 0;padding-left:20px;max-width:78ch}.t-sec li{margin:.25em 0;color:#d8d3c8}
.t-sec :not(.code)>code{font-family:var(--mono);font-size:12.5px;background:var(--code);border:1px solid var(--line);padding:1px 5px;color:var(--amber2)}
.code{position:relative;margin:8px 0;background:var(--code);border:1px solid var(--line)}
.code pre{margin:0;padding:15px 16px 15px 18px;overflow:auto}
.code code{font-family:var(--mono);font-size:12.8px;line-height:1.85;color:#cdd5e0;white-space:pre}
.code .cmt{color:#5f6672;font-style:italic}
.copy{position:absolute;top:9px;right:9px;font-family:var(--mono);font-size:10.5px;letter-spacing:.3px;color:var(--faint);background:var(--ink);border:1px solid var(--line2);padding:3px 8px;cursor:pointer;opacity:0;transition:opacity .15s}
.code:hover .copy{opacity:1}.copy:hover{color:var(--paper);border-color:var(--amber-dim)}.copy.ok{color:var(--low);border-color:var(--low)}
mark{background:rgba(232,173,78,.3);color:#fff;padding:0 1px}

.empty{padding:70px 0;text-align:center;color:var(--mut)}
.empty button{margin-top:14px;font:inherit;color:var(--ink);background:var(--amber);border:0;padding:8px 16px;cursor:pointer;font-weight:500}

footer{border-top:1px solid var(--line);margin-top:30px}
.foot{max-width:1180px;margin:0 auto;padding:26px 24px 56px;color:var(--mut);font-size:13px}
.foot .warn{color:var(--med)}

@media (prefers-reduced-motion:reduce){.t-detail,.t-chev,*{transition:none!important}}
@media(max-width:820px){
  .wrap{grid-template-columns:1fr;gap:0}
  .toc{position:static;max-height:none;overflow:visible;padding:16px 0;border-bottom:1px solid var(--line)}
  .toc .ix{display:flex;flex-wrap:wrap;gap:2px 16px}.toc .ix a{border-left:0;padding-left:0}.toc .ix a.on{border-left:0}
  .figures{gap:28px}.only-wide{display:none}
  .t-plat{display:none}
  .mast-in{padding:34px 24px 26px}.mast h1{font-size:34px}
  .bar-in{flex-wrap:wrap}.search{order:3;flex-basis:100%;max-width:none}
}
</style></head>
<body>
<header class="bar"><div class="bar-in">
  <span class="brand"><span class="mk">&gt;_</span><b>offsec</b><span class="c">codex</span></span>
  <div class="search">
    <svg class="ic" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
    <input id="q" type="search" placeholder="Search techniques, commands, tools, ATT&amp;CK IDs" autocomplete="off">
    <span class="kbd">/</span>
  </div>
  <a class="ghl only-wide" href="__REPO_URL__" target="_blank" rel="noopener">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M12 .5A12 12 0 0 0 8.2 23.9c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.3-1.8-1.3-1.8-1.1-.7 0-.7 0-.7 1.2 0 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.7-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2 0-.3-.5-1.5.2-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0C17.3 4.7 18.3 5 18.3 5c.7 1.7.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .5Z"/></svg>
    GitHub
  </a>
</div></header>

<section class="mast"><div class="mast-in">
  <h1>The offensive security field manual.</h1>
  <p class="lede">A structured, <b>MITRE ATT&amp;CK</b>-mapped reference for red teamers, penetration testers and VAPT engineers. Every technique carries the exact commands to run it, the telemetry it leaves behind, and how a defender shuts it down.</p>
  <div class="figures">
    <div class="fig"><div class="n">__TOTAL__</div><div class="l">techniques</div></div>
    <div class="fig"><div class="n">__ATTACK__</div><div class="l">ATT&amp;CK IDs</div></div>
    <div class="fig"><div class="n">__CATS__</div><div class="l">tactics &amp; domains</div></div>
  </div>
</div></section>

<div class="wrap">
  <nav class="toc">
    <h2>Categories</h2>
    <div class="ix" id="cats"></div>
    <h2>Platform</h2>
    <div class="fset" id="plats"></div>
    <h2>Noise</h2>
    <div class="fset" id="risks"></div>
    <div class="clr" id="clear" hidden>clear filters</div>
  </nav>
  <main>
    <div class="tally"><span id="count"><b>__TOTAL__</b> techniques</span><span id="active"></span></div>
    <div id="list">__LIST__</div>
    <div class="empty" id="empty" hidden>Nothing matches that.<br><button onclick="resetAll()">Clear filters</button></div>
  </main>
</div>

<footer><div class="foot">
  <p class="warn">For authorized testing, defense and training only. Every entry pairs the technique with detection &amp; remediation.</p>
  <p>Structured and open source — take the whole corpus as <a href="data.json">data.json</a>, or contribute a technique on <a href="__REPO_URL__" target="_blank" rel="noopener">GitHub</a>.</p>
</div></footer>

<script>
const REPO="__REPO_URL__";
let DATA={techniques:[],categories:[],meta:{}};
const state={q:"",cat:null,plat:null,risk:null};

function esc(s){return (s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
function hl(s){const q=state.q.trim();if(!q)return s;try{return s.replace(new RegExp("("+q.replace(/[.*+?^${}()|[\]\\]/g,"\\$&")+")","ig"),"<mark>$1</mark>");}catch(e){return s;}}
function inline(s){return esc(s).replace(/`([^`]+)`/g,"<code>$1</code>").replace(/\*\*([^*]+)\*\*/g,"<strong>$1</strong>").replace(/\bhttps?:\/\/[^\s)]+/g,u=>`<a href="${u}" target="_blank" rel="noopener">${u}</a>`);}
function attackUrl(a){const m=a.match(/^T(\d{4})(?:\.(\d{3}))?$/);return m?"https://attack.mitre.org/techniques/T"+m[1]+(m[2]?"/"+m[2]:"")+"/":null;}
function atk(a){const u=attackUrl(a);return u?`<a class="atk" href="${u}" target="_blank" rel="noopener" onclick="event.stopPropagation()">${esc(a)}</a>`:`<span class="atk">${esc(a)}</span>`;}
function codeBlock(raw){raw=(raw||"").replace(/^```[a-z]*\n?/,"").replace(/```\s*$/,"").trim();const h=raw.split("\n").map(l=>{const e=esc(l);return /^\s*#/.test(l)?`<span class="cmt">${e}</span>`:e;}).join("\n");return `<figure class="code"><button class="copy" aria-label="Copy commands">copy</button><pre><code>${h}</code></pre></figure>`;}
function md(src){if(!src)return "";const L=src.split("\n");let o=[],i=0;while(i<L.length){let ln=L[i];if(ln.startsWith("```")){let b=[];i++;while(i<L.length&&!L[i].startsWith("```")){b.push(L[i]);i++;}i++;o.push(codeBlock(b.join("\n")));continue;}if(/^\s*-\s+/.test(ln)){let it=[];while(i<L.length&&/^\s*-\s+/.test(L[i])){it.push("<li>"+inline(L[i].replace(/^\s*-\s+/,""))+"</li>");i++;}o.push("<ul>"+it.join("")+"</ul>");continue;}if(ln.trim()===""){i++;continue;}o.push("<p>"+inline(ln)+"</p>");i++;}return o.join("");}

function matches(d){
  if(state.cat&&d.category!==state.cat)return false;
  if(state.plat&&!(d.platforms||[]).includes(state.plat))return false;
  if(state.risk&&d.risk!==state.risk)return false;
  const q=state.q.toLowerCase().trim();
  if(q){const hay=(d.title+" "+d.overview+" "+(d.tags||[]).join(" ")+" "+(d.tools||[]).join(" ")+" "+(d.attack||[]).join(" ")+" "+d.commands+" "+d.category_title+" "+d.id).toLowerCase();if(!hay.includes(q))return false;}
  return true;
}
function card(d){
  const a=d.attack||[];
  const head=(a.length?atk(a[0]):"")+(a.length>1?`<span class="more">+${a.length-1}</span>`:"");
  const all=a.map(atk).join("");
  const tags=(d.tags||[]).map(t=>`<span class="tg">${esc(t)}</span>`).join("");
  const plat=esc((d.platforms||[]).join(" / "));
  const rk=["low","medium","high"].includes(d.risk)?d.risk:"medium";
  return `<article class="tech collapsed" id="${esc(d.id)}">
    <div class="t-head" role="button" tabindex="0" aria-expanded="false">
      <span class="t-stripe r-${rk}"></span>
      <svg class="t-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M9 6l6 6-6 6"/></svg>
      <h3 class="t-name">${hl(esc(d.title))}</h3><span class="t-atk">${head}</span>
      <span class="t-right"><span class="t-plat">${plat}</span><span class="t-rk r-${rk}">${esc(d.risk)}</span></span>
    </div>
    <div class="t-detail"><div class="t-inner">
      <div class="t-atks">${all}${tags}</div>
      <section class="t-sec"><h4>Overview</h4>${md(d.overview)}</section>
      <section class="t-sec"><h4>Commands</h4>${md(d.commands)}</section>
      <section class="t-sec"><h4>Detection &amp; OPSEC</h4>${md(d.opsec)}</section>
      <section class="t-sec"><h4>Remediation</h4>${md(d.remediation)}</section>
      <section class="t-sec"><h4>References</h4>${md(d.references)}</section>
    </div></div></article>`;
}
function render(){
  const rows=DATA.techniques.filter(matches);
  const act=state.cat||state.plat||state.risk||state.q.trim();
  document.getElementById('clear').hidden=!act;
  document.getElementById('count').innerHTML=`<b>${rows.length}</b> technique${rows.length===1?"":"s"}`;
  document.getElementById('active').textContent=act?"filtered":"";
  document.getElementById('empty').hidden=rows.length>0;
  const byCat={};rows.forEach(d=>{(byCat[d.category]=byCat[d.category]||[]).push(d);});
  let html="";
  DATA.categories.forEach(c=>{
    const g=byCat[c.key];if(!g||!g.length)return;
    html+=`<div class="grp"><span class="grp-t">${esc(c.title)}</span><span class="grp-n">${g.length}</span></div>`;
    html+=g.map(card).join("");
  });
  document.getElementById('list').innerHTML=html;
}
function ixItem(label,n,on,fn){const a=document.createElement('a');a.className=on?"on":"";a.onclick=fn;a.innerHTML=`<span>${label}</span>`+(n!=null?`<span class="n">${n}</span>`:"");return a;}
function fItem(label,on,fn){const s=document.createElement('span');s.className="f"+(on?" on":"");s.textContent=label;s.onclick=fn;return s;}
function buildNav(){
  const c=document.getElementById('cats');c.innerHTML="";
  c.appendChild(ixItem("All techniques",DATA.meta.entries,!state.cat,()=>{state.cat=null;refresh();}));
  DATA.categories.forEach(x=>c.appendChild(ixItem(x.title,x.n,state.cat===x.key,()=>{state.cat=state.cat===x.key?null:x.key;refresh();})));
  const p=document.getElementById('plats');p.innerHTML="";
  [...new Set(DATA.techniques.flatMap(d=>d.platforms||[]))].sort().forEach(x=>p.appendChild(fItem(x,state.plat===x,()=>{state.plat=state.plat===x?null:x;refresh();})));
  const r=document.getElementById('risks');r.innerHTML="";
  ["low","medium","high"].forEach(x=>r.appendChild(fItem(x,state.risk===x,()=>{state.risk=state.risk===x?null:x;refresh();})));
}
function refresh(){buildNav();render();}
function resetAll(){state.q="";state.cat=null;state.plat=null;state.risk=null;document.getElementById('q').value="";refresh();}
window.resetAll=resetAll;

function toggle(head){const t=head.closest('.tech');const open=t.classList.toggle('collapsed')===false;head.setAttribute('aria-expanded',open);}
document.addEventListener('click',e=>{
  const cp=e.target.closest('.copy');
  if(cp){const code=cp.parentElement.querySelector('code');navigator.clipboard.writeText(code.innerText).then(()=>{cp.textContent="copied";cp.classList.add('ok');setTimeout(()=>{cp.textContent="copy";cp.classList.remove('ok');},1400);});return;}
  const h=e.target.closest('.t-head');
  if(h&&!e.target.closest('a'))toggle(h);
});
document.addEventListener('keydown',e=>{
  const qEl=document.getElementById('q');
  if(e.key==="/"&&document.activeElement!==qEl){e.preventDefault();qEl.focus();return;}
  if(e.key==="Escape"&&document.activeElement===qEl){qEl.blur();return;}
  const h=e.target.closest&&e.target.closest('.t-head');
  if(h&&(e.key==="Enter"||e.key===" ")){e.preventDefault();toggle(h);}
});
document.getElementById('q').addEventListener('input',e=>{state.q=e.target.value;render();});
document.getElementById('clear').onclick=resetAll;

fetch('data.json').then(r=>r.json()).then(d=>{
  DATA=d;
  const qp=new URLSearchParams(location.search).get('q');
  if(qp){state.q=qp;document.getElementById('q').value=qp;}
  refresh();
  if(location.hash){const el=document.getElementById(decodeURIComponent(location.hash.slice(1)));if(el){el.classList.remove('collapsed');el.querySelector('.t-head').setAttribute('aria-expanded','true');el.scrollIntoView();}}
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
