#!/usr/bin/env python3
"""Generate a static, client-side-searchable website into ./docs for GitHub Pages.

No build dependencies and no server: it emits
  docs/index.html   a single-page app (embedded CSS + JS)
  docs/data.json    the entire corpus as structured JSON (also a usable API)
  docs/banner.png   the project banner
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
    banner = ROOT / "assets" / "banner.png"
    if banner.exists():
        shutil.copy2(banner, DOCS / "banner.png")
    (DOCS / "index.html").write_text(INDEX_HTML, encoding="utf-8")
    print(f"wrote {DOCS}/  ({meta['entries']} entries, {meta['categories']} categories, {meta['attack']} ATT&CK IDs)")
    return 0


INDEX_HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>offsec-codex — ATT&CK-mapped offensive security field manual</title>
<meta name="description" content="A structured, MITRE ATT&CK-mapped offensive security field manual. Searchable techniques for red team, pentest and VAPT — every entry with detection and remediation.">
<style>
:root{--bg:#0b0e14;--panel:#11151f;--line:#232a39;--txt:#e6edf3;--mut:#8b949e;--acc:#e23c3c;--grn:#3fb950;--cyan:#56b6c2;--code:#79c0ff}
*{box-sizing:border-box}
body{margin:0;font:15px/1.6 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--txt)}
a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}
header{border-bottom:1px solid var(--line);padding:22px 20px;background:linear-gradient(180deg,#0d1017,#0b0e14)}
.wrap{max-width:1100px;margin:0 auto;padding:0 20px}
.brand{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.brand h1{font-size:26px;margin:0;letter-spacing:-.5px}.brand .acc{color:var(--acc)}
.brand .sub{color:var(--mut);font-size:14px}
.stats{margin-left:auto;display:flex;gap:18px;color:var(--mut);font-size:13px}
.stats b{color:var(--txt)}
.controls{position:sticky;top:0;z-index:5;background:rgba(11,14,20,.92);backdrop-filter:blur(6px);border-bottom:1px solid var(--line);padding:14px 0}
#q{width:100%;padding:12px 14px;font-size:15px;border-radius:9px;border:1px solid var(--line);background:#0e1218;color:var(--txt)}
#q:focus{outline:none;border-color:var(--acc)}
.chips{display:flex;flex-wrap:wrap;gap:7px;margin-top:11px}
.chip{font-size:12px;padding:5px 11px;border-radius:14px;border:1px solid var(--line);background:#141924;color:var(--mut);cursor:pointer;user-select:none}
.chip:hover{border-color:#3a4457}.chip.on{background:var(--acc);border-color:var(--acc);color:#fff}
main{padding:22px 0 60px}
.count{color:var(--mut);font-size:13px;margin:4px 0 16px}
.card{border:1px solid var(--line);border-radius:11px;background:var(--panel);margin:10px 0;overflow:hidden}
.card>summary{list-style:none;cursor:pointer;padding:14px 16px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.card>summary::-webkit-details-marker{display:none}
.card[open]>summary{border-bottom:1px solid var(--line)}
.ttl{font-weight:600;font-size:15.5px}
.badge{font-size:11px;padding:2px 8px;border-radius:10px;border:1px solid var(--line);color:var(--mut);white-space:nowrap}
.badge.cat{color:#fff;background:#1f2633;border-color:#2b3444}
.badge.atk{color:var(--cyan)}
.badge.r-low{color:var(--grn)}.badge.r-medium{color:#d6a44c}.badge.r-high{color:var(--acc)}
.sp{margin-left:auto}
.body{padding:4px 16px 18px}
.body h3{font-size:12px;letter-spacing:.6px;text-transform:uppercase;color:var(--mut);margin:18px 0 6px}
.body p{margin:.4em 0}
.body ul{margin:.3em 0;padding-left:20px}
pre{background:#0e1218;border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow:auto}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
pre code{color:#adbac7}:not(pre)>code{background:#0e1218;border:1px solid var(--line);padding:1px 6px;border-radius:5px;color:var(--code)}
.meta-row{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
footer{border-top:1px solid var(--line);color:var(--mut);font-size:13px;padding:22px 0 40px}
.warn{color:#d6a44c}
.empty{color:var(--mut);padding:40px 0;text-align:center}
</style></head>
<body>
<header><div class="wrap brand">
  <h1>offsec&#8209;<span class="acc">codex</span></h1>
  <span class="sub">ATT&amp;CK-mapped offensive security field manual</span>
  <span class="stats">
    <span><b id="s-e">0</b> techniques</span>
    <span><b id="s-c">0</b> categories</span>
    <span><b id="s-a">0</b> ATT&amp;CK IDs</span>
    <span><a id="repo" href="#">GitHub ↗</a></span>
  </span>
</div></header>

<div class="controls"><div class="wrap">
  <input id="q" type="search" placeholder="Search techniques, commands, tools, ATT&amp;CK IDs…  (e.g. kerberoast, T1003, lsass)" autofocus>
  <div class="chips" id="cats"></div>
  <div class="chips" id="plats"></div>
</div></div>

<main class="wrap">
  <div class="count" id="count"></div>
  <div id="list"></div>
  <div class="empty" id="empty" hidden>No techniques match your filters.</div>
</main>

<footer><div class="wrap">
  <p class="warn">⚠ For authorized testing, defense and education only. Every entry pairs the technique with detection and remediation.</p>
  <p>Generated from structured data — grab the whole corpus as <a href="data.json">data.json</a>. Contribute on <a id="repo2" href="#">GitHub</a>.</p>
</div></footer>

<script>
const REPO = "https://github.com/jyothendra-offsec/offsec-codex";
document.getElementById('repo').href = REPO;
document.getElementById('repo2').href = REPO;
let DATA = {techniques:[],categories:[],meta:{}};
const state = {q:"", cat:null, plat:null};

function mdToHtml(src){
  if(!src) return "";
  src = src.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  const lines = src.split("\n"); let out=[], i=0;
  while(i<lines.length){
    let ln=lines[i];
    if(ln.startsWith("```")){ let b=[]; i++; while(i<lines.length && !lines[i].startsWith("```")){b.push(lines[i]); i++;} i++; out.push("<pre><code>"+b.join("\n")+"</code></pre>"); continue; }
    if(/^\s*-\s+/.test(ln)){ let items=[]; while(i<lines.length && /^\s*-\s+/.test(lines[i])){ items.push("<li>"+inline(lines[i].replace(/^\s*-\s+/,""))+"</li>"); i++; } out.push("<ul>"+items.join("")+"</ul>"); continue; }
    if(ln.trim()===""){ i++; continue; }
    out.push("<p>"+inline(ln)+"</p>"); i++;
  }
  return out.join("");
}
function inline(s){
  return s.replace(/`([^`]+)`/g,"<code>$1</code>")
          .replace(/\*\*([^*]+)\*\*/g,"<strong>$1</strong>")
          .replace(/\bhttps?:\/\/[^\s)]+/g,u=>`<a href="${u}" target="_blank" rel="noopener">${u}</a>`);
}
function esc(s){return (s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;");}

function render(){
  const q=state.q.toLowerCase().trim();
  const rows = DATA.techniques.filter(d=>{
    if(state.cat && d.category!==state.cat) return false;
    if(state.plat && !(d.platforms||[]).includes(state.plat)) return false;
    if(q){
      const hay=(d.title+" "+d.overview+" "+(d.tags||[]).join(" ")+" "+(d.tools||[]).join(" ")+" "+(d.attack||[]).join(" ")+" "+d.commands+" "+d.category_title+" "+d.id).toLowerCase();
      if(!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('count').textContent = rows.length+" technique"+(rows.length===1?"":"s")+(state.cat||state.plat||q?" (filtered)":"");
  document.getElementById('empty').hidden = rows.length>0;
  const list=document.getElementById('list');
  list.innerHTML = rows.map(d=>`
    <details class="card">
      <summary>
        <span class="ttl">${esc(d.title)}</span>
        <span class="badge cat">${esc(d.category_title)}</span>
        ${(d.attack||[]).map(a=>`<span class="badge atk">${esc(a)}</span>`).join("")}
        <span class="sp"></span>
        <span class="badge r-${d.risk}">${esc(d.risk)}</span>
      </summary>
      <div class="body">
        <div class="meta-row">${(d.platforms||[]).concat(d.tags||[]).map(t=>`<span class="badge">${esc(t)}</span>`).join("")}</div>
        <h3>Overview</h3>${mdToHtml(d.overview)}
        <h3>Commands</h3>${mdToHtml(d.commands)}
        <h3>Detection &amp; OPSEC</h3>${mdToHtml(d.opsec)}
        <h3>Remediation</h3>${mdToHtml(d.remediation)}
        <h3>References</h3>${mdToHtml(d.references)}
      </div>
    </details>`).join("");
}
function chip(label,on,fn){const e=document.createElement('span');e.className="chip"+(on?" on":"");e.textContent=label;e.onclick=fn;return e;}
function buildChips(){
  const cc=document.getElementById('cats'); cc.innerHTML="";
  cc.appendChild(chip("all categories",!state.cat,()=>{state.cat=null;buildChips();render();}));
  DATA.categories.forEach(c=>cc.appendChild(chip(`${c.title} (${c.n})`,state.cat===c.key,()=>{state.cat=state.cat===c.key?null:c.key;buildChips();render();})));
  const pc=document.getElementById('plats'); pc.innerHTML="";
  const plats=[...new Set(DATA.techniques.flatMap(d=>d.platforms||[]))].sort();
  pc.appendChild(chip("all platforms",!state.plat,()=>{state.plat=null;buildChips();render();}));
  plats.forEach(p=>pc.appendChild(chip(p,state.plat===p,()=>{state.plat=state.plat===p?null:p;buildChips();render();})));
}
document.getElementById('q').addEventListener('input',e=>{state.q=e.target.value;render();});
fetch('data.json').then(r=>r.json()).then(d=>{
  DATA=d;
  document.getElementById('s-e').textContent=d.meta.entries;
  document.getElementById('s-c').textContent=d.meta.categories;
  document.getElementById('s-a').textContent=d.meta.attack;
  buildChips(); render();
});
</script>
</body></html>
"""


if __name__ == "__main__":
    raise SystemExit(main())
