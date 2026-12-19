"""Loopback-only dashboard. No uploads or execution endpoints."""
import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from .evidence import PHASES


def esc(value):
    return html.escape(str(value), quote=True)


def badge(state):
    labels={"pass":"Passed","fail":"Failed","review":"Needs review","not-run":"Not run","incomplete":"Incomplete"}
    return '<span class="badge '+esc(state)+'">'+esc(labels.get(state,state))+'</span>'


def render(rows, project="", discoveries=()):
    options="".join(f'<option{" selected" if x==project else ""} value="{esc(x)}">{esc(x)}</option>'
                    for x in sorted({row["artifact"]["project"] for row in rows}))
    visible=[r for r in rows if not project or r["artifact"]["project"]==project]
    passing=sum(row["artifact"]["verdict"]=="pass" for row in visible)
    runs=sum(bool(row["lifecycle"]) for row in visible)
    cards=[]
    for row in visible:
        a=row["artifact"]
        latest=row["lifecycle"][0] if row["lifecycle"] else None
        history=row["lifecycle"]
        keys=row.get("keyboard",[])
        phases={s["phase"]:s for s in latest["steps"]} if latest else {}
        phases_html="".join(
            f'<li><span>{phase.title()}</span>{badge(phases.get(phase,{}).get("status","not-run"))}'
            f'<small>{esc(phases.get(phase,{}).get("detail","No isolated receipt for these exact bytes."))}</small></li>'
            for phase in PHASES)
        card=f'''<article class="release"><header><div><span class="label">{esc(a["project"])}</span>
        <h2>{esc(a["version"])}</h2><p>{esc(a["source"])}</p></div>{badge(a["verdict"])}</header>
        <dl><div><dt>Installer</dt><dd>{esc(a["file"])}</dd></div><div><dt>Size</dt><dd>{a["bytes"]:,} bytes</dd></div>
        <div><dt>Installer PE</dt><dd>{esc(a["architecture"] or "Unknown")}</dd></div><div><dt>Signature</dt><dd>{esc(a["authenticode"])}</dd></div>
        <div><dt>Expected digest</dt><dd>{esc(a["hash_status"])}</dd></div><div><dt>Captured UTC</dt><dd>{esc(a["captured_at"])}</dd></div></dl>
        <p class="digest"><span class="label">SHA-256</span><code>{esc(a["sha256"])}</code></p>
        <h3>Windows lifecycle</h3><ul class="phases">{phases_html}</ul>'''
        if latest:
            card+=f'<p class="muted">Imported from {esc(latest["environment"])} • run {esc(latest["run_id"])} • {esc(latest["captured_at"])}.</p>'
        if len(history)>1:
            card+='<details><summary>Previous runs</summary><ul>'+''.join(
                f'<li>{esc(r["captured_at"])} • {esc(r["run_id"])} {badge(r["verdict"])}</li>' for r in history[1:])+'</ul></details>'
        card+='<h3>Keyboard flows</h3>'
        card+=f'<p>{keys[0]["passing"]}/{keys[0]["total"]} passing on {esc(keys[0]["engine"])} • imported evidence.</p>' if keys else '<p class="muted">No linked Focus Trail report.</p>'
        cards.append(card+'</article>')
    card_html="".join(cards) or '<p class="empty">No artifacts here yet. Import an installer preflight to begin.</p>'
    inbox=[]
    scanned={(r["artifact"]["project"],r["artifact"]["sha256"]) for r in visible}
    for candidate in discoveries:
        if project and candidate["project"]!=project:
            continue
        state="Exact digest inspected" if (candidate["project"],candidate["sha256"]) in scanned else "Awaiting inspection"
        inbox.append(f'<li><strong>{esc(candidate["repository"])}</strong> {esc(candidate["tag"])} • {esc(candidate["asset"])} • {esc(state)}</li>')
    inbox_html='<section class="release"><h2>Discovered releases</h2><ul>'+"".join(inbox)+'</ul></section>' if inbox else ""
    count=len(visible)
    projects=len({r["artifact"]["project"] for r in visible})
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Release Replay | Evidence desk</title><style>
    :root{{--paper:#f5f4ee;--card:#fffdf7;--ink:#162b26;--muted:#4c6259;--line:#cbd6cd;--accent:#125e49;line-height:1.5;color:var(--ink);background:var(--paper);font-family:system-ui,sans-serif}}
    *{{box-sizing:border-box}} body{{margin:0}} main{{max-width:74rem;margin:auto;padding:clamp(1rem,4vw,3rem)}}
    .mast{{border-top:.55rem solid var(--ink);padding:1.25rem 0 1.5rem}} .label,dt{{font-size:.75rem;letter-spacing:.11em;text-transform:uppercase;font-weight:700;color:var(--muted)}}
    h1{{font:clamp(2.65rem,8vw,5.5rem)/.98 Georgia,serif;margin:.45rem 0 .9rem;letter-spacing:-.06em}} h2{{font-size:1.5rem;margin:.3rem 0 0}}
    h3{{font-size:1rem;margin:1.5rem 0 .6rem}} p{{margin:.3rem 0}} .muted,.deck{{color:var(--muted)}} .deck{{max-width:49rem}}
    .metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(8.2rem,1fr));border-block:1px solid var(--line);gap:1rem;padding:1rem 0;margin-bottom:1.4rem}}
    .metrics strong{{display:block;font-size:1.8rem;font-feature-settings:"tnum"}} .filter{{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin-bottom:1rem}}
    select,button{{font:inherit;padding:.4rem .75rem;border-radius:.3rem;border:1px solid var(--accent);min-height:2.75rem}}
    button{{background:var(--accent);color:white}} :focus-visible{{outline:3px solid #2b6e55;outline-offset:3px}}
    .release,.empty{{background:var(--card);border:1px solid var(--line);border-radius:.7rem;padding:clamp(.85rem,3vw,1.45rem);margin-bottom:1.15rem}}
    .release header{{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap}}
    dl,.phases{{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:.75rem 1.2rem;padding:0}}
    dd{{margin:0;overflow-wrap:anywhere}} .digest{{display:grid;gap:.3rem;background:#eef2e9;padding:.5rem .8rem}} code{{overflow-wrap:anywhere}}
    .phases li{{list-style:none;border-top:1px solid var(--line);padding:.55rem 0;display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}}
    .phases small{{flex-basis:100%;color:var(--muted)}} .badge{{display:inline-block;font-size:.78rem;font-weight:750;white-space:nowrap;padding:.12rem .5rem;border-radius:1rem;background:#e5ebe6;color:#2e5145}}
    .pass{{background:#d7f2dd;color:#155633}} .fail{{background:#fde4e2;color:#862228}} .review,.incomplete{{background:#ffe8bd;color:#714708}}
    footer{{border-top:1px solid var(--line);padding-top:1rem;color:var(--muted)}}
    </style></head><body><main><header class="mast"><span class="label">Artifact assurance • local evidence</span><h1>Release Replay</h1>
    <p class="deck">Review the installer that actually ships. Artifact inspection, isolated lifecycle runs and keyboard checks stay separate.</p></header>
    <section class="metrics" aria-label="Portfolio summary"><div><strong>{projects}</strong>Projects</div><div><strong>{count}</strong>Artifact revisions</div>
    <div><strong>{passing}</strong>Preflights passed</div><div><strong>{runs}</strong>With lifecycle evidence</div></section>
    <form method="get" action="/" class="filter"><label for="project">Project</label><select name="project" id="project"><option value="">All projects</option>{options}</select><button type="submit">Filter</button></form>
    {inbox_html}{card_html}<footer>Preflight is not an installation test. Imported receipts are statements from their source, not independent attestations. Export from <a href="/api/portfolio">JSON portfolio</a>.</footer>
    </main></body></html>'''


def handler_for(db):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            valid_hosts={f"127.0.0.1:{self.server.server_port}",f"localhost:{self.server.server_port}"}
            if self.headers.get("Host") not in valid_hosts:
                self.send_error(421)
                return
            endpoint=urlsplit(self.path)
            if endpoint.path not in ("/","/api/portfolio","/api/discoveries"):
                self.send_error(404)
                return
            rows=db.portfolio()
            if endpoint.path in ("/api/portfolio","/api/discoveries"):
                kind="application/json; charset=utf-8"
                body=json.dumps(rows if endpoint.path=="/api/portfolio" else db.discoveries())
            else:
                kind="text/html; charset=utf-8"
                body=render(rows,parse_qs(endpoint.query).get("project",[""])[0],db.discoveries())
            payload=body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type",kind)
            self.send_header("Content-Length",str(len(payload)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(payload)
    return Handler


def serve_dashboard(db,port):
    if not 1024 <= port <= 65535:
        raise ValueError("port must be 1024–65535")
    with ThreadingHTTPServer(("127.0.0.1",port),handler_for(db)) as server:
        print(f"Release Replay dashboard: http://127.0.0.1:{port}/",flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
