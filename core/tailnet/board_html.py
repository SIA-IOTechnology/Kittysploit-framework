#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Generate self-contained HTML dashboard for tailnet + KittyNet mission overlay."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Mapping


def _esc(value: Any) -> str:
    return html.escape(str(value or ""))


def render_board_html(inventory: Mapping[str, Any]) -> str:
    data_json = json.dumps(dict(inventory), indent=2)
    mission = inventory.get("mission") if isinstance(inventory.get("mission"), dict) else {}
    self_node = inventory.get("self") if isinstance(inventory.get("self"), dict) else {}
    demo = bool(inventory.get("demo"))
    fallback = str(inventory.get("fallback_reason") or "")
    lhost = str(inventory.get("suggested_lhost") or self_node.get("primary_ip") or "—")

    peers_html_rows = []
    for row in inventory.get("peers") or []:
        if not isinstance(row, dict) or row.get("is_self"):
            continue
        online = bool(row.get("online"))
        scope = bool(row.get("in_mission_scope", True))
        status = "online" if online else "offline"
        scope_label = "in scope" if scope else "out of scope"
        tags = ", ".join(row.get("tags") or []) or "—"
        peers_html_rows.append(
            f"""<tr class="{'row-online' if online else 'row-offline'}">
              <td>{_esc(row.get('hostname'))}</td>
              <td><code>{_esc(row.get('primary_ip'))}</code></td>
              <td>{_esc(row.get('dns_name'))}</td>
              <td>{_esc(row.get('os'))}</td>
              <td><span class="pill {status}">{status}</span></td>
              <td><span class="pill {'scope' if scope else 'out'}">{scope_label}</span></td>
              <td>{_esc(tags)}</td>
            </tr>"""
        )
    peers_table = "\n".join(peers_html_rows) or "<tr><td colspan='7'>No peers</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>KittyNet — engagement fabric</title>
  <style>
    :root {{
      --bg: #0f1419;
      --panel: #1a222c;
      --text: #e7ecf2;
      --muted: #9aa7b6;
      --accent: #ff6b4a;
      --ok: #3ecf8e;
      --warn: #f5c542;
      --line: #2c3847;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: "Segoe UI", system-ui, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }}
    header {{
      padding: 1.25rem 1.5rem;
      border-bottom: 1px solid var(--line);
      display: flex;
      flex-wrap: wrap;
      gap: 1rem;
      align-items: center;
      justify-content: space-between;
    }}
    h1 {{ margin: 0; font-size: 1.35rem; font-weight: 600; }}
    .sub {{ color: var(--muted); font-size: 0.9rem; }}
    main {{ padding: 1.25rem 1.5rem 2rem; max-width: 1200px; margin: 0 auto; }}
    .grid {{ display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 1rem 1.1rem;
    }}
    .card h2 {{ margin: 0 0 0.65rem; font-size: 1rem; color: var(--accent); font-weight: 600; }}
    .kpi {{ font-size: 1.6rem; font-weight: 600; }}
    .flow {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
      font-size: 0.92rem;
      color: var(--muted);
    }}
    .flow .node {{
      background: #243041;
      border: 1px solid var(--line);
      padding: 0.35rem 0.65rem;
      border-radius: 6px;
      color: var(--text);
    }}
    .flow .arrow {{ color: var(--accent); }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }}
    th, td {{
      text-align: left;
      padding: 0.55rem 0.5rem;
      border-bottom: 1px solid var(--line);
    }}
    th {{ color: var(--muted); font-weight: 500; }}
    .pill {{
      display: inline-block;
      padding: 0.15rem 0.45rem;
      border-radius: 4px;
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }}
    .pill.online {{ background: #1e3d2f; color: var(--ok); }}
    .pill.offline {{ background: #3a2a24; color: #d88; }}
    .pill.scope {{ background: #1f3348; color: #8ec5ff; }}
    .pill.out {{ background: #3d3424; color: var(--warn); }}
    .banner {{
      border: 1px dashed var(--warn);
      color: var(--warn);
      padding: 0.65rem 0.85rem;
      border-radius: 6px;
      margin-bottom: 1rem;
      font-size: 0.9rem;
    }}
    code {{ font-family: Consolas, monospace; font-size: 0.85em; }}
    pre {{
      background: #0b1015;
      border: 1px solid var(--line);
      padding: 0.75rem;
      overflow: auto;
      font-size: 0.75rem;
      max-height: 220px;
    }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>KittyNet — réseau d'engagement</h1>
      <p class="sub">SaaS (missions, scope, audit) + extension KittySploit (console) · tailnet opérateur</p>
    </div>
    <div class="sub">Généré · {_esc(inventory.get('generated_at'))}</div>
  </header>
  <main>
    {"<div class='banner'>Mode démo / repli — " + _esc(fallback) + "</div>" if (demo or fallback) else ""}
    <div class="grid">
      <section class="card">
        <h2>Opérateur (Self)</h2>
        <p><strong>{_esc(self_node.get('hostname'))}</strong></p>
        <p>IP Tailscale : <code>{_esc(self_node.get('primary_ip'))}</code></p>
        <p class="sub">LHOST / callback suggéré : <code>{_esc(lhost)}</code></p>
      </section>
      <section class="card">
        <h2>Mission KittyNet</h2>
        <p class="kpi">{_esc(mission.get('name') or '—')}</p>
        <p class="sub">ID {_esc(mission.get('id'))} · tags {_esc(', '.join(mission.get('scope_tags') or []) or '—')}</p>
        <p class="sub">Expire : {_esc(mission.get('expires_at') or '—')}</p>
      </section>
      <section class="card">
        <h2>Mesh</h2>
        <p class="kpi">{_esc(inventory.get('online_count'))} / {_esc(inventory.get('peer_count'))} pairs en ligne</p>
        <p class="sub">Backend : {_esc(inventory.get('backend'))}</p>
      </section>
    </div>

    <section class="card" style="margin-top:1rem;">
      <h2>Chaîne de valeur (pourquoi c'est payant en SaaS)</h2>
      <div class="flow">
        <span class="node">KittySploit console</span>
        <span class="arrow">→</span>
        <span class="node">Extension tailnet (gratuite)</span>
        <span class="arrow">→</span>
        <span class="node">API KittyNet</span>
        <span class="arrow">→</span>
        <span class="node">Mission + scope + pairs</span>
        <span class="arrow">→</span>
        <span class="node">Listeners / RHOSTS / agent</span>
      </div>
      <p class="sub" style="margin-top:0.75rem;">
        Vous payez le control plane (missions, isolement client, audit). L'extension ne fait que brancher la console — pas de double facturation.
      </p>
    </section>

    <section class="card" style="margin-top:1rem;">
      <h2>Pairs du tailnet</h2>
      <table>
        <thead>
          <tr>
            <th>Hôte</th>
            <th>IP 100.x</th>
            <th>DNS</th>
            <th>OS</th>
            <th>État</th>
            <th>Mission</th>
            <th>Tags</th>
          </tr>
        </thead>
        <tbody>
          {peers_table}
        </tbody>
      </table>
    </section>

    <section class="card" style="margin-top:1rem;">
      <h2>Données brutes (JSON)</h2>
      <pre>{_esc(data_json)}</pre>
    </section>
  </main>
</body>
</html>"""


def write_board_files(inventory: Mapping[str, Any], out_dir: Path) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path = out_dir / "kittynet_board.html"
    json_path = out_dir / "tailnet_latest.json"
    html_path.write_text(render_board_html(inventory), encoding="utf-8")
    json_path.write_text(json.dumps(dict(inventory), indent=2), encoding="utf-8")
    return {"html": str(html_path.resolve()), "json": str(json_path.resolve())}