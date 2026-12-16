"""Report HTML interattivo locale, file unico autosufficiente.

CSS/JS inline, nessuna risorsa esterna, nessuna CDN: si apre offline
anche su iPhone. Il grafo e' SVG generato in Python con layout
deterministico a strati (BFS dai target/caso; networkx opzionale per
la centralita' se presente, mai obbligatorio). Nodi cliccabili con
pannello dettagli, filtri per tipo/forza, ricerca nodo, legenda,
tabella finding, timeline, sintesi AI separata e riferimenti prove.

Sicurezza: ogni dato proveniente dal target passa da html.escape e il
JSON incorporato neutralizza ``</script>``; i segreti sono gia'
mascherati a monte dal modello grafo. Nessun link esterno viene
generato dai dati del target.
"""

from __future__ import annotations

import html
import json
from collections import deque
from typing import Any, Mapping

from .i18n import normalize_lang, verdict_label

_VERDICT_COLORS = {
    "PULITO": "#1e8e4f",
    "DA VERIFICARE": "#c98a00",
    "SOSPETTO": "#d35400",
    "ALTO RISCHIO": "#c0392b",
}
_KIND_COLORS = {
    "target": "#2456a6",
    "entity": "#5d6d7e",
    "identifier": "#7d3c98",
    "case": "#117a65",
}


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _layout(model: Mapping[str, Any]) -> dict[str, tuple[float, float]]:
    """Layout deterministico: strati BFS dai nodi target/caso."""

    nodes = [n for n in _values(model.get("nodes")) if isinstance(n, Mapping)]
    edges = [e for e in _values(model.get("edges")) if isinstance(e, Mapping)]
    ids = [str(n["id"]) for n in nodes]
    adjacency: dict[str, list[str]] = {node_id: [] for node_id in ids}
    for edge in edges:
        source, target = str(edge.get("source")), str(edge.get("target"))
        if source in adjacency and target in adjacency:
            adjacency[source].append(target)
            adjacency[target].append(source)
    incoming = {str(e.get("target")) for e in edges}
    roots = [
        str(n["id"])
        for n in nodes
        if n.get("kind") == "case"
        or (n.get("kind") == "target" and str(n["id"]) not in incoming)
    ] or [str(n["id"]) for n in nodes if n.get("kind") == "target"] or ids[:1]
    depth: dict[str, int] = {}
    queue: deque[str] = deque()
    for root in roots:
        if root not in depth:
            depth[root] = 0
            queue.append(root)
    while queue:
        current = queue.popleft()
        for neighbour in sorted(adjacency.get(current, [])):
            if neighbour not in depth:
                depth[neighbour] = depth[current] + 1
                queue.append(neighbour)
    max_depth = max(depth.values(), default=0)
    for node_id in ids:
        depth.setdefault(node_id, max_depth + 1)
    layers: dict[int, list[str]] = {}
    for node_id in ids:
        layers.setdefault(depth[node_id], []).append(node_id)
    width = max(720, 240 * (max(layers) + 1))
    height = max(420, 110 * max(len(v) for v in layers.values()))
    positions: dict[str, tuple[float, float]] = {}
    for level, members in sorted(layers.items()):
        x = 130 + level * ((width - 260) / max(1, max(layers)))
        for index, node_id in enumerate(sorted(members)):
            y = (index + 1) * (height / (len(members) + 1))
            positions[node_id] = (round(x, 1), round(y, 1))
    return positions


def _short(label: str, limit: int = 34) -> str:
    return label if len(label) <= limit else label[: limit - 1] + "…"


def _graph_svg(model: Mapping[str, Any]) -> str:
    nodes = [n for n in _values(model.get("nodes")) if isinstance(n, Mapping)]
    edges = [e for e in _values(model.get("edges")) if isinstance(e, Mapping)]
    if not nodes:
        return '<p class="muted">Nessun nodo nel grafo.</p>'
    positions = _layout(model)
    width = int(max(x for x, _ in positions.values()) + 150)
    height = int(max(y for _, y in positions.values()) + 90)
    parts = [
        f'<svg id="graph" viewBox="0 0 {width} {height}" role="group" '
        f'aria-label="Grafo interattivo: {len(nodes)} nodi, {len(edges)} collegamenti. Tab per spostarsi tra i nodi, Invio per dettagli.">'
    ]
    for edge in edges:
        source = positions.get(str(edge.get("source")))
        target = positions.get(str(edge.get("target")))
        if not source or not target:
            continue
        strength = str(edge.get("strength") or "")
        css = "edge strong" if strength in {"strong", "forte"} else "edge weak"
        parts.append(
            f'<line class="{css}" data-kind="{_esc(edge.get("kind"))}" '
            f'data-strength="{_esc(strength)}" '
            f'data-source="{_esc(edge.get("source"))}" '
            f'data-target="{_esc(edge.get("target"))}" '
            f'x1="{source[0]}" y1="{source[1]}" x2="{target[0]}" y2="{target[1]}">'
            f"<title>{_esc(edge.get('label'))} — {_esc(edge.get('reason'))}</title></line>"
        )
    for node in nodes:
        x, y = positions[str(node["id"])]
        verdict = str(node.get("verdict") or "")
        color = _VERDICT_COLORS.get(verdict) or _KIND_COLORS.get(
            str(node.get("kind")), "#5d6d7e"
        )
        radius = 17 if node.get("kind") in {"target", "case"} else 12
        score = f" {node['score']}" if node.get("score") is not None else ""
        parts.append(
            f'<g class="node" data-id="{_esc(node["id"])}" '
            f'data-type="{_esc(node.get("type"))}" data-kind="{_esc(node.get("kind"))}" '
            f'tabindex="0" role="button" aria-pressed="false" aria-label="{_esc(str(node.get("label") or ""))}, {_esc(node.get("type"))}, {_esc(verdict or "senza verdetto")}. Premi Invio per dettagli.">'
            f'<circle cx="{x}" cy="{y}" r="{radius}" fill="{color}"></circle>'
            f'<text x="{x}" y="{y + radius + 16}" text-anchor="middle">'
            f'{_esc(_short(str(node.get("label") or "")))}</text>'
            f'<text class="sub" x="{x}" y="{y + radius + 31}" text-anchor="middle">'
            f'{_esc(node.get("type"))}{_esc(score)}</text></g>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


_CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#17202a;--muted:#5d6d7e;--line:#d5dbdb;--accent:#2456a6}
@media(prefers-color-scheme:dark){:root{--bg:#14181d;--card:#1e242c;--text:#e8edf2;--muted:#a7b3c0;--line:#39434f;--accent:#7fb0e8}}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}
main{max-width:1180px;margin:0 auto;padding:16px}h1{font-size:1.5rem;margin:.2rem 0}h2{font-size:1.15rem;margin:1.4rem 0 .5rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin:12px 0;overflow-x:auto}
.muted{color:var(--muted)}.verdict{border-left:8px solid var(--muted);padding:10px 14px;background:var(--card);border-radius:8px}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}select,input{padding:8px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}
svg{width:100%;height:auto;min-width:640px}.edge{stroke:var(--muted);stroke-width:1.4;opacity:.65}.edge.strong{stroke:#7d3c98;stroke-width:2.6;opacity:.9}
.edge.weak{stroke-dasharray:5 4}.node{cursor:pointer}.node text{fill:var(--text);font-size:13px}.node text.sub{fill:var(--muted);font-size:11px}
.node.dim,.edge.dim{opacity:.12}.node.selected circle{stroke:var(--accent);stroke-width:4}
table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{border-bottom:1px solid var(--line);text-align:left;padding:6px 8px;vertical-align:top}
.legend{display:flex;flex-wrap:wrap;gap:14px;font-size:.9rem}.dot{display:inline-block;width:12px;height:12px;border-radius:50%;margin-right:5px}
#detail{white-space:pre-wrap;word-break:break-word}code{word-break:break-all}
.skip{position:absolute;left:-9999px;top:0;background:var(--card);color:var(--text);padding:10px 14px;z-index:10}
.skip:focus{left:8px;top:8px}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.node:focus{outline:none}.node:focus circle,.node:focus-visible circle{stroke:var(--accent);stroke-width:5}
caption{text-align:left;font-weight:600;padding:6px 8px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
@media(forced-colors:active){.node circle{forced-color-adjust:none}.edge{stroke:CanvasText}}
"""

_JS = """
const DATA=JSON.parse(document.getElementById('model-data').textContent);
const byId={};DATA.nodes.forEach(n=>byId[n.id]=n);
function showDetail(id){const n=byId[id];if(!n)return;
 document.querySelectorAll('.node').forEach(el=>{const on=el.dataset.id===id;el.classList.toggle('selected',on);el.setAttribute('aria-pressed',on?'true':'false');});
 let lines=[n.label+' ['+n.type+' / '+n.kind+']'];
 if(n.verdict)lines.push('Verdetto: '+n.verdict+(n.score!==null&&n.score!==undefined?' (punteggio '+n.score+')':''));
 (n.reasons||[]).forEach(r=>lines.push('- '+r));
 if(n.provenance)lines.push('Provenienza: '+n.provenance);
 if(n.confidence)lines.push('Confidenza: '+n.confidence);
 lines.push('Finding collegati: '+(n.findings_count||0));
 Object.entries(n.detail||{}).forEach(([k,v])=>lines.push(k+': '+(typeof v==='object'?JSON.stringify(v):v)));
 const rel=DATA.edges.filter(e=>e.source===id||e.target===id);
 if(rel.length){lines.push('Collegamenti:');rel.forEach(e=>{const other=byId[e.source===id?e.target:e.source];
  lines.push('- '+(other?other.label:'?')+' ['+e.kind+(e.strength?' '+e.strength:'')+'] '+(e.reason||e.label||''));});}
 document.getElementById('detail').textContent=lines.join('\\n');}
document.querySelectorAll('.node').forEach(el=>{el.addEventListener('click',()=>showDetail(el.dataset.id));
 el.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();showDetail(el.dataset.id);}});});
function applyFilters(){const type=document.getElementById('filter-type').value;
 const strength=document.getElementById('filter-strength').value;
 const query=document.getElementById('search').value.toLowerCase();
 const visible=new Set();
 document.querySelectorAll('.node').forEach(el=>{const n=byId[el.dataset.id];
  const ok=(!type||n.type===type)&&(!query||n.label.toLowerCase().includes(query));
  el.classList.toggle('dim',!ok);el.setAttribute('tabindex',ok?'0':'-1');el.setAttribute('aria-hidden',ok?'false':'true');if(ok)visible.add(el.dataset.id);});
 document.getElementById('status').textContent=visible.size+' nodi visibili con i filtri correnti.';
 document.querySelectorAll('.edge').forEach(el=>{const ok=visible.has(el.dataset.source)&&visible.has(el.dataset.target)
  &&(!strength||el.dataset.strength===strength);el.classList.toggle('dim',!ok);});}
['filter-type','filter-strength','search'].forEach(id=>document.getElementById(id).addEventListener('input',applyFilters));
"""


def render_html_report(model: Mapping[str, Any], lang: str = "it") -> str:
    lang = normalize_lang(lang)
    """HTML completo autosufficiente dal modello grafo (offline)."""

    verdict = model.get("verdict") if isinstance(model.get("verdict"), Mapping) else {}
    raw_verdict = str(verdict.get("verdict") or "n/d")
    color = _VERDICT_COLORS.get(raw_verdict, "#5d6d7e")
    types = sorted(
        {str(n.get("type")) for n in _values(model.get("nodes")) if isinstance(n, Mapping)}
    )
    type_options = "".join(
        f'<option value="{_esc(t)}">{_esc(t)}</option>' for t in types
    )
    reasons = "".join(
        f"<li>{_esc(r)}</li>" for r in _values(verdict.get("reasons"))
    )
    findings_rows = "".join(
        "<tr>"
        f"<td>{_esc(f.get('target'))}</td><td><code>{_esc(f.get('code'))}</code></td>"
        f"<td>{_esc(f.get('severity'))}</td>"
        f"<td>{_esc(f.get('points') if f.get('points') is not None else '')}</td>"
        f"<td>{_esc(f.get('detail'))}</td><td>{_esc(f.get('source'))}</td></tr>"
        for f in _values(model.get("findings"))
        if isinstance(f, Mapping)
    ) or '<tr><td colspan="6" class="muted">Nessun finding.</td></tr>'
    timeline_rows = "".join(
        "<tr>"
        f"<td>{_esc(e.get('date'))}</td><td>{_esc(e.get('label'))}</td>"
        f"<td>{_esc(e.get('target'))}</td><td>{_esc(e.get('source'))}</td>"
        f"<td>{_esc(e.get('confidence'))}</td></tr>"
        for e in _values(model.get("timeline"))
        if isinstance(e, Mapping)
    ) or '<tr><td colspan="5" class="muted">Nessun evento datato da evidenze.</td></tr>'
    evidence_items = "".join(
        "<li>"
        f"{_esc(e.get('target'))}: manifest <code>{_esc(e.get('manifest'))}</code> "
        f"SHA-256 <code>{_esc(e.get('manifest_sha256'))}</code>"
        + (f" · bundle <code>{_esc(e.get('bundle_dir'))}</code>" if e.get("bundle_dir") else "")
        + (f" · screenshot: {_esc(e.get('screenshot'))}" if e.get("screenshot") else "")
        + "</li>"
        for e in _values(model.get("evidence"))
        if isinstance(e, Mapping)
    )
    ai_block = ""
    if model.get("ai"):
        ai_text = json.dumps(model["ai"], indent=2, ensure_ascii=False, default=str)
        ai_block = (
            "<h2>Sintesi AI (separata, consultiva)</h2>"
            '<section class="card"><p class="muted">L\'AI spiega/propone: '
            "punteggio e verdetto restano calcolati dalle regole.</p>"
            f"<pre>{_esc(ai_text)}</pre></section>"
        )
    notes = "".join(f"<li>{_esc(n)}</li>" for n in _values(model.get("notes")))
    model_json = json.dumps(model, ensure_ascii=False, default=str).replace(
        "<", "\\u003c"
    )
    headings = {k: (v if lang == "en" else k) for k, v in {"Finding": "Findings", "Dettaglio nodo": "Node detail", "Note e limiti": "Notes and limits", "Grafo target, entità e correlazioni": "Graph of targets, entities and correlations"}.items()}
    skip_word = "Skip to content" if lang == "en" else "Salta al contenuto"
    verdict_word = "Verdict" if lang == "en" else "Verdetto"
    score_word = "score" if lang == "en" else "punteggio"
    meta_bits = [
        f"Tipo: {_esc(model.get('kind'))}",
        f"Generato: {_esc(model.get('generated_at'))}",
    ]
    if model.get("case_ref"):
        meta_bits.append(f"Caso: {_esc(model.get('case_ref'))}")
    if model.get("analyst"):
        meta_bits.append(f"Analista: {_esc(model.get('analyst'))}")
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(model.get('title') or 'Rapporto osintr')}</title>
<style>{_CSS}</style>
</head>
<body>
<a class="skip" href="#contenuto">{skip_word}</a>
<main id="contenuto" tabindex="-1">
<h1>{_esc(model.get('title') or 'Rapporto osintr')}</h1>
<p class="muted">{' · '.join(meta_bits)} · file unico offline, nessuna risorsa esterna</p>
<section class="verdict" aria-label="Verdetto complessivo" style="border-left-color:{color}">
<strong>{verdict_word}: {_esc(verdict_label(raw_verdict, lang))}</strong>
{f"({score_word} {_esc(verdict.get('score'))})" if verdict.get('score') is not None else ''}
<ul>{reasons}</ul>
</section>
<h2>{headings["Grafo target, entità e correlazioni"]}</h2>
<div class="controls" role="search" aria-label="Filtri grafo">
<label>Tipo <select id="filter-type"><option value="">tutti</option>{type_options}</select></label>
<label>Forza arco <select id="filter-strength"><option value="">tutte</option>
<option value="strong">forte (strong)</option><option value="forte">forte</option>
<option value="weak">debole (weak)</option><option value="debole">debole</option></select></label>
<label>Cerca nodo <input id="search" type="search" placeholder="nome, dominio, wallet…"></label>
</div>
<section class="card">{_graph_svg(model)}
<div class="legend">
<span><span class="dot" style="background:#2456a6"></span>target</span>
<span><span class="dot" style="background:#5d6d7e"></span>entità</span>
<span><span class="dot" style="background:#7d3c98"></span>identificatore condiviso</span>
<span><span class="dot" style="background:#1e8e4f"></span>{verdict_label("PULITO", lang)}</span>
<span><span class="dot" style="background:#c98a00"></span>{verdict_label("DA VERIFICARE", lang)}</span>
<span><span class="dot" style="background:#d35400"></span>{verdict_label("SOSPETTO", lang)}</span>
<span><span class="dot" style="background:#c0392b"></span>{verdict_label("ALTO RISCHIO", lang)}</span>
<span>linea continua viola = correlazione forte · tratteggiata = debole/provenienza</span>
</div></section>
<h2>{headings["Dettaglio nodo"]}</h2>
<section class="card"><p id="status" class="sr-only" role="status" aria-live="polite"></p><div id="detail" aria-live="polite">Tocca un nodo del grafo per vedere tipo, verdetto, ragioni, provenienza e collegamenti.</div></section>
<h2>{headings["Finding"]}</h2>
<section class="card"><table><caption>Finding registrati</caption><thead><tr><th scope="col">Target</th><th scope="col">Codice</th><th scope="col">Severità</th><th scope="col">Punti</th><th scope="col">Dettaglio</th><th scope="col">Fonte</th></tr></thead>
<tbody>{findings_rows}</tbody></table></section>
<h2>Timeline (solo date da evidenze)</h2>
<section class="card"><table><caption>Eventi datati da evidenze</caption><thead><tr><th scope="col">Data</th><th scope="col">Evento</th><th scope="col">Target</th><th scope="col">Fonte</th><th scope="col">Confidenza</th></tr></thead>
<tbody>{timeline_rows}</tbody></table></section>
{ai_block}
{f'<h2>Prove (bundle e hash)</h2><section class="card"><ul>{evidence_items}</ul></section>' if evidence_items else ''}
<h2>{headings["Note e limiti"]}</h2>
<section class="card"><ul>{notes}</ul></section>
</main>
<script type="application/json" id="model-data">{model_json}</script>
<script>{_JS}</script>
</body>
</html>
"""


__all__ = ["render_html_report"]
