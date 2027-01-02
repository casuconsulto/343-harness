//! Catalog probe status surface: `/probe` page + `/api/probe/*`
//! read endpoints (oz 2027-01-02). Behind the harness gate
//! (harness:shell:use session); these handlers additionally require
//! the operator bearer like every /api/* route. Read-only: the
//! runner writes, this surface reports. Empty (no sweep yet) vs
//! unavailable (store unreadable) vs substituted stay distinct.

use crate::server::{check_auth, AppState};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use router::probe::ProbeStore;
use serde_json::{json, Value};
use std::collections::HashMap;

fn store() -> Result<Option<ProbeStore>, String> {
    let path = router::ledger::default_ledger_path(None);
    if !path.exists() {
        return Ok(None);
    }
    ProbeStore::open_read_only(&path).map(Some).map_err(|e| e.to_string())
}

fn envelope(state: &str, data: Value) -> Response {
    Json(json!({
        "state": state, "source": "343-harness catalog probe store",
        "fetched_at": chrono::Utc::now().to_rfc3339(), "data": data,
    })).into_response()
}

pub async fn handle_probe_page() -> Html<&'static str> {
    Html(PROBE_HTML)
}

pub async fn handle_probe_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &state.api_token) { return r; }
    match store() {
        Ok(None) => envelope("empty", json!({"run": null, "counts": null})),
        Ok(Some(s)) => match s.latest_run() {
            Ok(Some(run)) => {
                let counts = s.counts(run["id"].as_str().unwrap_or("")).unwrap_or(json!({}));
                envelope("ok", json!({"run": run, "counts": counts}))
            }
            Ok(None) => envelope("empty", json!({"run": null, "counts": null})),
            Err(e) => (StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"state": "unavailable", "error": e.to_string()}))).into_response(),
        },
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"state": "unavailable", "error": e}))).into_response(),
    }
}

pub async fn handle_probe_report(
    State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &state.api_token) { return r; }
    let limit: usize = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(500);
    match store() {
        Ok(None) => envelope("empty", json!({"profiles": [], "tags": []})),
        Ok(Some(s)) => {
            let profiles = s.report(limit).unwrap_or_default();
            let tags = s.list_tags(None, false).unwrap_or_default();
            envelope(if profiles.is_empty() { "empty" } else { "ok" },
                json!({"profiles": profiles, "tags": tags}))
        }
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"state": "unavailable", "error": e}))).into_response(),
    }
}

pub async fn handle_probe_answer(
    State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&headers, &state.api_token) { return r; }
    let (Some(run), Some(model), Some(prompt)) =
        (q.get("run"), q.get("model"), q.get("prompt")) else {
        return (StatusCode::BAD_REQUEST,
            Json(json!({"error": "run, model, prompt required"}))).into_response();
    };
    match store() {
        Ok(None) => envelope("empty", json!({"attempts": []})),
        Ok(Some(s)) => {
            let attempts = s.answer(run, model, prompt).unwrap_or_default();
            envelope(if attempts.is_empty() { "empty" } else { "ok" },
                json!({"attempts": attempts}))
        }
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"state": "unavailable", "error": e}))).into_response(),
    }
}

const PROBE_HTML: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>catalog probe — 343 harness</title>
<style>
:root{color-scheme:dark light}
body{font-family:ui-monospace,monospace;margin:0;padding:1rem;max-width:72rem;margin-inline:auto;line-height:1.45}
h1{font-size:1.2rem} h2{font-size:1rem;margin:.2rem 0}
details{border:1px solid #8884;border-radius:.5rem;padding:.6rem .8rem;margin:.6rem 0}
summary{cursor:pointer;font-weight:700}
.counts{display:flex;flex-wrap:wrap;gap:.5rem}
.count{border:1px solid #8886;border-radius:.5rem;padding:.4rem .7rem;min-width:7rem}
.count b{display:block;font-size:1.3rem}
table{border-collapse:collapse;width:100%;font-size:.82rem}
th,td{border-bottom:1px solid #8883;padding:.3rem .4rem;text-align:left;vertical-align:top;word-break:break-word}
.tag{display:inline-block;border:1px solid #8888;border-radius:1rem;padding:.05rem .45rem;margin:.1rem;font-size:.75rem}
.tag .src{opacity:.75}
button{font:inherit;padding:.5rem 1rem;min-height:2.75rem;border-radius:.5rem;cursor:pointer}
pre{white-space:pre-wrap;word-break:break-word;border:1px solid #8884;border-radius:.5rem;padding:.6rem;max-height:20rem;overflow:auto}
.muted{opacity:.75}.pager{display:flex;gap:.5rem;align-items:center;margin:.5rem 0}
input{font:inherit;padding:.5rem;width:100%;box-sizing:border-box;border-radius:.5rem}
</style></head><body>
<h1>catalog probe</h1>
<p class="muted" id="fresh">loading…</p>
<details open><summary>sweep status</summary><div id="status">loading…</div></details>
<details open><summary>model profiles <span id="pcount"></span></summary>
<input id="filter" type="search" placeholder="filter model / family / tag" aria-label="filter profiles">
<div class="pager"><button id="prev">prev</button><span id="page"></span><button id="next">next</button></div>
<div id="profiles">loading…</div></details>
<details><summary>attempt drill-down</summary><div id="drill">pick “answers” on a model row.</div></details>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let profiles=[],tagsByModel={},runId=null,page=0;const PER=25;
async function get(u){const r=await fetch(u);if(!r.ok)throw new Error(u+" http "+r.status);return r.json()}
function renderStatus(d){
  if(d.state==="empty"){$("status").innerHTML="<p>◇ empty — no sweep recorded yet.</p>";return}
  if(d.state==="unavailable"){$("status").innerHTML="<p>✕ unavailable — probe store unreadable.</p>";return}
  const run=d.data.run,c=d.data.counts;runId=run.id;
  const quota=run.config?.daily_quota_per_entry??"—";
  $("status").innerHTML=
   `<p>run <b>${esc(run.id)}</b> · status <b>${esc(run.status)}</b> · phase ${esc(run.checkpoint?.phase??"—")}
    · prompt-set ${esc(run.prompt_set_version)} · catalog hash ${esc(run.catalog_hash)}
    · quota guard ${esc(quota)}/entry/day${(run.checkpoint?.quota_stopped_families?.length)?" · quota-stopped: "+esc(run.checkpoint.quota_stopped_families.join(", ")):""}</p>
    <div class="counts">
    ${[["catalog",c.catalog],["answered",c.answered],["deep-profiled",c.deep_profiled],
       ["dead after revisit",c.dead_after_revisit],["substituted",c.substituted],["attempts",c.attempts]]
      .map(([k,v])=>`<div class="count"><b>${esc(v)}</b>${esc(k)}</div>`).join("")}
    </div>`;
}
function filtered(){
  const q=$("filter").value.toLowerCase();
  return profiles.filter(p=>!q||p.model.toLowerCase().includes(q)||p.family.toLowerCase().includes(q)
    ||(tagsByModel[p.model]||[]).some(t=>t.tag.toLowerCase().includes(q)));
}
function renderProfiles(){
  const rows=filtered(),pages=Math.max(1,Math.ceil(rows.length/PER));
  page=Math.min(page,pages-1);
  $("page").textContent=`page ${page+1} / ${pages} (${rows.length} models)`;
  $("pcount").textContent=`(${profiles.length})`;
  if(!rows.length){$("profiles").innerHTML="<p>◇ empty — no profiles match.</p>";return}
  $("profiles").innerHTML="<table><thead><tr><th>model</th><th>family</th><th>reliability</th>"+
   "<th>p50 / p95 ms</th><th>scores</th><th>tags [source]</th><th></th></tr></thead><tbody>"+
   rows.slice(page*PER,(page+1)*PER).map(p=>{
     const scores=Object.entries(p.scores||{}).map(([k,v])=>`${esc(k)} ${Number(v).toFixed(2)}`).join("<br>")||"—";
     const tags=(tagsByModel[p.model]||[]).map(t=>
       `<span class="tag">${esc(t.tag)} <span class="src">[${esc(t.source)}]</span></span>`).join("")||"—";
     const mark=p.reliability>=0.9?"●":p.reliability>=0.5?"◐":"○";
     return `<tr><td>${mark} ${esc(p.model)}</td><td>${esc(p.family)}</td>
      <td>${(p.reliability*100).toFixed(0)}% (${p.ok}/${p.attempts})</td>
      <td>${esc(p.p50_ms??"—")} / ${esc(p.p95_ms??"—")}</td><td>${scores}</td><td>${tags}</td>
      <td><button data-model="${esc(p.model)}" class="ans">answers</button></td></tr>`}).join("")+
   "</tbody></table>";
  document.querySelectorAll(".ans").forEach(b=>b.onclick=()=>drill(b.dataset.model));
}
async function drill(model){
  $("drill").innerHTML="loading "+esc(model)+"…";
  const prompts=["liveness","structured-json","tool-call","reasoning","code","format","vision","long-context"];
  let html=`<h2>${esc(model)}</h2>`;
  for(const prompt of prompts){
    try{
      const d=await get(`/api/probe/answer?run=${encodeURIComponent(runId)}&model=${encodeURIComponent(model)}&prompt=${prompt}`);
      for(const a of d.data.attempts){
        html+=`<details><summary>${esc(prompt)} try ${a.try_no} — ${a.substituted?"⇄ substituted":a.error_class==="ok"?"● ok":"✕ "+esc(a.error_class)}
          · score ${a.score??"—"} · ${a.latency_ms??"—"} ms · entry ${esc(a.pool_entry??"—")} · served ${esc(a.served_model??"—")}</summary>
          <p class="muted">${esc(a.detail)}</p><pre>${esc(a.answer_text)||"(no answer text)"}</pre></details>`;
      }
    }catch(e){html+=`<p>✕ ${esc(prompt)} unavailable: ${esc(e.message)}</p>`}
  }
  $("drill").innerHTML=html;
  document.querySelectorAll("details")[2].open=true;
}
async function load(){
  try{
    const s=await get("/api/probe/status");renderStatus(s);
    const r=await get("/api/probe/report?limit=1000");
    profiles=r.data.profiles||[];tagsByModel={};
    for(const t of r.data.tags||[])(tagsByModel[t.model]??=[]).push(t);
    renderProfiles();
    $("fresh").textContent="fetched "+new Date().toLocaleTimeString()+" · state "+s.state+" / "+r.state;
  }catch(e){$("fresh").textContent="✕ unavailable: "+e.message}
}
$("filter").oninput=()=>{page=0;renderProfiles()};
$("prev").onclick=()=>{page=Math.max(0,page-1);renderProfiles()};
$("next").onclick=()=>{page++;renderProfiles()};
load();setInterval(load,30000);
</script></body></html>"#;
