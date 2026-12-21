//! Embeddings + rerank capability (oz 2026-12-21): core contracts
//! and per-provider adapters. Core worries about texts, role,
//! dimensions, ordering; adapters translate role/dialect. Provider
//! shapes never leak into core. Design:
//! docs/provider-adapters-and-embeddings-audit-2026-12-21.md

use crate::adapters::RateLimitSnapshot;
use crate::config::PoolEntry;
use crate::error::ProviderError;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmbedRole {
    Document,
    Query,
}

impl EmbedRole {
    pub fn parse(s: Option<&str>) -> Self {
        match s {
            Some(v) if v.eq_ignore_ascii_case("query") => EmbedRole::Query,
            _ => EmbedRole::Document,
        }
    }
    fn gemini_task_type(&self) -> &'static str {
        match self {
            EmbedRole::Document => "RETRIEVAL_DOCUMENT",
            EmbedRole::Query => "RETRIEVAL_QUERY",
        }
    }
    fn cohere_input_type(&self) -> &'static str {
        match self {
            EmbedRole::Document => "search_document",
            EmbedRole::Query => "search_query",
        }
    }
    fn nvidia_input_type(&self) -> &'static str {
        match self {
            EmbedRole::Document => "passage",
            EmbedRole::Query => "query",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EmbedRequest {
    pub texts: Vec<String>,
    pub role: EmbedRole,
    pub dimensions: Option<usize>,
    /// Explicit model pin. Never silently substituted: an entry
    /// that cannot serve this exact model is skipped by routing.
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmbedResponse {
    pub vectors: Vec<Vec<f32>>,
    pub model: String,
    pub dimensions: usize,
    pub input_tokens: Option<usize>,
    #[serde(skip)]
    pub rate_limit: Option<RateLimitSnapshot>,
}

#[derive(Debug, Clone)]
pub struct RerankRequest {
    pub query: String,
    pub documents: Vec<String>,
    pub top_n: Option<usize>,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RerankHit {
    pub index: usize,
    pub relevance_score: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RerankResponse {
    pub results: Vec<RerankHit>,
    pub model: String,
    #[serde(skip)]
    pub rate_limit: Option<RateLimitSnapshot>,
}

/// Which adapter serves an entry's embed/rerank calls. Chat protocol
/// mostly decides; cohere chat rides openai protocol but its
/// embed/rerank are native shapes, keyed by entry name/base_url.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityDialect {
    Gemini,
    Cohere,
    OpenAi,
    Ollama,
    Unsupported,
}

pub fn dialect_for(entry: &PoolEntry) -> CapabilityDialect {
    let name = entry.name.to_lowercase();
    let base = entry.base_url.to_lowercase();
    if entry.protocol == "gemini" || name.starts_with("gemini") {
        CapabilityDialect::Gemini
    } else if name.starts_with("cohere") || base.contains("cohere.com") {
        CapabilityDialect::Cohere
    } else if entry.protocol == "ollama" {
        CapabilityDialect::Ollama
    } else if entry.protocol == "openai" || entry.protocol == "cloudflare" {
        CapabilityDialect::OpenAi
    } else {
        CapabilityDialect::Unsupported
    }
}

pub fn default_embed_model(entry: &PoolEntry) -> Option<String> {
    if !entry.embed_model.trim().is_empty() {
        return Some(entry.embed_model.trim().to_string());
    }
    match dialect_for(entry) {
        CapabilityDialect::Gemini => Some("gemini-embedding-001".to_string()),
        CapabilityDialect::Cohere => Some("embed-v5.0-fast".to_string()),
        CapabilityDialect::Ollama => Some("nomic-embed-text".to_string()),
        // OpenAI-shape entries (nvidia, openrouter, groq...) must pin
        // embed_model in config: no safe universal default, and
        // nvidia stays gated by the capability flag regardless.
        _ => None,
    }
}

pub fn default_rerank_model(entry: &PoolEntry) -> Option<String> {
    if !entry.rerank_model.trim().is_empty() {
        return Some(entry.rerank_model.trim().to_string());
    }
    match dialect_for(entry) {
        CapabilityDialect::Cohere => Some("rerank-v5.0-fast".to_string()),
        _ => None,
    }
}

#[async_trait]
pub trait EmbedAdapter: Send + Sync {
    async fn embed(
        &self,
        client: &reqwest::Client,
        entry: &PoolEntry,
        api_key: Option<&str>,
        model: &str,
        req: &EmbedRequest,
    ) -> Result<EmbedResponse, ProviderError>;
}

#[async_trait]
pub trait RerankAdapter: Send + Sync {
    async fn rerank(
        &self,
        client: &reqwest::Client,
        entry: &PoolEntry,
        api_key: Option<&str>,
        model: &str,
        req: &RerankRequest,
    ) -> Result<RerankResponse, ProviderError>;
}

fn http_error(status: u16, retry_after: Option<u64>, text: String) -> ProviderError {
    let lower = text.to_lowercase();
    if status == 429 || lower.contains("resource_exhausted") || lower.contains("quota") {
        ProviderError::RateLimitOrQuota { status, retry_after, message: text }
    } else if status >= 500 {
        ProviderError::ServerFault { status, message: text }
    } else if status == 401 || status == 403 {
        ProviderError::AuthOrBilling { status, message: text }
    } else if status == 400 {
        ProviderError::BadRequest { status, message: text }
    } else {
        // 404 etc: failover-clean (nvidia gated endpoints 404 today;
        // routing must move on, never crash the request).
        ProviderError::Other(format!("HTTP {}: {}", status, text.chars().take(300).collect::<String>()))
    }
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    api_key: Option<&str>,
    key_header: &str,
    entry: &PoolEntry,
    body: &Value,
) -> Result<Value, ProviderError> {
    let mut req = client.post(url).json(body).timeout(entry.request_timeout());
    if let Some(key) = api_key {
        req = if key_header == "authorization" {
            req.bearer_auth(key)
        } else {
            req.header(key_header, key)
        };
    }
    for (k, v) in &entry.extra_headers {
        req = req.header(k, v);
    }
    let res = req.send().await.map_err(|e| ProviderError::Network {
        message: e.to_string(),
    })?;
    let status = res.status().as_u16();
    let retry_after = res
        .headers()
        .get("retry-after")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    if !res.status().is_success() {
        let text = res.text().await.unwrap_or_default();
        return Err(http_error(status, retry_after, text));
    }
    res.json().await.map_err(|e| ProviderError::Other(e.to_string()))
}

fn vectors_from(values: Vec<Vec<f32>>, model: &str, expect: usize) -> Result<EmbedResponse, ProviderError> {
    if values.len() != expect || values.iter().any(|v| v.is_empty()) {
        return Err(ProviderError::Other(format!(
            "embed: expected {} vectors, got {}",
            expect,
            values.len()
        )));
    }
    let dimensions = values.first().map(|v| v.len()).unwrap_or(0);
    Ok(EmbedResponse {
        vectors: values,
        model: model.to_string(),
        dimensions,
        input_tokens: None,
        rate_limit: None,
    })
}

fn parse_f32_vec(v: &Value) -> Option<Vec<f32>> {
    v.as_array()?.iter().map(|x| x.as_f64().map(|f| f as f32)).collect()
}

// ---------- gemini ----------

pub struct GeminiEmbedAdapter;

pub fn gemini_embed_body(model: &str, req: &EmbedRequest) -> Value {
    json!({
        "requests": req.texts.iter().map(|text| {
            let mut r = json!({
                "model": format!("models/{}", model),
                "content": { "parts": [{ "text": text }] },
                "taskType": req.role.gemini_task_type(),
            });
            if let Some(d) = req.dimensions {
                r["outputDimensionality"] = json!(d);
            }
            r
        }).collect::<Vec<_>>()
    })
}

pub fn parse_gemini_embed(data: &Value, model: &str, expect: usize) -> Result<EmbedResponse, ProviderError> {
    let values: Vec<Vec<f32>> = data
        .get("embeddings")
        .and_then(|e| e.as_array())
        .map(|arr| arr.iter().filter_map(|e| e.get("values").and_then(parse_f32_vec)).collect())
        .unwrap_or_default();
    vectors_from(values, model, expect)
}

#[async_trait]
impl EmbedAdapter for GeminiEmbedAdapter {
    async fn embed(&self, client: &reqwest::Client, entry: &PoolEntry, api_key: Option<&str>, model: &str, req: &EmbedRequest) -> Result<EmbedResponse, ProviderError> {
        let base = entry.resolved_base_url();
        let base = base.trim_end_matches('/');
        let url = format!("{}/models/{}:batchEmbedContents", base, model);
        // 25/batch, proven shape from casu rag.
        let mut all = Vec::new();
        for chunk in req.texts.chunks(25) {
            let sub = EmbedRequest { texts: chunk.to_vec(), ..req.clone() };
            let data = post_json(client, &url, api_key, "x-goog-api-key", entry, &gemini_embed_body(model, &sub)).await?;
            all.extend(parse_gemini_embed(&data, model, chunk.len())?.vectors);
        }
        vectors_from(all, model, req.texts.len())
    }
}

// ---------- cohere ----------

pub struct CohereAdapter;

pub fn cohere_embed_body(model: &str, req: &EmbedRequest) -> Value {
    let mut body = json!({
        "model": model,
        "texts": req.texts,
        "input_type": req.role.cohere_input_type(),
        "embedding_types": ["float"],
    });
    if let Some(d) = req.dimensions {
        body["output_dimension"] = json!(d);
    }
    body
}

pub fn parse_cohere_embed(data: &Value, model: &str, expect: usize) -> Result<EmbedResponse, ProviderError> {
    let values: Vec<Vec<f32>> = data
        .get("embeddings")
        .and_then(|e| e.get("float"))
        .and_then(|f| f.as_array())
        .map(|arr| arr.iter().filter_map(parse_f32_vec).collect())
        .unwrap_or_default();
    let mut resp = vectors_from(values, model, expect)?;
    resp.input_tokens = data
        .get("meta")
        .and_then(|m| m.get("billed_units"))
        .and_then(|b| b.get("input_tokens"))
        .and_then(|v| v.as_u64())
        .map(|v| v as usize);
    Ok(resp)
}

pub fn cohere_rerank_body(model: &str, req: &RerankRequest) -> Value {
    let mut body = json!({
        "model": model,
        "query": req.query,
        "documents": req.documents,
    });
    if let Some(n) = req.top_n {
        body["top_n"] = json!(n);
    }
    body
}

pub fn parse_cohere_rerank(data: &Value, model: &str) -> Result<RerankResponse, ProviderError> {
    let results: Vec<RerankHit> = data
        .get("results")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|h| {
                    Some(RerankHit {
                        index: h.get("index")?.as_u64()? as usize,
                        relevance_score: h.get("relevance_score")?.as_f64()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if results.is_empty() {
        return Err(ProviderError::Other("rerank: empty results".to_string()));
    }
    Ok(RerankResponse { results, model: model.to_string(), rate_limit: None })
}

fn cohere_base(entry: &PoolEntry) -> String {
    // Chat entry base is the openai-compat root; embed/rerank live
    // on the native v2 root.
    let base = entry.resolved_base_url();
    let base = base.trim_end_matches('/');
    if base.contains("cohere.com") {
        "https://api.cohere.com/v2".to_string()
    } else {
        base.to_string()
    }
}

#[async_trait]
impl EmbedAdapter for CohereAdapter {
    async fn embed(&self, client: &reqwest::Client, entry: &PoolEntry, api_key: Option<&str>, model: &str, req: &EmbedRequest) -> Result<EmbedResponse, ProviderError> {
        let url = format!("{}/embed", cohere_base(entry));
        let mut all = Vec::new();
        let mut tokens = 0usize;
        for chunk in req.texts.chunks(96) {
            let sub = EmbedRequest { texts: chunk.to_vec(), ..req.clone() };
            let data = post_json(client, &url, api_key, "authorization", entry, &cohere_embed_body(model, &sub)).await?;
            let resp = parse_cohere_embed(&data, model, chunk.len())?;
            tokens += resp.input_tokens.unwrap_or(0);
            all.extend(resp.vectors);
        }
        let mut resp = vectors_from(all, model, req.texts.len())?;
        resp.input_tokens = Some(tokens);
        Ok(resp)
    }
}

#[async_trait]
impl RerankAdapter for CohereAdapter {
    async fn rerank(&self, client: &reqwest::Client, entry: &PoolEntry, api_key: Option<&str>, model: &str, req: &RerankRequest) -> Result<RerankResponse, ProviderError> {
        let url = format!("{}/rerank", cohere_base(entry));
        let data = post_json(client, &url, api_key, "authorization", entry, &cohere_rerank_body(model, req)).await?;
        parse_cohere_rerank(&data, model)
    }
}

// ---------- openai-compatible (nvidia gated, openrouter) ----------

pub struct OpenAiEmbedAdapter;

pub fn openai_embed_body(entry: &PoolEntry, model: &str, req: &EmbedRequest) -> Value {
    let mut body = json!({
        "model": model,
        "input": req.texts,
        "encoding_format": "float",
    });
    if let Some(d) = req.dimensions {
        body["dimensions"] = json!(d);
    }
    // nvidia dialect: role + truncate are required fields there.
    if entry.base_url.contains("nvidia.com") || entry.name.to_lowercase().starts_with("nvidia") {
        body["input_type"] = json!(req.role.nvidia_input_type());
        body["truncate"] = json!("END");
    }
    body
}

pub fn parse_openai_embed(data: &Value, model: &str, expect: usize) -> Result<EmbedResponse, ProviderError> {
    let mut rows: Vec<(usize, Vec<f32>)> = data
        .get("data")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .enumerate()
                .filter_map(|(i, row)| {
                    let idx = row.get("index").and_then(|v| v.as_u64()).unwrap_or(i as u64) as usize;
                    Some((idx, row.get("embedding").and_then(parse_f32_vec)?))
                })
                .collect()
        })
        .unwrap_or_default();
    rows.sort_by_key(|(i, _)| *i);
    let values: Vec<Vec<f32>> = rows.into_iter().map(|(_, v)| v).collect();
    let mut resp = vectors_from(values, model, expect)?;
    resp.input_tokens = data
        .get("usage")
        .and_then(|u| u.get("prompt_tokens").or_else(|| u.get("total_tokens")))
        .and_then(|v| v.as_u64())
        .map(|v| v as usize);
    if let Some(m) = data.get("model").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        resp.model = m.to_string();
    }
    Ok(resp)
}

#[async_trait]
impl EmbedAdapter for OpenAiEmbedAdapter {
    async fn embed(&self, client: &reqwest::Client, entry: &PoolEntry, api_key: Option<&str>, model: &str, req: &EmbedRequest) -> Result<EmbedResponse, ProviderError> {
        let base = entry.resolved_base_url();
        let base = base.trim_end_matches('/');
        let url = if base.ends_with("/v1") {
            format!("{}/embeddings", base)
        } else {
            format!("{}/v1/embeddings", base)
        };
        let data = post_json(client, &url, api_key, "authorization", entry, &openai_embed_body(entry, model, req)).await?;
        parse_openai_embed(&data, model, req.texts.len())
    }
}

// ---------- ollama local ----------

pub struct OllamaEmbedAdapter;

pub fn parse_ollama_embed(data: &Value, model: &str, expect: usize) -> Result<EmbedResponse, ProviderError> {
    let values: Vec<Vec<f32>> = data
        .get("embeddings")
        .and_then(|e| e.as_array())
        .map(|arr| arr.iter().filter_map(parse_f32_vec).collect())
        .unwrap_or_default();
    vectors_from(values, model, expect)
}

#[async_trait]
impl EmbedAdapter for OllamaEmbedAdapter {
    async fn embed(&self, client: &reqwest::Client, entry: &PoolEntry, _api_key: Option<&str>, model: &str, req: &EmbedRequest) -> Result<EmbedResponse, ProviderError> {
        let base = entry.resolved_base_url();
        let url = format!("{}/api/embed", base.trim_end_matches('/'));
        let body = json!({ "model": model, "input": req.texts });
        let data = post_json(client, &url, None, "authorization", entry, &body).await?;
        parse_ollama_embed(&data, model, req.texts.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::generate_sample_config;

    fn entry(name: &str, protocol: &str, base: &str) -> PoolEntry {
        let mut e = generate_sample_config().pool.remove(0);
        e.name = name.into();
        e.protocol = protocol.into();
        e.base_url = base.into();
        e
    }

    fn req(role: EmbedRole) -> EmbedRequest {
        EmbedRequest {
            texts: vec!["a".into(), "b".into()],
            role,
            dimensions: Some(256),
            model: None,
        }
    }

    #[test]
    fn dialect_and_gate() {
        let mut nv = entry("nvidia", "openai", "https://integrate.api.nvidia.com/v1");
        assert_eq!(dialect_for(&nv), CapabilityDialect::OpenAi);
        // activation gate: no capability opt-in, no routing.
        assert!(!nv.supports_capability("embed"));
        assert!(nv.supports_capability("chat"));
        nv.capabilities = vec!["embed".into()];
        assert!(nv.supports_capability("embed"));
        // openai-shape entries need an explicit embed model pin.
        assert!(default_embed_model(&nv).is_none());
        nv.embed_model = "nvidia/nemotron-3.5-embed-1b".into();
        assert_eq!(default_embed_model(&nv).unwrap(), "nvidia/nemotron-3.5-embed-1b");

        let co = entry("cohere", "openai", "https://api.cohere.com/compatibility/v1");
        assert_eq!(dialect_for(&co), CapabilityDialect::Cohere);
        assert_eq!(cohere_base(&co), "https://api.cohere.com/v2");
        let ge = entry("gemini-7", "gemini", "https://generativelanguage.googleapis.com/v1beta");
        assert_eq!(default_embed_model(&ge).unwrap(), "gemini-embedding-001");
    }

    #[test]
    fn gemini_body_and_parse() {
        let body = gemini_embed_body("gemini-embedding-001", &req(EmbedRole::Query));
        assert_eq!(body["requests"][0]["taskType"], "RETRIEVAL_QUERY");
        assert_eq!(body["requests"][0]["outputDimensionality"], 256);
        let data = json!({"embeddings":[{"values":[0.1,0.2]},{"values":[0.3,0.4]}]});
        let resp = parse_gemini_embed(&data, "gemini-embedding-001", 2).unwrap();
        assert_eq!(resp.dimensions, 2);
        assert!(parse_gemini_embed(&data, "m", 3).is_err());
    }

    #[test]
    fn cohere_body_and_parse() {
        let body = cohere_embed_body("embed-v5.0-fast", &req(EmbedRole::Document));
        assert_eq!(body["input_type"], "search_document");
        assert_eq!(body["output_dimension"], 256);
        let data = json!({
            "embeddings": {"float": [[0.1,0.2],[0.3,0.4]]},
            "meta": {"billed_units": {"input_tokens": 7}}
        });
        let resp = parse_cohere_embed(&data, "embed-v5.0-fast", 2).unwrap();
        assert_eq!(resp.input_tokens, Some(7));

        let rb = cohere_rerank_body("rerank-v5.0-fast", &RerankRequest {
            query: "q".into(), documents: vec!["d1".into(), "d2".into()],
            top_n: Some(1), model: None,
        });
        assert_eq!(rb["top_n"], 1);
        let rr = parse_cohere_rerank(
            &json!({"results":[{"index":1,"relevance_score":0.9}]}),
            "rerank-v5.0-fast",
        ).unwrap();
        assert_eq!(rr.results[0].index, 1);
    }

    #[test]
    fn openai_nvidia_dialect_and_parse_order() {
        let nv = entry("nvidia", "openai", "https://integrate.api.nvidia.com/v1");
        let body = openai_embed_body(&nv, "nvidia/nemotron-3.5-embed-1b", &req(EmbedRole::Document));
        assert_eq!(body["input_type"], "passage");
        assert_eq!(body["truncate"], "END");
        // out-of-order rows are reordered by index.
        let data = json!({"model":"m","data":[
            {"index":1,"embedding":[0.3,0.4]},
            {"index":0,"embedding":[0.1,0.2]}
        ],"usage":{"total_tokens":5}});
        let resp = parse_openai_embed(&data, "m", 2).unwrap();
        assert_eq!(resp.vectors[0], vec![0.1f32, 0.2]);
        assert_eq!(resp.input_tokens, Some(5));
    }

    #[test]
    fn ollama_parse() {
        let data = json!({"embeddings":[[0.1,0.2],[0.3,0.4]]});
        assert_eq!(parse_ollama_embed(&data, "nomic-embed-text", 2).unwrap().dimensions, 2);
    }

    #[test]
    fn http_404_fails_over_clean() {
        // nvidia gated endpoint shape: 404 must classify failover,
        // not fatal client error.
        let err = http_error(404, None, "model not found".into());
        match err.classify(300, 90) {
            crate::error::ErrorAction::Failover { .. } => {}
            other => panic!("expected failover, got {:?}", other),
        }
    }
}
