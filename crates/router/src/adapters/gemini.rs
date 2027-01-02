use super::{CompletionResponse, ProviderAdapter, ProviderRequest, RateLimitSnapshot};
use crate::config::PoolEntry;
use crate::error::ProviderError;
use agy_session::models::{CanonicalMessage, ContentPart, Role, ToolCall};
use async_trait::async_trait;
use serde_json::{json, Value};
use tracing::{debug, warn};

pub struct GeminiAdapter;

/// Gemini function-declaration parameters are an OpenAPI-subset
/// Schema proto, not full JSON Schema: unknown fields are a hard
/// 400 ("Unknown name additionalProperties"), and `type` is a
/// single enum, never a list. Tool schemas in this codebase are
/// authored as JSON Schema (additionalProperties:false, nullable
/// type arrays), so sanitize recursively at the adapter boundary:
/// keep only Schema-proto fields, fold `["x","null"]` into
/// `type:"x", nullable:true`. Found live 2026-12-20: slice-2
/// child tools 400'd every gemini-routed run before first token.
pub(crate) fn sanitize_gemini_schema(schema: &Value) -> Value {
    const ALLOWED: &[&str] = &[
        "type",
        "format",
        "title",
        "description",
        "nullable",
        "default",
        "items",
        "minItems",
        "maxItems",
        "enum",
        "properties",
        "required",
        "minProperties",
        "maxProperties",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "pattern",
        "example",
        "anyOf",
        "propertyOrdering",
    ];
    match schema {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, value) in map {
                if !ALLOWED.contains(&key.as_str()) {
                    continue;
                }
                match key.as_str() {
                    "type" => match value {
                        Value::Array(types) => {
                            let mut nullable = false;
                            let mut chosen = None;
                            for t in types {
                                match t.as_str() {
                                    Some("null") => nullable = true,
                                    Some(other) if chosen.is_none() => {
                                        chosen = Some(other.to_string())
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(chosen) = chosen {
                                out.insert("type".into(), Value::String(chosen));
                            }
                            if nullable {
                                out.insert("nullable".into(), Value::Bool(true));
                            }
                        }
                        _ => {
                            out.insert(key.clone(), value.clone());
                        }
                    },
                    "properties" => {
                        if let Value::Object(props) = value {
                            let sanitized: serde_json::Map<String, Value> = props
                                .iter()
                                .map(|(k, v)| (k.clone(), sanitize_gemini_schema(v)))
                                .collect();
                            out.insert(key.clone(), Value::Object(sanitized));
                        }
                    }
                    "items" | "anyOf" => match value {
                        Value::Array(items) => {
                            out.insert(
                                key.clone(),
                                Value::Array(items.iter().map(sanitize_gemini_schema).collect()),
                            );
                        }
                        _ => {
                            out.insert(key.clone(), sanitize_gemini_schema(value));
                        }
                    },
                    _ => {
                        out.insert(key.clone(), value.clone());
                    }
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Split a `data:<mime>;base64,<payload>` url into (mime, base64 payload).
/// Returns None for anything else — a remote http(s) url has no Gemini
/// inline form (fileData needs a Files API uri), so the caller drops it
/// with a warning instead of inventing bytes.
fn parse_data_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    let mime = meta.split(';').next().filter(|m| !m.is_empty())?;
    if data.is_empty() {
        return None;
    }
    Some((mime, data))
}

/// Canonical parts -> Gemini `parts`. Text passes through verbatim;
/// image_url data: urls become `inlineData` {mimeType, data} with the
/// payload exactly as sent. No resizing, no re-encoding, no added prompt.
fn gemini_parts(msg: &CanonicalMessage) -> Vec<Value> {
    let mut parts = Vec::new();
    for part in msg.content_parts() {
        match part {
            ContentPart::Text { text } => {
                if !text.is_empty() {
                    parts.push(json!({ "text": text }));
                }
            }
            ContentPart::ImageUrl { url } => match parse_data_url(&url) {
                Some((mime, data)) => {
                    parts.push(json!({ "inlineData": { "mimeType": mime, "data": data } }));
                }
                None => {
                    warn!("dropping image_url part with no data: url for gemini");
                }
            },
        }
    }
    parts
}

/// One assistant `functionCall` part. Gemini 3.x issues a part-level
/// `thoughtSignature` alongside each function call and rejects a
/// rebuilt history that omits it (400 "Function call is missing a
/// thought_signature in functionCall parts"), so a captured signature
/// is echoed as the sibling field it arrived as. Absent signature
/// (other providers, older checkpoints) emits exactly the old shape.
fn function_call_part(tc: &ToolCall) -> Value {
    let mut part = json!({
        "functionCall": {
            "name": tc.name,
            "args": tc.arguments_json
        }
    });
    if let Some(signature) = &tc.thought_signature {
        part["thoughtSignature"] = json!(signature);
    }
    part
}

/// Assistant message -> Gemini `parts`: content parts, then one
/// functionCall part per tool call.
pub(crate) fn assistant_parts(msg: &CanonicalMessage) -> Vec<Value> {
    let mut parts = gemini_parts(msg);
    for tc in &msg.tool_calls {
        parts.push(function_call_part(tc));
    }
    parts
}

/// Candidate content parts -> (joined text, tool calls). The
/// part-level `thoughtSignature` is captured onto the call so the
/// next request can echo it (see `function_call_part`).
pub(crate) fn parse_candidate_parts(parts: &[Value]) -> (String, Vec<ToolCall>) {
    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        if let Some(txt) = part.get("text").and_then(|t| t.as_str()) {
            text_parts.push(txt);
        }
        if let Some(fc) = part.get("functionCall") {
            let name = fc
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("unknown")
                .to_string();
            let args = fc.get("args").cloned().unwrap_or(Value::Null);
            let thought_signature = part
                .get("thoughtSignature")
                .and_then(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            tool_calls.push(ToolCall {
                id: format!("call_gem_{}", idx),
                name,
                arguments_json: args,
                thought_signature,
            });
        }
    }
    (text_parts.join("\n"), tool_calls)
}

#[async_trait]
impl ProviderAdapter for GeminiAdapter {
    fn protocol(&self) -> &str {
        "gemini"
    }

    async fn complete(
        &self,
        client: &reqwest::Client,
        entry: &PoolEntry,
        api_key: Option<&str>,
        request: &ProviderRequest<'_>,
    ) -> Result<CompletionResponse, ProviderError> {
        let base = entry.base_url.trim_end_matches('/');
        let url = format!("{}/models/{}:generateContent", base, request.model);

        let mut contents = Vec::new();

        for msg in request.messages {
            match msg.role {
                Role::System => {}
                Role::User => {
                    contents.push(json!({
                        "role": "user",
                        "parts": gemini_parts(msg)
                    }));
                }
                Role::Assistant => {
                    contents.push(json!({
                        "role": "model",
                        "parts": assistant_parts(msg)
                    }));
                }
                Role::Tool => {
                    // Function response in Gemini is sent in user role with functionResponse
                    let parsed_content: Value = serde_json::from_str(&msg.content)
                        .unwrap_or_else(|_| json!({ "output": msg.content }));

                    contents.push(json!({
                        "role": "user",
                        "parts": [{
                            "functionResponse": {
                                "name": msg.tool_call_id.clone().unwrap_or_else(|| "tool_result".to_string()),
                                "response": parsed_content
                            }
                        }]
                    }));
                }
            }
        }

        if contents.is_empty() {
            contents.push(json!({
                "role": "user",
                "parts": [{ "text": "Begin task." }]
            }));
        }

        let mut body = json!({
            "contents": contents,
        });
        if request.temperature.is_some() || request.max_tokens.is_some() {
            let mut gen = json!({});
            if let Some(t) = request.temperature { gen["temperature"] = json!(t); }
            if let Some(mt) = request.max_tokens { gen["maxOutputTokens"] = json!(mt); }
            body["generationConfig"] = gen;
        }

        if !request.system_prompt.is_empty() {
            body["systemInstruction"] = json!({
                "parts": [{ "text": request.system_prompt }]
            });
        }

        if entry.supports_tools && !request.tools.is_empty() {
            let decls: Vec<Value> = request
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "parameters": sanitize_gemini_schema(&t.parameters)
                    })
                })
                .collect();
            body["tools"] = json!([{
                "functionDeclarations": decls
            }]);
        }

        let mut req = client.post(&url).json(&body);
        if let Some(key) = api_key {
            req = req.header("x-goog-api-key", key);
        }

        debug!("Sending Gemini request to {}", url);

        let res = req.send().await.map_err(|e| ProviderError::Network {
            message: e.to_string(),
        })?;

        let status = res.status().as_u16();
        let headers = res.headers().clone();

        if !res.status().is_success() {
            let text = res.text().await.unwrap_or_default();
            let retry_after = headers
                .get("retry-after")
                .and_then(|h| h.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());

            if status == 429
                || text.contains("RESOURCE_EXHAUSTED")
                || text.to_lowercase().contains("quota")
            {
                return Err(ProviderError::RateLimitOrQuota {
                    status,
                    retry_after,
                    message: text,
                });
            } else if status >= 500 {
                return Err(ProviderError::ServerFault {
                    status,
                    message: text,
                });
            } else if status == 401 || status == 403 {
                return Err(ProviderError::AuthOrBilling {
                    status,
                    message: text,
                });
            } else if status == 400 {
                return Err(ProviderError::BadRequest {
                    status,
                    message: text,
                });
            } else {
                return Err(ProviderError::Other(format!("HTTP {}: {}", status, text)));
            }
        }

        let rate_limit = extract_gemini_rate_limits(&headers);
        let res_json: Value = res
            .json()
            .await
            .map_err(|e| ProviderError::Other(e.to_string()))?;

        let served_model = res_json
            .get("modelVersion")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());

        let candidate = res_json
            .get("candidates")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .ok_or_else(|| ProviderError::Other("Empty candidates from Gemini".to_string()))?;

        let (content, tool_calls) = match candidate
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(|p| p.as_array())
        {
            Some(parts) => parse_candidate_parts(parts),
            None => (String::new(), Vec::new()),
        };

        let input_tokens = res_json
            .get("usageMetadata")
            .and_then(|u| u.get("promptTokenCount"))
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);

        let output_tokens = res_json
            .get("usageMetadata")
            .and_then(|u| u.get("candidatesTokenCount"))
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);

        Ok(CompletionResponse {
            content,
            tool_calls,
            input_tokens,
            output_tokens,
            served_model,
            rate_limit,
        })
    }
}

/// What Gemini actually reports about rate limits on a `generateContent`
/// response — which is almost nothing.
///
/// Google documents no rate-limit-remaining headers for the Gemini API, and
/// a successful response's `usageMetadata` carries only per-call token
/// counts (no limit, remaining, or reset field). The only quota signal on
/// the wire is `retry-after` (seconds), and that normally appears only on
/// 429s, which this adapter returns as an error before a snapshot could be
/// recorded. So: parse `retry-after` when present, parse `x-ratelimit-*`
/// defensively in case a proxy supplies them, and return `None` — the
/// normal case — when nothing is present. Never invent remaining counts.
/// Consequence for `/quota`: gemini's `provider_reported` is usually absent,
/// and that absence is honest, not a missing wire-up.
fn extract_gemini_rate_limits(headers: &reqwest::header::HeaderMap) -> Option<RateLimitSnapshot> {
    let parse_u64 = |name: &str| -> Option<u64> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    };
    let parse_str = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let has_x_ratelimit = parse_u64("x-ratelimit-remaining-requests").is_some()
        || parse_u64("x-ratelimit-limit-requests").is_some()
        || parse_u64("x-ratelimit-remaining-tokens").is_some()
        || parse_u64("x-ratelimit-limit-tokens").is_some();
    let retry_after = parse_str("retry-after");

    if !has_x_ratelimit && retry_after.is_none() {
        return None;
    }

    Some(RateLimitSnapshot {
        remaining_requests: parse_u64("x-ratelimit-remaining-requests"),
        limit_requests: parse_u64("x-ratelimit-limit-requests"),
        remaining_tokens: parse_u64("x-ratelimit-remaining-tokens"),
        limit_tokens: parse_u64("x-ratelimit-limit-tokens"),
        reset_requests: retry_after.or_else(|| parse_str("x-ratelimit-reset-requests")),
        reset_tokens: parse_str("x-ratelimit-reset-tokens"),
        mechanism: if has_x_ratelimit {
            "response_headers:x-ratelimit".to_string()
        } else {
            "response_headers:retry-after".to_string()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            let name = reqwest::header::HeaderName::from_bytes(k.as_bytes()).unwrap();
            map.insert(name, HeaderValue::from_str(v).unwrap());
        }
        map
    }

    #[test]
    fn sanitize_schema_strips_json_schema_only_fields() {
        // Live 2026-12-20: child-tool schemas 400'd on gemini —
        // additionalProperties unknown, type list not repeating.
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "budget": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "max_estimated_cost_usd": {"type": ["number", "null"], "minimum": 0},
                        "name": {"type": "string", "description": "n"}
                    },
                    "required": ["name"]
                },
                "tags": {"type": "array", "items": {"type": ["string", "null"], "additionalProperties": false}}
            },
            "required": ["budget"]
        });
        let out = sanitize_gemini_schema(&schema);
        let text = out.to_string();
        assert!(!text.contains("additionalProperties"), "{text}");
        assert_eq!(
            out["properties"]["budget"]["properties"]["max_estimated_cost_usd"]["type"],
            "number"
        );
        assert_eq!(
            out["properties"]["budget"]["properties"]["max_estimated_cost_usd"]["nullable"],
            true
        );
        assert_eq!(out["properties"]["tags"]["items"]["type"], "string");
        assert_eq!(out["properties"]["tags"]["items"]["nullable"], true);
        assert_eq!(out["required"], json!(["budget"]));
    }

    #[test]
    fn test_parse_data_url() {
        assert_eq!(
            parse_data_url("data:image/png;base64,abcd"),
            Some(("image/png", "abcd"))
        );
        assert_eq!(parse_data_url("https://example.com/x.png"), None);
        assert_eq!(parse_data_url("data:image/png;base64,"), None);
        assert_eq!(parse_data_url("data:;base64,abcd"), None);
    }

    #[test]
    fn test_gemini_parts_image() {
        let msg = CanonicalMessage {
            id: "m1".to_string(),
            role: Role::User,
            content: "what is this?".to_string(),
            parts: vec![
                ContentPart::Text {
                    text: "what is this?".to_string(),
                },
                ContentPart::ImageUrl {
                    url: "data:image/png;base64,abcd".to_string(),
                },
            ],
            tool_calls: Vec::new(),
            tool_call_id: None,
            timestamp: "2026-12-09T00:00:00Z".to_string(),
            provider_entry: None,
        };
        let parts = gemini_parts(&msg);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0]["text"], "what is this?");
        assert_eq!(parts[1]["inlineData"]["mimeType"], "image/png");
        assert_eq!(parts[1]["inlineData"]["data"], "abcd");
    }

    #[test]
    fn test_gemini_parts_text_only_falls_back_to_content() {
        // No stored parts: the plain content string is the single text part.
        let msg = CanonicalMessage {
            id: "m1".to_string(),
            role: Role::User,
            content: "hello".to_string(),
            parts: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            timestamp: "2026-12-09T00:00:00Z".to_string(),
            provider_entry: None,
        };
        assert_eq!(gemini_parts(&msg), vec![json!({ "text": "hello" })]);
    }

    fn assistant_msg(tool_calls: Vec<ToolCall>) -> CanonicalMessage {
        CanonicalMessage {
            id: "m1".to_string(),
            role: Role::Assistant,
            content: String::new(),
            parts: Vec::new(),
            tool_calls,
            tool_call_id: None,
            timestamp: "2026-12-20T00:00:00Z".to_string(),
            provider_entry: None,
        }
    }

    #[test]
    fn test_thought_signature_roundtrip_parse_and_rebuild() {
        // Live 2026-12-20: gemini-3.5-flash-lite issued functionCalls
        // with part-level thoughtSignature; dropping it made the next
        // request 400 ("missing a thought_signature ... position 2").
        let parts = vec![
            json!({ "text": "updating focus" }),
            json!({
                "functionCall": {
                    "name": "update_focus",
                    "args": { "focus": "ship it" }
                },
                "thoughtSignature": "sig-abc123"
            }),
            json!({
                "functionCall": { "name": "read_file", "args": { "path": "README.md" } },
                "thoughtSignature": "sig-def456"
            }),
        ];
        let (content, tool_calls) = parse_candidate_parts(&parts);
        assert_eq!(content, "updating focus");
        assert_eq!(tool_calls.len(), 2);
        assert_eq!(
            tool_calls[0].thought_signature.as_deref(),
            Some("sig-abc123")
        );
        assert_eq!(
            tool_calls[1].thought_signature.as_deref(),
            Some("sig-def456")
        );

        // Rebuild: signature echoes as the part-level sibling field.
        let rebuilt = assistant_parts(&assistant_msg(tool_calls));
        assert_eq!(rebuilt.len(), 2);
        assert_eq!(rebuilt[0]["functionCall"]["name"], "update_focus");
        assert_eq!(rebuilt[0]["thoughtSignature"], "sig-abc123");
        assert_eq!(rebuilt[1]["functionCall"]["name"], "read_file");
        assert_eq!(rebuilt[1]["thoughtSignature"], "sig-def456");
    }

    #[test]
    fn test_absent_thought_signature_unchanged() {
        // No signature on the wire: None captured, and the rebuilt
        // part is exactly the pre-fix shape (no thoughtSignature key).
        let parts = vec![json!({
            "functionCall": { "name": "read_file", "args": { "path": "README.md" } }
        })];
        let (_, tool_calls) = parse_candidate_parts(&parts);
        assert_eq!(tool_calls.len(), 1);
        assert_eq!(tool_calls[0].thought_signature, None);

        let rebuilt = assistant_parts(&assistant_msg(tool_calls));
        assert_eq!(
            rebuilt,
            vec![json!({
                "functionCall": {
                    "name": "read_file",
                    "args": { "path": "README.md" }
                }
            })]
        );
    }

    #[test]
    fn test_thought_signature_checkpoint_serde_compat() {
        // Old checkpoints (no field) deserialize as None; a captured
        // signature survives serialization; None is not written.
        let old: ToolCall = serde_json::from_value(json!({
            "id": "call_gem_0",
            "name": "update_focus",
            "arguments_json": {}
        }))
        .unwrap();
        assert_eq!(old.thought_signature, None);
        let old_json = serde_json::to_value(&old).unwrap();
        assert!(old_json.get("thought_signature").is_none());

        let signed = ToolCall {
            thought_signature: Some("sig-abc123".to_string()),
            ..old
        };
        let roundtripped: ToolCall =
            serde_json::from_value(serde_json::to_value(&signed).unwrap()).unwrap();
        assert_eq!(roundtripped, signed);
    }

    #[test]
    fn test_gemini_rate_limits_empty_is_none() {
        // The normal Gemini success response carries no rate-limit headers.
        assert!(extract_gemini_rate_limits(&headers(&[])).is_none());
    }

    #[test]
    fn test_gemini_rate_limits_retry_after() {
        let snap = extract_gemini_rate_limits(&headers(&[("retry-after", "120")])).unwrap();
        assert_eq!(snap.reset_requests.as_deref(), Some("120"));
        assert_eq!(snap.mechanism, "response_headers:retry-after");
        assert!(snap.remaining_requests.is_none());
    }

    #[test]
    fn test_gemini_rate_limits_x_ratelimit_if_present() {
        let snap = extract_gemini_rate_limits(&headers(&[
            ("x-ratelimit-remaining-requests", "42"),
            ("x-ratelimit-limit-requests", "100"),
        ]))
        .unwrap();
        assert_eq!(snap.remaining_requests, Some(42));
        assert_eq!(snap.limit_requests, Some(100));
        assert_eq!(snap.mechanism, "response_headers:x-ratelimit");
    }
}
