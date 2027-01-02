use super::{CompletionResponse, ProviderAdapter, ProviderRequest, RateLimitSnapshot};
use crate::config::PoolEntry;
use crate::error::ProviderError;
use agy_session::models::{CanonicalMessage, ContentPart, Role, ToolCall};
use async_trait::async_trait;
use serde_json::{json, Value};
use tracing::debug;

pub struct OpenAIAdapter;

#[async_trait]
impl ProviderAdapter for OpenAIAdapter {
    fn protocol(&self) -> &str {
        "openai"
    }

    async fn complete(
        &self,
        client: &reqwest::Client,
        entry: &PoolEntry,
        api_key: Option<&str>,
        request: &ProviderRequest<'_>,
    ) -> Result<CompletionResponse, ProviderError> {
        let resolved = entry.resolved_base_url();
        let base = resolved.trim_end_matches('/');
        let url = if base.ends_with("/chat/completions") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{}/chat/completions", base)
        } else {
            format!("{}/v1/chat/completions", base)
        };

        let mut req_messages = Vec::new();

        // System prompt
        if !request.system_prompt.is_empty() {
            req_messages.push(json!({
                "role": "system",
                "content": request.system_prompt
            }));
        }

        // Canonical messages
        for msg in request.messages {
            match msg.role {
                Role::System => {
                    req_messages.push(json!({
                        "role": "system",
                        "content": msg.content
                    }));
                }
                Role::User => {
                    req_messages.push(json!({
                        "role": "user",
                        "content": openai_content(msg)
                    }));
                }
                Role::Assistant => {
                    let mut obj = json!({
                        "role": "assistant"
                    });
                    if !msg.content.is_empty()
                        || msg
                            .parts
                            .iter()
                            .any(|p| matches!(p, ContentPart::ImageUrl { .. }))
                    {
                        obj["content"] = openai_content(msg);
                    }
                    if !msg.tool_calls.is_empty() {
                        let calls: Vec<Value> = msg
                            .tool_calls
                            .iter()
                            .map(|tc| {
                                json!({
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.name,
                                        "arguments": tc.arguments_json.to_string()
                                    }
                                })
                            })
                            .collect();
                        obj["tool_calls"] = json!(calls);
                    }
                    req_messages.push(obj);
                }
                Role::Tool => {
                    req_messages.push(json!({
                        "role": "tool",
                        "tool_call_id": msg.tool_call_id.clone().unwrap_or_else(|| "call_0".to_string()),
                        "content": msg.content
                    }));
                }
            }
        }

        let mut body = json!({
            "model": request.model,
            "messages": req_messages,
        });
        if let Some(t) = request.temperature { body["temperature"] = json!(t); }
        if let Some(mt) = request.max_tokens { body["max_tokens"] = json!(mt); }

        if entry.supports_tools && !request.tools.is_empty() {
            let tools_json: Vec<Value> = request
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters
                        }
                    })
                })
                .collect();
            body["tools"] = json!(tools_json);
        }

        let mut req = client.post(&url).json(&body);
        if let Some(key) = api_key {
            req = req.header("Authorization", format!("Bearer {}", key));
        }
        for (h, v) in &entry.extra_headers {
            req = req.header(h, v);
        }

        debug!(
            "Sending OpenAI request to {} (model: {})",
            url, request.model
        );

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
                || text.to_lowercase().contains("quota")
                || text.to_lowercase().contains("rate limit")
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

        let rate_limit = extract_openai_rate_limits(&headers);
        let res_json: Value = res
            .json()
            .await
            .map_err(|e| ProviderError::Other(e.to_string()))?;

        let served_model = served_model_from_json(&res_json);

        let choice = res_json
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .ok_or_else(|| ProviderError::Other("Empty choices in response".to_string()))?;

        let message = choice
            .get("message")
            .ok_or_else(|| ProviderError::Other("No message in choice".to_string()))?;

        let raw_content = message
            .get("content")
            .and_then(|c| c.as_str())
            .unwrap_or("");
        let raw_thought = message
            .get("reasoning_content")
            .or_else(|| message.get("reasoning"))
            .and_then(|c| c.as_str());
        let (content, _thought) = super::ollama::extract_thinking(raw_content, raw_thought);

        let mut tool_calls = Vec::new();
        if let Some(calls_arr) = message.get("tool_calls").and_then(|tc| tc.as_array()) {
            for tc in calls_arr {
                let id = tc
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("call_gen")
                    .to_string();
                let func = tc.get("function").unwrap_or(&Value::Null);
                let name = func
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let args_str = func
                    .get("arguments")
                    .and_then(|v| v.as_str())
                    .unwrap_or("{}");
                let args_json = serde_json::from_str(args_str).unwrap_or(Value::Null);

                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments_json: args_json,
                    thought_signature: None,
                });
            }
        }

        let input_tokens = res_json
            .get("usage")
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);

        let output_tokens = res_json
            .get("usage")
            .and_then(|u| u.get("completion_tokens"))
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

/// Canonical content for an OpenAI-protocol request. Text-only messages
/// keep the plain string form, byte-identical to before; a message with
/// image parts is sent as the OpenAI parts array, image_url urls verbatim.
fn openai_content(msg: &CanonicalMessage) -> Value {
    let parts = msg.content_parts();
    if !parts
        .iter()
        .any(|p| matches!(p, ContentPart::ImageUrl { .. }))
    {
        return json!(msg.content);
    }
    let wire: Vec<Value> = parts
        .into_iter()
        .map(|p| match p {
            ContentPart::Text { text } => json!({ "type": "text", "text": text }),
            ContentPart::ImageUrl { url } => {
                json!({ "type": "image_url", "image_url": { "url": url } })
            }
        })
        .collect();
    json!(wire)
}

/// Read the provider-echoed model id verbatim from a chat-completions JSON
/// body. This is the shared path for every `openai`-protocol entry — groq,
/// openrouter, mistral, cerebras, cohere, nvidia, cloudflare — because
/// `pool.rs` dispatches any protocol that is not anthropic/gemini/ollama to
/// this adapter. Groq therefore needs no separate adapter: its responses
/// carry the same top-level `"model"` echo and `x-ratelimit-*` headers,
/// both parsed here. Verified by reading the dispatch (`pool.rs`, adapter
/// match) plus this file, not by a live Groq call — no Groq key is on this
/// machine to call with.
fn served_model_from_json(res_json: &Value) -> Option<String> {
    res_json
        .get("model")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

fn extract_openai_rate_limits(headers: &reqwest::header::HeaderMap) -> Option<RateLimitSnapshot> {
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

    let snap = RateLimitSnapshot {
        remaining_requests: parse_u64("x-ratelimit-remaining-requests"),
        limit_requests: parse_u64("x-ratelimit-limit-requests"),
        remaining_tokens: parse_u64("x-ratelimit-remaining-tokens"),
        limit_tokens: parse_u64("x-ratelimit-limit-tokens"),
        reset_requests: parse_str("x-ratelimit-reset-requests"),
        reset_tokens: parse_str("x-ratelimit-reset-tokens"),
        mechanism: "response_headers:x-ratelimit".to_string(),
    };

    if snap.remaining_requests.is_some()
        || snap.limit_requests.is_some()
        || snap.remaining_tokens.is_some()
        || snap.limit_tokens.is_some()
    {
        Some(snap)
    } else {
        None
    }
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

    fn vision_msg() -> CanonicalMessage {
        CanonicalMessage {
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
        }
    }

    #[test]
    fn test_openai_content_image_parts() {
        let content = openai_content(&vision_msg());
        assert!(content.is_array());
        assert_eq!(
            content[0],
            json!({ "type": "text", "text": "what is this?" })
        );
        assert_eq!(
            content[1],
            json!({ "type": "image_url", "image_url": { "url": "data:image/png;base64,abcd" } })
        );
    }

    #[test]
    fn test_openai_content_text_only_stays_string() {
        let mut msg = vision_msg();
        msg.parts = Vec::new();
        assert_eq!(openai_content(&msg), json!("what is this?"));
    }

    #[test]
    fn test_served_model_from_json_verbatim() {
        let body: Value = serde_json::json!({
            "model": "openai/gpt-oss-20b",
            "choices": [],
        });
        assert_eq!(
            served_model_from_json(&body).as_deref(),
            Some("openai/gpt-oss-20b")
        );
        // Substitution: the echo differs from what was requested.
        let body: Value = serde_json::json!({ "model": "openai/gpt-oss-20b" });
        assert_ne!(
            served_model_from_json(&body).as_deref(),
            Some("liquid/lfm-3-1.7b:free")
        );
        assert_eq!(served_model_from_json(&serde_json::json!({})), None);
        assert_eq!(
            served_model_from_json(&serde_json::json!({ "model": "" })),
            None
        );
    }

    #[test]
    fn test_openai_rate_limits_parse() {
        let snap = extract_openai_rate_limits(&headers(&[
            ("x-ratelimit-remaining-requests", "99"),
            ("x-ratelimit-limit-requests", "100"),
            ("x-ratelimit-remaining-tokens", "5000"),
            ("x-ratelimit-limit-tokens", "10000"),
            ("x-ratelimit-reset-requests", "1m0s"),
        ]))
        .unwrap();
        assert_eq!(snap.remaining_requests, Some(99));
        assert_eq!(snap.limit_requests, Some(100));
        assert_eq!(snap.remaining_tokens, Some(5000));
        assert_eq!(snap.limit_tokens, Some(10000));
        assert_eq!(snap.reset_requests.as_deref(), Some("1m0s"));
        assert_eq!(snap.mechanism, "response_headers:x-ratelimit");
        assert!(extract_openai_rate_limits(&headers(&[])).is_none());
    }
}
