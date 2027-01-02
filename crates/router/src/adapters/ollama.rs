use super::{CompletionResponse, ProviderAdapter, ProviderRequest};
use crate::config::PoolEntry;
use crate::error::ProviderError;
use crate::negotiator::normalize_ollama_base;
use agy_session::models::{Role, ToolCall};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::time::Duration;
use tracing::debug;

/// Native Ollama adapter ported from `tcpbot/classes/CloudInference.rb#chat_ollama`:
/// - 3s connect timeout; request timeout from the pool entry
///   (autopick ollama default 25s -> failover cascade to cloud;
///   explicit-model default 120s)
/// - Primary `/api/chat` with automatic fallback to `/api/generate`
///   (never after a timeout — that would double the wait)
/// - `<think>...</think>` stripping (`extract_thinking`)
pub struct OllamaAdapter;

#[async_trait]
impl ProviderAdapter for OllamaAdapter {
    fn protocol(&self) -> &str {
        "ollama"
    }

    async fn complete(
        &self,
        _client: &reqwest::Client,
        entry: &PoolEntry,
        _api_key: Option<&str>,
        request: &ProviderRequest<'_>,
    ) -> Result<CompletionResponse, ProviderError> {
        let mut req_messages = Vec::new();
        if !request.system_prompt.is_empty() {
            req_messages.push(json!({
                "role": "system",
                "content": request.system_prompt
            }));
        }
        for msg in request.messages {
            let role_str = match msg.role {
                Role::System => "system",
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::Tool => "tool",
            };
            req_messages.push(json!({
                "role": role_str,
                "content": msg.content
            }));
        }

        let tools_json: Option<Vec<Value>> = if entry.supports_tools && !request.tools.is_empty() {
            Some(
                request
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
                    .collect(),
            )
        } else {
            None
        };

        chat_ollama_raw_with_timeout(
            &entry.base_url,
            &request.model,
            &req_messages,
            tools_json.as_deref(),
            request.temperature,
            request.max_tokens.map(|m| m as u64),
            entry.request_timeout(),
        )
        .await
    }
}

/// Low-level Ollama chat call with `/api/chat` -> `/api/generate`
/// fallback, bounded by a total deadline: a timeout anywhere is a
/// `Network` (failover-classified) error and never retries via
/// `/api/generate`, so the pool cascades to the next provider at
/// the deadline instead of doubling it.
pub async fn chat_ollama_raw_with_timeout(
    base_url: &str,
    model: &str,
    messages: &[Value],
    tools: Option<&[Value]>,
    temperature: Option<f64>,
    max_tokens: Option<u64>,
    timeout: Duration,
) -> Result<CompletionResponse, ProviderError> {
    match tokio::time::timeout(
        timeout,
        chat_ollama_raw_inner(
            base_url,
            model,
            messages,
            tools,
            temperature,
            max_tokens,
            timeout,
        ),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => Err(ProviderError::Network {
            message: format!(
                "Ollama request timed out after {:?} (model: {})",
                timeout, model
            ),
        }),
    }
}

async fn chat_ollama_raw_inner(
    base_url: &str,
    model: &str,
    messages: &[Value],
    tools: Option<&[Value]>,
    temperature: Option<f64>,
    max_tokens: Option<u64>,
    timeout: Duration,
) -> Result<CompletionResponse, ProviderError> {
    let base = normalize_ollama_base(base_url);
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(timeout)
        .build()
        .unwrap_or_default();

    let mut options = json!({
        "temperature": temperature.unwrap_or(0.7),
    });
    if let Some(mt) = max_tokens {
        options["num_predict"] = json!(mt);
    }

    let mut payload = json!({
        "model": model,
        "messages": messages,
        "stream": false,
        "options": options
    });
    if let Some(t) = tools {
        if !t.is_empty() {
            payload["tools"] = json!(t);
        }
    }

    let chat_url = format!("{}/api/chat", base);
    debug!(
        "Sending Ollama /api/chat request to {} (model: {})",
        chat_url, model
    );

    let res = client
        .post(&chat_url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| ProviderError::Network {
            message: format!("Ollama connection error: {}", e),
        })?;

    if res.status().is_success() {
        if let Ok(data) = res.json::<Value>().await {
            let raw_content = data
                .pointer("/message/content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let raw_thought = data
                .pointer("/message/thinking")
                .or_else(|| data.pointer("/message/reasoning"))
                .and_then(|v| v.as_str());

            let (clean_content, _thought) = extract_thinking(raw_content, raw_thought);
            let tool_calls = parse_ollama_tool_calls(data.pointer("/message/tool_calls"));

            let in_tok = data
                .get("prompt_eval_count")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);
            let out_tok = data
                .get("eval_count")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);

            let served_model = data
                .get("model")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());

            if !clean_content.is_empty() || !tool_calls.is_empty() {
                return Ok(CompletionResponse {
                    content: clean_content,
                    tool_calls,
                    input_tokens: in_tok,
                    output_tokens: out_tok,
                    served_model,
                    rate_limit: None,
                });
            }
        }
    }

    // Fallback to /api/generate (matches tcpbot CloudInference#chat_ollama)
    let gen_url = format!("{}/api/generate", base);
    let system_prompt = messages
        .iter()
        .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("system"))
        .and_then(|m| m.get("content").and_then(|c| c.as_str()));
    let last_user = messages
        .iter()
        .rev()
        .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
        .and_then(|m| m.get("content").and_then(|c| c.as_str()))
        .unwrap_or("");

    let mut gen_payload = json!({
        "model": model,
        "prompt": last_user,
        "stream": false,
        "options": options
    });
    if let Some(sys) = system_prompt {
        gen_payload["system"] = json!(sys);
    }

    debug!("Falling back to Ollama /api/generate at {}", gen_url);
    let gen_res = client
        .post(&gen_url)
        .json(&gen_payload)
        .send()
        .await
        .map_err(|e| ProviderError::Network {
            message: format!("Ollama /api/generate error: {}", e),
        })?;

    if !gen_res.status().is_success() {
        let code = gen_res.status().as_u16();
        let body = gen_res.text().await.unwrap_or_default();
        return Err(ProviderError::ServerFault {
            status: code,
            message: body,
        });
    }

    let gen_data: Value = gen_res
        .json()
        .await
        .map_err(|e| ProviderError::Other(format!("Invalid Ollama JSON: {}", e)))?;

    let raw_content = gen_data
        .get("response")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let raw_thought = gen_data
        .get("thinking")
        .or_else(|| gen_data.get("reasoning"))
        .and_then(|v| v.as_str());
    let (clean_content, _thought) = extract_thinking(raw_content, raw_thought);

    let in_tok = gen_data
        .get("prompt_eval_count")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);
    let out_tok = gen_data
        .get("eval_count")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);

    let served_model = gen_data
        .get("model")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());

    Ok(CompletionResponse {
        content: clean_content,
        tool_calls: Vec::new(),
        input_tokens: in_tok,
        output_tokens: out_tok,
        served_model,
        rate_limit: None,
    })
}

fn parse_ollama_tool_calls(val: Option<&Value>) -> Vec<ToolCall> {
    let mut out = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for (idx, tc) in arr.iter().enumerate() {
            let name = tc
                .pointer("/function/name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string();
            let args = tc
                .pointer("/function/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !name.is_empty() {
                out.push(ToolCall {
                    id: format!("ollama_call_{}", idx),
                    name,
                    arguments_json: args,
                    thought_signature: None,
                });
            }
        }
    }
    out
}

/// Strips `<think>...</think>` blocks (and unclosed trailing `<think>...`) from model output.
/// Ported from `tcpbot/classes/CloudInference.rb#extract_thinking`.
pub fn extract_thinking(
    content: &str,
    explicit_reasoning: Option<&str>,
) -> (String, Option<String>) {
    let mut clean = content.to_string();
    let mut thought = explicit_reasoning
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    while let Some(start) = clean.find("<think>") {
        if let Some(rel_end) = clean[start..].find("</think>") {
            let end = start + rel_end;
            let inner = clean[start + "<think>".len()..end].trim();
            if thought.is_none() && !inner.is_empty() {
                thought = Some(inner.to_string());
            }
            clean.replace_range(start..end + "</think>".len(), "");
        } else {
            let inner = clean[start + "<think>".len()..].trim();
            if thought.is_none() && !inner.is_empty() {
                thought = Some(inner.to_string());
            }
            clean.truncate(start);
            break;
        }
    }

    (clean.trim().to_string(), thought)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorAction;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Slow stub: accepts, reads the request, sleeps past the client
    /// timeout. The raw call must error as Network (failover-classified,
    /// so the pool cascades to the next provider) well before the stub
    /// answers, and must not retry via /api/generate.
    #[tokio::test]
    async fn test_ollama_timeout_is_failover_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts2 = accepts.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepts2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let body = r#"{"model":"slow","message":{"content":"late"}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let messages = vec![json!({"role": "user", "content": "hi"})];
        let start = Instant::now();
        let res = chat_ollama_raw_with_timeout(
            &format!("http://{}", addr),
            "slow-model",
            &messages,
            None,
            None,
            None,
            Duration::from_millis(300),
        )
        .await;
        let elapsed = start.elapsed();
        let err = res.expect_err("slow stub must time out");
        assert!(
            matches!(err, ProviderError::Network { .. }),
            "timeout must be Network, got {:?}",
            err
        );
        assert!(
            matches!(err.classify(300, 90), ErrorAction::Failover { .. }),
            "timeout must classify failover so pool cascades"
        );
        assert!(elapsed < Duration::from_secs(2), "elapsed {:?}", elapsed);
        // No /api/generate retry after a chat timeout. Wait briefly for
        // the accept task to be scheduled before sampling the counter.
        for _ in 0..50 {
            if accepts.load(std::sync::atomic::Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
