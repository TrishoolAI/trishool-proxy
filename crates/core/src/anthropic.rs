//! Anthropic Messages API on top of sealed chat completions, so Claude Code can use the proxy.
//!
//! Requests are turned into an OpenAI chat body (system, text, images, tool use and tool
//! results); answers are turned back into a Messages response. A box older than v1.2 streams
//! text only, so a request with tools is sent whole and its answer replayed as a Messages event
//! stream. The model's reasoning is not mapped to thinking blocks: a Messages thinking block
//! carries a signature only Anthropic can make, so this route gives the answer text only.

use axum::body::{Body, Bytes};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::{Stream, StreamExt};
use serde_json::{Map, Value, json};

use crate::server::Piece;

/// Anthropic's error shape, with the proxy's own `code` kept (the same codes as the OpenAI
/// routes), so a client can match on it whichever route it uses.
pub fn error(status: u16, kind: &str, code: &str, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    (
        status,
        axum::Json(
            json!({"type": "error", "error": {"type": kind, "code": code, "message": message}}),
        ),
    )
        .into_response()
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// A Messages request as a chat body. Returns (body, has_tools).
pub fn to_chat(req: &Value) -> Result<(Map<String, Value>, bool), String> {
    let model = req
        .get("model")
        .and_then(Value::as_str)
        .ok_or("model is required")?;
    let mut messages: Vec<Value> = vec![];
    if let Some(system) = req.get("system") {
        let text = text_of(system);
        if !text.is_empty() {
            messages.push(json!({"role": "system", "content": text}));
        }
    }
    for m in req
        .get("messages")
        .and_then(Value::as_array)
        .ok_or("messages is required")?
    {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
        let content = m.get("content").cloned().unwrap_or(Value::Null);
        let Value::Array(blocks) = content else {
            messages.push(json!({"role": role, "content": text_of(&content)}));
            continue;
        };
        let mut parts: Vec<Value> = vec![];
        let mut tool_calls: Vec<Value> = vec![];
        for b in &blocks {
            match b.get("type").and_then(Value::as_str) {
                Some("text") => parts.push(json!({"type": "text", "text": b.get("text").cloned().unwrap_or_default()})),
                Some("image") => {
                    let src = b.get("source").cloned().unwrap_or_default();
                    let url = match src.get("type").and_then(Value::as_str) {
                        Some("base64") => format!(
                            "data:{};base64,{}",
                            src.get("media_type").and_then(Value::as_str).unwrap_or("image/png"),
                            src.get("data").and_then(Value::as_str).unwrap_or_default()
                        ),
                        _ => src.get("url").and_then(Value::as_str).unwrap_or_default().to_owned(),
                    };
                    parts.push(json!({"type": "image_url", "image_url": {"url": url}}));
                }
                Some("tool_use") => tool_calls.push(json!({
                    "id": b.get("id").cloned().unwrap_or_default(),
                    "type": "function",
                    "function": {
                        "name": b.get("name").cloned().unwrap_or_default(),
                        "arguments": b.get("input").map(Value::to_string).unwrap_or_else(|| "{}".into()),
                    }
                })),
                Some("tool_result") => {
                    // Each tool result is its own "tool" message in chat completions.
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": b.get("tool_use_id").cloned().unwrap_or_default(),
                        "content": text_of(b.get("content").unwrap_or(&Value::Null)),
                    }));
                }
                _ => {} // thinking and other blocks are not sent on
            }
        }
        if parts.is_empty() && tool_calls.is_empty() {
            continue;
        }
        let only_text = parts.iter().all(|p| p.get("type") == Some(&json!("text")));
        let content = if only_text {
            Value::String(
                parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        } else {
            Value::Array(parts)
        };
        let mut msg = json!({"role": role, "content": content});
        if !tool_calls.is_empty() {
            msg["tool_calls"] = Value::Array(tool_calls);
        }
        messages.push(msg);
    }
    let mut body = Map::new();
    body.insert("model".into(), json!(model));
    body.insert("messages".into(), Value::Array(messages));
    if let Some(n) = req.get("max_tokens") {
        body.insert("max_tokens".into(), n.clone());
    }
    for (from, to) in [
        ("temperature", "temperature"),
        ("top_p", "top_p"),
        ("stop_sequences", "stop"),
    ] {
        if let Some(v) = req.get(from) {
            body.insert(to.into(), v.clone());
        }
    }
    let tools: Vec<Value> = req
        .get("tools")
        .and_then(Value::as_array)
        .map(|t| {
            t.iter()
                .filter(|t| t.get("input_schema").is_some())
                .map(|t| {
                    json!({"type": "function", "function": {
                        "name": t.get("name").cloned().unwrap_or_default(),
                        "description": t.get("description").cloned().unwrap_or_default(),
                        "parameters": t.get("input_schema").cloned().unwrap_or_default(),
                    }})
                })
                .collect()
        })
        .unwrap_or_default();
    let has_tools = !tools.is_empty();
    if has_tools {
        body.insert("tools".into(), Value::Array(tools));
        if let Some(choice) = req.get("tool_choice") {
            let mapped = match choice.get("type").and_then(Value::as_str) {
                Some("any") => json!("required"),
                Some("none") => json!("none"),
                Some("tool") => {
                    json!({"type": "function", "function": {"name": choice.get("name").cloned().unwrap_or_default()}})
                }
                _ => json!("auto"),
            };
            body.insert("tool_choice".into(), mapped);
        }
    }
    Ok((body, has_tools))
}

/// A whole chat answer as a Messages response.
pub fn from_chat(answer: &Value, model: &str, id: &str) -> Value {
    let message = answer
        .pointer("/choices/0/message")
        .cloned()
        .unwrap_or_default();
    let mut content = vec![];
    if let Some(text) = message
        .get("content")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
    {
        content.push(json!({"type": "text", "text": text}));
    }
    for call in message
        .get("tool_calls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let args = call
            .pointer("/function/arguments")
            .and_then(Value::as_str)
            .unwrap_or("{}");
        content.push(json!({
            "type": "tool_use",
            "id": call.get("id").cloned().unwrap_or_default(),
            "name": call.pointer("/function/name").cloned().unwrap_or_default(),
            "input": serde_json::from_str::<Value>(args).unwrap_or(json!({})),
        }));
    }
    let finish = answer
        .pointer("/choices/0/finish_reason")
        .and_then(Value::as_str);
    let stop = match finish {
        Some("tool_calls") => "tool_use",
        Some("length") => "max_tokens",
        _ if content.iter().any(|c| c["type"] == "tool_use") => "tool_use",
        _ => "end_turn",
    };
    let usage = answer.get("usage").cloned().unwrap_or_default();
    json!({
        "id": id, "type": "message", "role": "assistant", "model": model,
        "content": content, "stop_reason": stop, "stop_sequence": null,
        "usage": {
            "input_tokens": usage.get("prompt_tokens").cloned().unwrap_or(json!(0)),
            "output_tokens": usage.get("completion_tokens").cloned().unwrap_or(json!(0)),
        },
    })
}

fn event(name: &str, data: &Value) -> Bytes {
    Bytes::from(format!("event: {name}\ndata: {data}\n\n"))
}

fn sse_response(stream: impl Stream<Item = Bytes> + Send + 'static) -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(
            stream.map(Ok::<_, std::convert::Infallible>),
        ))
        .unwrap_or_else(|_| error(500, "api_error", "internal", "internal"))
}

/// A finished Messages response replayed as its event stream.
pub fn replay_as_stream(message: &Value) -> Response {
    let mut out = vec![];
    let mut start = message.clone();
    start["content"] = json!([]);
    start["stop_reason"] = Value::Null;
    out.push(event(
        "message_start",
        &json!({"type": "message_start", "message": start}),
    ));
    for (i, block) in message["content"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if block["type"] == "text" {
            out.push(event("content_block_start", &json!({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}})));
            out.push(event("content_block_delta", &json!({"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": block["text"]}})));
        } else {
            let mut empty = block.clone();
            empty["input"] = json!({});
            out.push(event(
                "content_block_start",
                &json!({"type": "content_block_start", "index": i, "content_block": empty}),
            ));
            out.push(event("content_block_delta", &json!({"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": block["input"].to_string()}})));
        }
        out.push(event(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": i}),
        ));
    }
    out.push(event("message_delta", &json!({"type": "message_delta", "delta": {"stop_reason": message["stop_reason"], "stop_sequence": null}, "usage": {"output_tokens": message["usage"]["output_tokens"]}})));
    out.push(event("message_stop", &json!({"type": "message_stop"})));
    sse_response(futures_util::stream::iter(out))
}

/// A sealed text stream as a Messages event stream.
pub fn stream_response(
    pieces: impl Stream<Item = Piece> + Send + 'static,
    model: String,
    id: String,
) -> Response {
    let head = futures_util::stream::iter(vec![
        event(
            "message_start",
            &json!({"type": "message_start", "message": {
            "id": id, "type": "message", "role": "assistant", "model": model, "content": [],
            "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 0, "output_tokens": 0}}}),
        ),
        event(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ),
    ]);
    let text_delta = |t: &str| {
        event(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}}),
        )
    };
    let body = pieces.map(move |piece| match piece {
        Piece::Text(t) => vec![text_delta(&t)],
        // Only the text of a v1.2 delta: reasoning has no unsigned Messages form, and a request
        // with tools never streams from the box.
        Piece::Delta(d) => d
            .get("content")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(text_delta)
            .into_iter()
            .collect(),
        Piece::Usage(u, finish) => vec![
            event("content_block_stop", &json!({"type": "content_block_stop", "index": 0})),
            event("message_delta", &json!({"type": "message_delta", "delta": {"stop_reason": if finish.as_deref() == Some("length") { "max_tokens" } else { "end_turn" }, "stop_sequence": null},
                "usage": {"input_tokens": u.get("prompt_tokens").cloned().unwrap_or(json!(0)), "output_tokens": u.get("completion_tokens").cloned().unwrap_or(json!(0))}})),
            event("message_stop", &json!({"type": "message_stop"})),
        ],
        Piece::Failed(code, _) => vec![event("error", &json!({"type": "error", "error": {"type": "api_error", "code": code, "message": crate::server::plain(&code)}}))],
    });
    sse_response(head.chain(body.flat_map(futures_util::stream::iter)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_and_results_map_to_chat() {
        let req = json!({
            "model": "m", "max_tokens": 100, "system": [{"type": "text", "text": "Be brief."}],
            "tools": [{"name": "read", "description": "Read a file", "input_schema": {"type": "object"}}],
            "messages": [
                {"role": "user", "content": "open a.txt"},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read", "input": {"path": "a.txt"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "hello"}]},
            ]
        });
        let (body, tools) = to_chat(&req).unwrap();
        assert!(tools);
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(msgs[0], json!({"role": "system", "content": "Be brief."}));
        assert_eq!(
            msgs[2]["tool_calls"][0]["function"]["arguments"],
            json!("{\"path\":\"a.txt\"}")
        );
        assert_eq!(
            msgs[3],
            json!({"role": "tool", "tool_call_id": "t1", "content": "hello"})
        );
        assert_eq!(body["tools"][0]["function"]["name"], json!("read"));
    }

    #[test]
    fn answer_with_tool_call_maps_back() {
        let answer = json!({"choices": [{"finish_reason": "tool_calls", "message": {"content": "",
            "tool_calls": [{"id": "c1", "function": {"name": "read", "arguments": "{\"path\":\"b\"}"}}]}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2}});
        let msg = from_chat(&answer, "m", "msg_1");
        assert_eq!(msg["stop_reason"], "tool_use");
        assert_eq!(msg["content"][0]["input"], json!({"path": "b"}));
        assert_eq!(msg["usage"]["input_tokens"], 5);
    }
}
