//! WebSocket endpoint for live dashboard updates.
//!
//! The browser first calls `POST /api/v1/auth/ws-ticket` (authenticated + CSRF
//! protected) and then connects with `?ticket=...`. A ticket is single-use and
//! expires after 60 seconds. Clients subscribe per guild; access is checked
//! again server-side for every subscription, so one tenant can never receive
//! another tenant's events.

use std::collections::HashSet;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::state::{SharedState, VERSION};

#[derive(Deserialize)]
pub struct WsQuery {
    pub ticket: Option<String>,
}

pub async fn ws_handler(
    State(state): State<SharedState>,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(ticket) = q.ticket.filter(|t| t.len() >= 32 && t.len() <= 64) else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": { "code": "unauthorized", "message": "Missing WebSocket ticket." } }))).into_response();
    };
    let Some(user_id) = state.tickets.redeem(&ticket) else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": { "code": "invalid_ticket", "message": "WebSocket ticket is invalid or expired." } }))).into_response();
    };
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |socket| handle_socket(socket, state, user_id))
}

async fn handle_socket(socket: WebSocket, state: SharedState, user_id: i64) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.realtime.subscribe();
    let mut subscribed: HashSet<i64> = HashSet::new();

    let hello = json!({ "type": "hello", "version": VERSION, "realtime": if state.realtime.redis_available() { "redis" } else { "in_process" } });
    if sender.send(Message::Text(hello.to_string())).await.is_err() {
        return;
    }

    loop {
        tokio::select! {
            event = rx.recv() => {
                match event {
                    Ok(value) => {
                        let guild_id = value.get("guild_id").and_then(|g| g.as_i64());
                        if let Some(gid) = guild_id {
                            if !subscribed.contains(&gid) { continue; }
                        } else if subscribed.is_empty() {
                            // Global events (bot status) only for clients with at least one subscription.
                            continue;
                        }
                        if sender.send(Message::Text(value.to_string())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        let note = json!({ "type": "lagged", "skipped": skipped });
                        if sender.send(Message::Text(note.to_string())).await.is_err() { break; }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if text.len() > 4096 { continue; }
                        let Ok(cmd) = serde_json::from_str::<Value>(&text) else { continue; };
                        match cmd.get("type").and_then(|t| t.as_str()) {
                            Some("subscribe") => {
                                if let Some(gid) = cmd.get("guild_id").and_then(|v| v.as_i64()) {
                                    let allowed = matches!(state.store.guild_access(user_id, gid).await, Ok(Some(_)));
                                    let reply = if allowed {
                                        subscribed.insert(gid);
                                        json!({ "type": "subscribed", "guild_id": gid })
                                    } else {
                                        json!({ "type": "error", "code": "access_denied", "guild_id": gid })
                                    };
                                    if sender.send(Message::Text(reply.to_string())).await.is_err() { break; }
                                }
                            }
                            Some("unsubscribe") => {
                                if let Some(gid) = cmd.get("guild_id").and_then(|v| v.as_i64()) {
                                    subscribed.remove(&gid);
                                }
                            }
                            Some("ping") => {
                                if sender.send(Message::Text(json!({ "type": "pong" }).to_string())).await.is_err() { break; }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}
