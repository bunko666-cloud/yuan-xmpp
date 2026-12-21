use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use yuan_xmpp_proto::{parse_stanza, serialize_stanza, Stanza, SASL_MECH_DGJ_CERT};
use rand::RngCore;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMsg;

use crate::router::ServerState;

pub async fn run_ws_listener(
    listener: TcpListener,
    state: Arc<ServerState>,
) -> std::io::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_ws_or_healthz(stream, st).await;
        });
    }
}

async fn handle_ws_or_healthz(mut stream: TcpStream, state: Arc<ServerState>) -> std::io::Result<()> {
    let mut peek_buf = [0u8; 512];
    let n = stream.peek(&mut peek_buf).await?;
    let head = String::from_utf8_lossy(&peek_buf[..n]);

    if head.starts_with("GET /healthz") {
        let mut drain = [0u8; 1024];
        let _ = stream.read(&mut drain).await;
        let body = json!({
            "status": "ok",
            "service": "yuan-xmpp-server",
            "version": env!("CARGO_PKG_VERSION"),
            "domain": state.domain,
            "zero_trust": ["hufu", "daguanjiu", "heichiyuan"],
            "openssl_dependency": false
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await?;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let ws_stream = match tokio_tungstenite::accept_async(stream).await {
        Ok(ws) => ws,
        Err(_) => return Ok(()),
    };

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Stanza>();

    let writer_task = tokio::spawn(async move {
        while let Some(stanza) = rx.recv().await {
            let xml = serialize_stanza(&stanza);
            if ws_write.send(WsMsg::Text(xml.into())).await.is_err() {
                break;
            }
        }
    });

    let mut ch_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut ch_bytes);
    let challenge = hex::encode(ch_bytes);
    let mut authed_jid: Option<String> = None;

    while let Some(Ok(msg)) = ws_read.next().await {
        let text = match msg {
            WsMsg::Text(t) => t.to_string(),
            WsMsg::Close(_) => break,
            _ => continue,
        };
        let stanza = match parse_stanza(&text) {
            Ok(s) => s,
            Err(_) => continue,
        };
        match stanza {
            Stanza::StreamOpen { .. } => {
                let _ = tx.send(Stanza::StreamOpen {
                    to: None,
                    from: Some(state.domain.clone()),
                    id: Some("ws-1".into()),
                    version: "1.0".into(),
                });
                let _ = tx.send(Stanza::StreamFeatures {
                    mechanisms: vec![SASL_MECH_DGJ_CERT.into()],
                    challenge: Some(challenge.clone()),
                });
            }
            Stanza::StreamClose => {
                let _ = tx.send(Stanza::StreamClose);
                break;
            }
            Stanza::SaslAuth {
                mechanism,
                payload_b64,
            } => {
                match state
                    .authenticate_sasl(&mechanism, &payload_b64, &challenge, tx.clone())
                    .await
                {
                    Ok((jid, offline)) => {
                        authed_jid = Some(jid);
                        let _ = tx.send(Stanza::SaslSuccess { payload_b64: None });
                        for m in offline {
                            let _ = tx.send(m);
                        }
                    }
                    Err((cond, text)) => {
                        let _ = tx.send(Stanza::SaslFailure {
                            condition: cond,
                            text: Some(text),
                        });
                    }
                }
            }
            other => {
                if let Some(ref jid) = authed_jid {
                    state.handle_authenticated_stanza(jid, other, &tx).await;
                }
            }
        }
    }

    if let Some(j) = authed_jid {
        state.unregister_session(&j).await;
    }
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}
