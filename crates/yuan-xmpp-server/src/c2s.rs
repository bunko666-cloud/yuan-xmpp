use std::sync::Arc;

use yuan_xmpp_proto::{serialize_stanza, Stanza, StanzaFramer, SASL_MECH_DGJ_CERT};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::router::ServerState;

pub async fn run_c2s_listener(
    listener: TcpListener,
    state: Arc<ServerState>,
) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_c2s_connection(stream, st).await {
                tracing::debug!("c2s session {peer} ended: {e}");
            }
        });
    }
}

async fn write_stanza(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    stanza: &Stanza,
) -> std::io::Result<()> {
    let xml = serialize_stanza(stanza);
    writer.write_all(xml.as_bytes()).await?;
    writer.flush().await
}

fn random_hex(n_bytes: usize) -> String {
    let mut b = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

async fn handle_c2s_connection(
    stream: TcpStream,
    state: Arc<ServerState>,
) -> std::io::Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Stanza>();

    let writer_task = tokio::spawn(async move {
        while let Some(stanza) = rx.recv().await {
            if write_stanza(&mut writer, &stanza).await.is_err() {
                break;
            }
        }
    });

    let mut framer = StanzaFramer::new();
    let mut buf = vec![0u8; 16384];
    let mut authed_jid: Option<String> = None;
    let challenge = random_hex(16);
    let stream_id = random_hex(8);

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if framer.push_bytes(&buf[..n]).is_err() {
            break;
        }

        while let Ok(Some(stanza)) = framer.next_stanza() {
            match stanza {
                Stanza::StreamOpen { .. } => {
                    let _ = tx.send(Stanza::StreamOpen {
                        to: None,
                        from: Some(state.domain.clone()),
                        id: Some(stream_id.clone()),
                        version: "1.0".into(),
                    });
                    if authed_jid.is_none() {
                        let _ = tx.send(Stanza::StreamFeatures {
                            mechanisms: vec![SASL_MECH_DGJ_CERT.into()],
                            challenge: Some(challenge.clone()),
                        });
                    }
                }
                Stanza::StreamClose => {
                    let _ = tx.send(Stanza::StreamClose);
                    if let Some(j) = authed_jid.take() {
                        state.unregister_session(&j).await;
                    }
                    drop(tx);
                    let _ = writer_task.await;
                    return Ok(());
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
                            for msg in offline {
                                let _ = tx.send(msg);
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
                    } else {
                        let _ = tx.send(Stanza::SaslFailure {
                            condition: "not-authorized".into(),
                            text: Some("authentication_required".into()),
                        });
                    }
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
