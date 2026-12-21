use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use daguanjiu_core::crypto::hybrid_verify;
use yuan_xmpp_proto::{
    IqPayload, IqType, MessageExt, MessageType, SaslCertAuthPayload, Stanza, SASL_MECH_DGJ_CERT,
};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_postgres::Client;

use crate::db;

pub type OutboundTx = mpsc::UnboundedSender<Stanza>;

pub struct ServerState {
    pub domain: String,
    pub db: Arc<Client>,
    pub sessions: RwLock<HashMap<String, OutboundTx>>,
    pub chain_lock: Mutex<()>,
}

impl ServerState {
    pub fn new(domain: String, db: Arc<Client>) -> Self {
        Self {
            domain,
            db,
            sessions: RwLock::new(HashMap::new()),
            chain_lock: Mutex::new(()),
        }
    }

    pub fn now_epoch() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_798_000_000)
    }

    pub fn canonical_conv_key(a: &str, b: &str, is_group: bool) -> String {
        if is_group {
            format!("muc:{b}")
        } else if a <= b {
            format!("dm:{a}|{b}")
        } else {
            format!("dm:{b}|{a}")
        }
    }

    pub async fn authenticate_sasl(
        &self,
        mechanism: &str,
        payload_b64: &str,
        expected_challenge: &str,
        tx: OutboundTx,
    ) -> Result<(String, Vec<Stanza>), (String, String)> {
        if mechanism != SASL_MECH_DGJ_CERT {
            return Err((
                "invalid-mechanism".into(),
                format!("unsupported mechanism {mechanism}"),
            ));
        }

        let payload = SaslCertAuthPayload::from_b64(payload_b64)
            .map_err(|e| ("malformed-request".into(), format!("bad sasl payload: {e}")))?;

        if payload.challenge != expected_challenge {
            return Err(("not-authorized".into(), "challenge_mismatch".into()));
        }

        let now = Self::now_epoch();
        let cert_res = db::verify_cert_in_pg(&self.db, &payload.cert, now)
            .await
            .map_err(|e| ("temporary-auth-failure".into(), format!("db error: {e}")))?;

        let valid = cert_res["valid"].as_bool().unwrap_or(false);
        let reason = cert_res["reason"]
            .as_str()
            .unwrap_or("cert_invalid")
            .to_string();

        if !valid {
            let _guard = self.chain_lock.lock().await;
            let _ = db::append_audit(
                &self.db,
                "LOGIN_REJECTED",
                &payload.jid,
                &json!({
                    "reason": reason,
                    "serial": cert_res["serial"],
                    "revoked": cert_res["revoked"],
                }),
            )
            .await;
            return Err(("not-authorized".into(), reason));
        }

        let member_pk = payload.cert["member_pk"].as_str().unwrap_or("");
        let sig_ok = hybrid_verify(
            member_pk,
            "yuan-xmpp-sasl-v1",
            expected_challenge.as_bytes(),
            &payload.challenge_sig,
        );
        if !sig_ok {
            let _guard = self.chain_lock.lock().await;
            let _ = db::append_audit(
                &self.db,
                "LOGIN_REJECTED",
                &payload.jid,
                &json!({"reason": "invalid_challenge_signature"}),
            )
            .await;
            return Err(("not-authorized".into(), "invalid_challenge_signature".into()));
        }

        {
            let _guard = self.chain_lock.lock().await;
            db::upsert_user(&self.db, &payload.jid, &cert_res, &payload.cert)
                .await
                .map_err(|e| ("temporary-auth-failure".into(), format!("upsert error: {e}")))?;
            let _ = db::append_audit(
                &self.db,
                "LOGIN_OK",
                &payload.jid,
                &json!({
                    "role": cert_res["role"],
                    "dept": cert_res["dept"],
                    "serial": cert_res["serial"],
                }),
            )
            .await;
        }

        self.sessions.write().await.insert(payload.jid.clone(), tx);

        // Fetch any offline messages (unsealed from hufu storage wrapper back to opaque hcy-v1)
        let offline = db::fetch_and_mark_undelivered(&self.db, &payload.jid)
            .await
            .unwrap_or_default();
        let offline_stanzas: Vec<Stanza> = offline
            .into_iter()
            .map(|m| {
                let ext = match m.ext_kind.as_str() {
                    "hcy-handshake" => Some(MessageExt::HcyHandshake {
                        json: m.opaque_json,
                    }),
                    "hcy-ratchet" => Some(MessageExt::HcyRatchet {
                        seq: None,
                        json: m.opaque_json,
                    }),
                    "hcy-group" => Some(MessageExt::HcyGroup {
                        epoch: None,
                        seq: None,
                        json: m.opaque_json,
                    }),
                    "hcy-chunk" => Some(MessageExt::HcyChunk {
                        json: m.opaque_json,
                    }),
                    _ => Some(MessageExt::HcyRatchet {
                        seq: None,
                        json: m.opaque_json,
                    }),
                };
                Stanza::Message {
                    msg_type: MessageType::parse(&m.msg_type).unwrap_or(MessageType::Chat),
                    id: m.stanza_id,
                    from: Some(m.from_jid),
                    to: Some(m.to_jid),
                    body: Some("[E2E:hcy-v1]".into()),
                    extension: ext,
                    error_text: None,
                }
            })
            .collect();

        Ok((payload.jid, offline_stanzas))
    }

    pub async fn unregister_session(&self, jid: &str) {
        self.sessions.write().await.remove(jid);
    }

    pub async fn deliver_to(&self, target_jid: &str, stanza: Stanza) -> bool {
        let guard = self.sessions.read().await;
        if let Some(tx) = guard.get(target_jid) {
            tx.send(stanza).is_ok()
        } else {
            false
        }
    }

    pub async fn handle_authenticated_stanza(
        &self,
        authed_jid: &str,
        stanza: Stanza,
        reply_tx: &OutboundTx,
    ) {
        match stanza {
            Stanza::Iq {
                iq_type,
                id,
                payload,
                ..
            } => {
                self.handle_iq(authed_jid, iq_type, id, payload, reply_tx)
                    .await;
            }
            Stanza::Presence {
                to: Some(room_jid),
                presence_type,
                muc_join,
                ..
            } => {
                if presence_type.as_deref() == Some("unavailable") {
                    let _ = db::leave_room(&self.db, &room_jid, authed_jid).await;
                } else if muc_join || room_jid.contains("@conference.") {
                    let _ = db::join_room(&self.db, &room_jid, authed_jid).await;
                    let _ = reply_tx.send(Stanza::Presence {
                        from: Some(room_jid),
                        to: Some(authed_jid.to_string()),
                        presence_type: None,
                        show: Some("chat".into()),
                        status: Some("joined".into()),
                        muc_join: true,
                    });
                }
            }
            Stanza::Message {
                msg_type,
                id,
                to,
                body,
                extension,
                ..
            } => {
                self.handle_message(authed_jid, msg_type, id, to, body, extension, reply_tx)
                    .await;
            }
            _ => {}
        }
    }

    async fn handle_iq(
        &self,
        authed_jid: &str,
        iq_type: IqType,
        id: String,
        payload: Option<IqPayload>,
        reply_tx: &OutboundTx,
    ) {
        match payload {
            Some(IqPayload::HcyPrekey { action, jid, json }) => {
                if action == "publish" && iq_type == IqType::Set {
                    match serde_json::from_str::<Value>(&json) {
                        Ok(val) => {
                            let _ = db::publish_prekey(&self.db, authed_jid, &val).await;
                            let _ = reply_tx.send(Stanza::Iq {
                                iq_type: IqType::Result,
                                id,
                                from: Some(self.domain.clone()),
                                to: Some(authed_jid.to_string()),
                                payload: Some(IqPayload::HcyPrekey {
                                    action: "publish".into(),
                                    jid: Some(authed_jid.to_string()),
                                    json: r#"{"status":"ok"}"#.into(),
                                }),
                            });
                        }
                        Err(e) => {
                            let _ = reply_tx.send(iq_error(&self.domain, authed_jid, id, &e.to_string()));
                        }
                    }
                } else {
                    let target = jid.unwrap_or_else(|| authed_jid.to_string());
                    match db::fetch_prekey(&self.db, &target).await {
                        Ok(Some(val)) => {
                            let _ = reply_tx.send(Stanza::Iq {
                                iq_type: IqType::Result,
                                id,
                                from: Some(self.domain.clone()),
                                to: Some(authed_jid.to_string()),
                                payload: Some(IqPayload::HcyPrekey {
                                    action: "fetch".into(),
                                    jid: Some(target),
                                    json: val.to_string(),
                                }),
                            });
                        }
                        _ => {
                            let _ = reply_tx.send(iq_error(
                                &self.domain,
                                authed_jid,
                                id,
                                "prekey_not_found",
                            ));
                        }
                    }
                }
            }
            Some(IqPayload::DgjRoster { .. }) => {
                let roster = db::list_roster(&self.db)
                    .await
                    .unwrap_or_else(|_| Value::Array(vec![]));
                let _ = reply_tx.send(Stanza::Iq {
                    iq_type: IqType::Result,
                    id,
                    from: Some(self.domain.clone()),
                    to: Some(authed_jid.to_string()),
                    payload: Some(IqPayload::DgjRoster {
                        json: roster.to_string(),
                    }),
                });
            }
            Some(IqPayload::MamQuery {
                query_id,
                with_jid,
                limit,
                ..
            }) => {
                let peer = with_jid.clone().unwrap_or_default();
                let is_group = peer.contains("@conference.");
                let conv_key = Self::canonical_conv_key(authed_jid, &peer, is_group);
                let lim = limit.unwrap_or(50) as i64;
                let archive = db::query_mam_archive(&self.db, &conv_key, lim)
                    .await
                    .unwrap_or_else(|_| Value::Array(vec![]));
                let _ = reply_tx.send(Stanza::Iq {
                    iq_type: IqType::Result,
                    id,
                    from: Some(self.domain.clone()),
                    to: Some(authed_jid.to_string()),
                    payload: Some(IqPayload::MamQuery {
                        query_id,
                        with_jid,
                        limit,
                        results_json: Some(archive.to_string()),
                    }),
                });
            }
            Some(IqPayload::DgjMultisig {
                action,
                proposal_id,
                json,
            }) => {
                let res_json = self
                    .process_multisig(authed_jid, &action, proposal_id.as_deref(), &json, None)
                    .await;
                let _ = reply_tx.send(Stanza::Iq {
                    iq_type: IqType::Result,
                    id,
                    from: Some(self.domain.clone()),
                    to: Some(authed_jid.to_string()),
                    payload: Some(IqPayload::DgjMultisig {
                        action,
                        proposal_id,
                        json: res_json.to_string(),
                    }),
                });
            }
            _ => {
                let _ = reply_tx.send(iq_error(
                    &self.domain,
                    authed_jid,
                    id,
                    "unsupported_iq_payload",
                ));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_message(
        &self,
        authed_jid: &str,
        msg_type: MessageType,
        id: String,
        to: Option<String>,
        body: Option<String>,
        extension: Option<MessageExt>,
        reply_tx: &OutboundTx,
    ) {
        let to_jid = match to {
            Some(t) => t,
            None => return,
        };
        let now = Self::now_epoch();

        match extension {
            Some(MessageExt::DgjDirective {
                required_role,
                json,
            }) => {
                let dir_val: Value = match serde_json::from_str(&json) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = reply_tx.send(msg_error(
                            &self.domain,
                            authed_jid,
                            id,
                            &format!("malformed_directive_json: {e}"),
                        ));
                        return;
                    }
                };
                let req_role = required_role.as_deref().unwrap_or("CEO");
                let verdict = {
                    let _guard = self.chain_lock.lock().await;
                    db::verify_and_record_directive(
                        &self.db, &id, authed_jid, &to_jid, &dir_val, req_role, now,
                    )
                    .await
                };

                match verdict {
                    Ok(v) if v["valid"].as_bool() == Some(true) => {
                        let out = Stanza::Message {
                            msg_type,
                            id,
                            from: Some(authed_jid.to_string()),
                            to: Some(to_jid.clone()),
                            body: Some("[DGJ-DIRECTIVE:VERIFIED]".into()),
                            extension: Some(MessageExt::DgjDirective {
                                required_role: Some(req_role.to_string()),
                                json,
                            }),
                            error_text: None,
                        };
                        let _ = self.deliver_to(&to_jid, out).await;
                    }
                    Ok(v) => {
                        let reason = v["reason"].as_str().unwrap_or("directive_rejected");
                        let _ = reply_tx.send(msg_error(
                            &self.domain,
                            authed_jid,
                            id,
                            &format!("directive_rejected:{reason}"),
                        ));
                    }
                    Err(e) => {
                        let _ = reply_tx.send(msg_error(
                            &self.domain,
                            authed_jid,
                            id,
                            &format!("db_error:{e}"),
                        ));
                    }
                }
            }
            Some(MessageExt::DgjMultisig {
                action,
                proposal_id,
                json,
            }) => {
                let verdict = self
                    .process_multisig(
                        authed_jid,
                        &action,
                        proposal_id.as_deref(),
                        &json,
                        Some(&to_jid),
                    )
                    .await;
                // Send verdict acknowledgement back to sender
                let _ = reply_tx.send(Stanza::Message {
                    msg_type: MessageType::Headline,
                    id: format!("{id}-ack"),
                    from: Some(self.domain.clone()),
                    to: Some(authed_jid.to_string()),
                    body: Some("[DGJ-MULTISIG:VERDICT]".into()),
                    extension: Some(MessageExt::DgjMultisig {
                        action: "verdict".into(),
                        proposal_id: proposal_id.clone(),
                        json: verdict.to_string(),
                    }),
                    error_text: None,
                });
                // If approved, deliver verified approval verdict to target (e.g. finance@island.tw)
                if verdict["approved"].as_bool() == Some(true) {
                    let _ = self
                        .deliver_to(
                            &to_jid,
                            Stanza::Message {
                                msg_type: MessageType::Headline,
                                id: format!("{id}-approved"),
                                from: Some(self.domain.clone()),
                                to: Some(to_jid.clone()),
                                body: Some("[DGJ-MULTISIG:APPROVED]".into()),
                                extension: Some(MessageExt::DgjMultisig {
                                    action: "approved".into(),
                                    proposal_id,
                                    json: verdict.to_string(),
                                }),
                                error_text: None,
                            },
                        )
                        .await;
                }
            }
            Some(ext) => {
                // E2E heichiyuan stanzas: hcy-handshake, hcy-ratchet, hcy-group, hcy-chunk
                let (ext_kind, opaque_json, maybe_seq, is_group) = match &ext {
                    MessageExt::HcyHandshake { json } => ("hcy-handshake", json.clone(), None, false),
                    MessageExt::HcyRatchet { seq, json } => ("hcy-ratchet", json.clone(), *seq, false),
                    MessageExt::HcyGroup { seq, json, .. } => ("hcy-group", json.clone(), *seq, true),
                    MessageExt::HcyChunk { json } => ("hcy-chunk", json.clone(), None, false),
                    _ => unreachable!(),
                };

                // Anti-replay gate via PG 19 hcy_replay_check
                if let Some(seq) = maybe_seq {
                    let replay_key = format!("{ext_kind}:{authed_jid}->{to_jid}");
                    match db::check_replay(&self.db, &replay_key, seq).await {
                        Ok((true, _)) => {}
                        Ok((false, reason)) => {
                            let _guard = self.chain_lock.lock().await;
                            let _ = db::append_audit(
                                &self.db,
                                "REPLAY_BLOCKED",
                                authed_jid,
                                &json!({
                                    "stanza_id": id,
                                    "to": to_jid,
                                    "seq": seq,
                                    "reason": reason,
                                }),
                            )
                            .await;
                            let _ = reply_tx.send(msg_error(
                                &self.domain,
                                authed_jid,
                                id,
                                &format!("replay_rejected:{reason}"),
                            ));
                            return;
                        }
                        Err(e) => {
                            let _ = reply_tx.send(msg_error(
                                &self.domain,
                                authed_jid,
                                id,
                                &format!("replay_check_error:{e}"),
                            ));
                            return;
                        }
                    }
                }

                let frame_digest = extract_frame_digest(&opaque_json);
                let conv_key = Self::canonical_conv_key(authed_jid, &to_jid, is_group);

                let out_stanza = Stanza::Message {
                    msg_type,
                    id: id.clone(),
                    from: Some(authed_jid.to_string()),
                    to: Some(to_jid.clone()),
                    body: Some(body.unwrap_or_else(|| "[E2E:hcy-v1]".into())),
                    extension: Some(ext),
                    error_text: None,
                };

                let delivered = if is_group || msg_type == MessageType::Groupchat {
                    let members = db::list_active_room_members(&self.db, &to_jid)
                        .await
                        .unwrap_or_default();
                    let mut any = false;
                    for m in members {
                        if m != authed_jid && self.deliver_to(&m, out_stanza.clone()).await {
                            any = true;
                        }
                    }
                    any
                } else {
                    self.deliver_to(&to_jid, out_stanza).await
                };

                let _guard = self.chain_lock.lock().await;
                let _ = db::seal_and_store_message(
                    &self.db,
                    &id,
                    &conv_key,
                    authed_jid,
                    &to_jid,
                    msg_type.as_str(),
                    ext_kind,
                    &opaque_json,
                    &frame_digest,
                    delivered,
                )
                .await;
            }
            None => {
                // Zero-trust policy: reject unencrypted plaintext chat messages without E2E or DGJ extension
                let _ = reply_tx.send(msg_error(
                    &self.domain,
                    authed_jid,
                    id,
                    "plaintext_rejected:zero_trust_requires_hcy_or_dgj_extension",
                ));
            }
        }
    }

    async fn process_multisig(
        &self,
        authed_jid: &str,
        action: &str,
        proposal_id: Option<&str>,
        json_str: &str,
        _target_jid: Option<&str>,
    ) -> Value {
        let val: Value = match serde_json::from_str(json_str) {
            Ok(v) => v,
            Err(e) => return json!({"approved": false, "reason": format!("bad_json:{e}")}),
        };
        let now = Self::now_epoch();
        let _guard = self.chain_lock.lock().await;
        match action {
            "propose" => match db::upsert_multisig_proposal(&self.db, &val, authed_jid).await {
                Ok(pid) => json!({"status": "proposed", "proposal_id": pid, "approved": false}),
                Err(e) => json!({"approved": false, "reason": format!("db_error:{e}")}),
            },
            "sign" => {
                let pid = proposal_id
                    .or_else(|| val["proposal_id"].as_str())
                    .unwrap_or("unknown");
                db::add_multisig_ballot_and_verify(&self.db, pid, &val, authed_jid, now)
                    .await
                    .unwrap_or_else(|e| json!({"approved": false, "reason": format!("db_error:{e}")}))
            }
            _ => json!({"approved": false, "reason": "unknown_multisig_action"}),
        }
    }
}

fn extract_frame_digest(opaque_json: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(opaque_json) {
        if let Some(d) = v["frame_digest"].as_str() {
            return d.to_string();
        }
    }
    blake3::hash(opaque_json.as_bytes()).to_hex().to_string()
}

fn iq_error(domain: &str, to: &str, id: String, reason: &str) -> Stanza {
    Stanza::Iq {
        iq_type: IqType::Error,
        id,
        from: Some(domain.to_string()),
        to: Some(to.to_string()),
        payload: Some(IqPayload::Error {
            condition: "bad-request".into(),
            text: Some(reason.to_string()),
        }),
    }
}

fn msg_error(domain: &str, to: &str, id: String, reason: &str) -> Stanza {
    Stanza::Message {
        msg_type: MessageType::Error,
        id,
        from: Some(domain.to_string()),
        to: Some(to.to_string()),
        body: None,
        extension: None,
        error_text: Some(reason.to_string()),
    }
}
