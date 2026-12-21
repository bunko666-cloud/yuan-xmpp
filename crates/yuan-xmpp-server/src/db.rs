use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use serde_json::{json, Value};
use tokio_postgres::{Client, NoTls};

pub const MIGRATION_001: &str = include_str!("../../../migrations/001_init.sql");
pub const AUDIT_CONTEXT: &str = "yuan-xmpp-audit-v1";
pub const TRANSCRIPT_CONTEXT: &str = "yuan-xmpp-tx-v1";
pub const BLIND_IDX_CONTEXT: &str = "yuan-xmpp-jid-v1";

pub async fn connect_pg(pg_url: &str) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = tokio_postgres::connect(pg_url, NoTls).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::error!("postgres connection error: {e}");
        }
    });
    Ok(client)
}

pub async fn init_db(client: &Client) -> Result<(), tokio_postgres::Error> {
    client.batch_execute(MIGRATION_001).await
}

pub async fn upsert_ca_state(
    client: &Client,
    ca_org: &str,
    ca_pk: &str,
    crl_json: Option<&Value>,
) -> Result<(), tokio_postgres::Error> {
    let existing = client
        .query_opt("SELECT id FROM zt_ca_state WHERE id = 1", &[])
        .await?;
    if existing.is_some() {
        client
            .execute(
                "UPDATE zt_ca_state SET ca_org = $1, ca_pk = $2, crl_json = $3, updated_at = now() WHERE id = 1",
                &[&ca_org, &ca_pk, &crl_json],
            )
            .await?;
        return Ok(());
    }

    let kem_row = client
        .query_one("SELECT hfu_kem_keygen('srv-storage-v1') AS kp", &[])
        .await?;
    let kp: Value = kem_row.get("kp");
    let kem_pk = kp["pk"].as_str().unwrap_or_default().to_string();
    let kem_sk = kp["sk"].as_str().unwrap_or_default().to_string();

    let mut blind_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut blind_key);
    let blind_idx_key_b64 = B64.encode(blind_key);

    client
        .execute(
            "INSERT INTO zt_ca_state (id, ca_org, ca_pk, crl_json, storage_kem_pk, storage_kem_sk, blind_idx_key_b64)              VALUES (1, $1, $2, $3, $4, $5, $6)",
            &[
                &ca_org,
                &ca_pk,
                &crl_json,
                &kem_pk,
                &kem_sk,
                &blind_idx_key_b64,
            ],
        )
        .await?;
    Ok(())
}

pub async fn update_crl(client: &Client, crl_json: &Value) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "UPDATE zt_ca_state SET crl_json = $1, updated_at = now() WHERE id = 1",
            &[&crl_json],
        )
        .await?;
    Ok(())
}

pub async fn append_audit(
    client: &Client,
    event_type: &str,
    actor_jid: &str,
    record_json: &Value,
) -> Result<String, tokio_postgres::Error> {
    let prev_hash: String = match client
        .query_opt(
            "SELECT entry_hash FROM zt_audit_log ORDER BY id DESC LIMIT 1",
            &[],
        )
        .await?
    {
        Some(r) => r.get("entry_hash"),
        None => "0".repeat(64),
    };

    let row = client
        .query_one(
            "SELECT dgj_audit_link($1::text, $2::jsonb, $3::text) AS h",
            &[&prev_hash, &record_json, &AUDIT_CONTEXT],
        )
        .await?;
    let entry_hash: String = row.get("h");

    client
        .execute(
            "INSERT INTO zt_audit_log (event_type, actor_jid, record_json, prev_hash, entry_hash)              VALUES ($1, $2, $3, $4, $5)",
            &[&event_type, &actor_jid, &record_json, &prev_hash, &entry_hash],
        )
        .await?;
    Ok(entry_hash)
}

pub async fn verify_cert_in_pg(
    client: &Client,
    cert_json: &Value,
    now_epoch: i64,
) -> Result<Value, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT dgj_verify_cert($1::jsonb, ca_pk, $2::bigint, crl_json) AS res              FROM zt_ca_state WHERE id = 1",
            &[&cert_json, &now_epoch],
        )
        .await?;
    Ok(row.get("res"))
}

pub async fn upsert_user(
    client: &Client,
    jid: &str,
    cert_res: &Value,
    cert_json: &Value,
) -> Result<(), tokio_postgres::Error> {
    let subject_id = cert_res["subject_id"].as_str().unwrap_or(jid);
    let display_name = cert_res["display_name"].as_str().unwrap_or(jid);
    let role = cert_res["role"].as_str().unwrap_or("Staff");
    let dept = cert_res["dept"].as_str().unwrap_or("General");
    let serial = cert_res["serial"].as_str().unwrap_or("");

    let bidx_row = client
        .query_one(
            "SELECT hfu_blind_index($1::text, blind_idx_key_b64, $2::text, 16) AS bidx              FROM zt_ca_state WHERE id = 1",
            &[&jid, &BLIND_IDX_CONTEXT],
        )
        .await?;
    let jid_blind_index: String = bidx_row.get("bidx");

    client
        .execute(
            "INSERT INTO zt_users (jid, jid_blind_index, subject_id, display_name, role, dept, cert_serial, cert_json, status)              VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active')              ON CONFLICT (jid) DO UPDATE SET                display_name = EXCLUDED.display_name,                role = EXCLUDED.role,                dept = EXCLUDED.dept,                cert_serial = EXCLUDED.cert_serial,                cert_json = EXCLUDED.cert_json,                status = 'active',                updated_at = now()",
            &[
                &jid,
                &jid_blind_index,
                &subject_id,
                &display_name,
                &role,
                &dept,
                &serial,
                &cert_json,
            ],
        )
        .await?;
    Ok(())
}

pub async fn publish_prekey(
    client: &Client,
    jid: &str,
    prekey_json: &Value,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "UPDATE zt_users SET prekey_bundle_json = $1, updated_at = now() WHERE jid = $2",
            &[&prekey_json, &jid],
        )
        .await?;
    Ok(())
}

pub async fn fetch_prekey(
    client: &Client,
    jid: &str,
) -> Result<Option<Value>, tokio_postgres::Error> {
    let row = client
        .query_opt(
            "SELECT prekey_bundle_json FROM zt_users WHERE jid = $1",
            &[&jid],
        )
        .await?;
    Ok(row.and_then(|r| r.get::<_, Option<Value>>("prekey_bundle_json")))
}

pub async fn list_roster(client: &Client) -> Result<Value, tokio_postgres::Error> {
    let rows = client
        .query(
            "SELECT jid, display_name, role, dept, cert_serial, (prekey_bundle_json IS NOT NULL) AS has_prekey, status              FROM zt_users ORDER BY jid",
            &[],
        )
        .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "jid": r.get::<_, String>("jid"),
                "display_name": r.get::<_, String>("display_name"),
                "role": r.get::<_, String>("role"),
                "dept": r.get::<_, String>("dept"),
                "cert_serial": r.get::<_, String>("cert_serial"),
                "has_prekey": r.get::<_, bool>("has_prekey"),
                "status": r.get::<_, String>("status"),
            })
        })
        .collect();
    Ok(Value::Array(items))
}

pub async fn join_room(
    client: &Client,
    room_jid: &str,
    member_jid: &str,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "INSERT INTO zt_rooms (room_jid, name, current_epoch) VALUES ($1, $1, 1)              ON CONFLICT (room_jid) DO NOTHING",
            &[&room_jid],
        )
        .await?;
    client
        .execute(
            "INSERT INTO zt_room_members (room_jid, member_jid, joined_epoch, active)              VALUES ($1, $2, (SELECT current_epoch FROM zt_rooms WHERE room_jid = $1), TRUE)              ON CONFLICT (room_jid, member_jid) DO UPDATE SET active = TRUE",
            &[&room_jid, &member_jid],
        )
        .await?;
    Ok(())
}

pub async fn leave_room(
    client: &Client,
    room_jid: &str,
    member_jid: &str,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "UPDATE zt_room_members SET active = FALSE WHERE room_jid = $1 AND member_jid = $2",
            &[&room_jid, &member_jid],
        )
        .await?;
    Ok(())
}

pub async fn list_active_room_members(
    client: &Client,
    room_jid: &str,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let rows = client
        .query(
            "SELECT member_jid FROM zt_room_members WHERE room_jid = $1 AND active = TRUE ORDER BY member_jid",
            &[&room_jid],
        )
        .await?;
    Ok(rows.into_iter().map(|r| r.get("member_jid")).collect())
}

pub async fn check_replay(
    client: &Client,
    session_key: &str,
    seq: i64,
) -> Result<(bool, String), tokio_postgres::Error> {
    let current_state: Option<Value> = client
        .query_opt(
            "SELECT window_state FROM zt_replay_windows WHERE session_key = $1",
            &[&session_key],
        )
        .await?
        .map(|r| r.get("window_state"));

    let row = match current_state {
        Some(st) => {
            client
                .query_one(
                    "SELECT hcy_replay_check($1::jsonb, $2::bigint, 128) AS res",
                    &[&st, &seq],
                )
                .await?
        }
        None => {
            let init_win = json!({
                "format": "hcy-v1",
                "kind": "replay_window",
                "initialized": false,
                "highest_seq": 0,
                "window_size": 128,
                "bitmap_hex": "00000000000000000000000000000000"
            });
            client
                .query_one(
                    "SELECT hcy_replay_check($1::jsonb, $2::bigint, 128) AS res",
                    &[&init_win, &seq],
                )
                .await?
        }
    };

    let res: Value = row.get("res");
    let accepted = res["accepted"].as_bool().unwrap_or(false);
    let reason = res["reason"].as_str().unwrap_or("unknown").to_string();

    if accepted {
        let new_state = &res["state"];
        client
            .execute(
                "INSERT INTO zt_replay_windows (session_key, window_state) VALUES ($1, $2)                  ON CONFLICT (session_key) DO UPDATE SET window_state = EXCLUDED.window_state, updated_at = now()",
                &[&session_key, new_state],
            )
            .await?;
    }

    Ok((accepted, reason))
}

#[allow(clippy::too_many_arguments)]
pub async fn seal_and_store_message(
    client: &Client,
    stanza_id: &str,
    conv_key: &str,
    from_jid: &str,
    to_jid: &str,
    msg_type: &str,
    ext_kind: &str,
    opaque_json: &str,
    frame_digest: &str,
    delivered: bool,
) -> Result<String, tokio_postgres::Error> {
    let prev_hash: String = match client
        .query_opt(
            "SELECT transcript_hash FROM zt_messages WHERE conv_key = $1 ORDER BY id DESC LIMIT 1",
            &[&conv_key],
        )
        .await?
    {
        Some(r) => r.get("transcript_hash"),
        None => "0".repeat(64),
    };

    let row = client
        .query_one(
            "SELECT                hcy_transcript_link($1::text, $2::text, $3::text) AS tx_hash,                hfu_seal($4::text, storage_kem_pk, $5::text, 'srv-storage-v1') AS sealed              FROM zt_ca_state WHERE id = 1",
            &[
                &prev_hash,
                &frame_digest,
                &TRANSCRIPT_CONTEXT,
                &opaque_json,
                &conv_key,
            ],
        )
        .await?;

    let tx_hash: String = row.get("tx_hash");
    let sealed: String = row.get("sealed");

    client
        .execute(
            "INSERT INTO zt_messages              (stanza_id, conv_key, from_jid, to_jid, msg_type, ext_kind, sealed_envelope, frame_digest, prev_transcript_hash, transcript_hash, delivered)              VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            &[
                &stanza_id,
                &conv_key,
                &from_jid,
                &to_jid,
                &msg_type,
                &ext_kind,
                &sealed,
                &frame_digest,
                &prev_hash,
                &tx_hash,
                &delivered,
            ],
        )
        .await?;

    Ok(tx_hash)
}

#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub id: i64,
    pub stanza_id: String,
    pub from_jid: String,
    pub to_jid: String,
    pub msg_type: String,
    pub ext_kind: String,
    pub opaque_json: String,
    pub transcript_hash: String,
}

pub async fn fetch_and_mark_undelivered(
    client: &Client,
    to_jid: &str,
) -> Result<Vec<StoredMessage>, tokio_postgres::Error> {
    let rows = client
        .query(
            "SELECT m.id, m.stanza_id, m.from_jid, m.to_jid, m.msg_type, m.ext_kind, m.transcript_hash,                     hfu_open(m.sealed_envelope, c.storage_kem_sk, m.conv_key) AS opaque_json              FROM zt_messages m CROSS JOIN zt_ca_state c              WHERE c.id = 1 AND m.to_jid = $1 AND m.delivered = FALSE              ORDER BY m.id ASC",
            &[&to_jid],
        )
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: i64 = r.get("id");
        out.push(StoredMessage {
            id,
            stanza_id: r.get("stanza_id"),
            from_jid: r.get("from_jid"),
            to_jid: r.get("to_jid"),
            msg_type: r.get("msg_type"),
            ext_kind: r.get("ext_kind"),
            opaque_json: r.get("opaque_json"),
            transcript_hash: r.get("transcript_hash"),
        });
    }

    if !out.is_empty() {
        let ids: Vec<i64> = out.iter().map(|m| m.id).collect();
        client
            .execute(
                "UPDATE zt_messages SET delivered = TRUE WHERE id = ANY($1)",
                &[&ids],
            )
            .await?;
    }

    Ok(out)
}

pub async fn query_mam_archive(
    client: &Client,
    conv_key: &str,
    limit: i64,
) -> Result<Value, tokio_postgres::Error> {
    let rows = client
        .query(
            "SELECT m.stanza_id, m.from_jid, m.to_jid, m.msg_type, m.ext_kind, m.frame_digest, m.transcript_hash,                     hfu_open(m.sealed_envelope, c.storage_kem_sk, m.conv_key) AS opaque_json              FROM zt_messages m CROSS JOIN zt_ca_state c              WHERE c.id = 1 AND m.conv_key = $1              ORDER BY m.id ASC LIMIT $2",
            &[&conv_key, &limit],
        )
        .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "stanza_id": r.get::<_, String>("stanza_id"),
                "from": r.get::<_, String>("from_jid"),
                "to": r.get::<_, String>("to_jid"),
                "msg_type": r.get::<_, String>("msg_type"),
                "ext_kind": r.get::<_, String>("ext_kind"),
                "frame_digest": r.get::<_, String>("frame_digest"),
                "transcript_hash": r.get::<_, String>("transcript_hash"),
                "opaque_payload": r.get::<_, String>("opaque_json"),
            })
        })
        .collect();
    Ok(Value::Array(items))
}

pub async fn verify_and_record_directive(
    client: &Client,
    stanza_id: &str,
    from_jid: &str,
    to_jid: &str,
    directive_json: &Value,
    required_role: &str,
    now_epoch: i64,
) -> Result<Value, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT dgj_verify_directive($1::jsonb, ca_pk, $2::bigint, crl_json, $3::text) AS res              FROM zt_ca_state WHERE id = 1",
            &[&directive_json, &now_epoch, &required_role],
        )
        .await?;
    let res: Value = row.get("res");
    let valid = res["valid"].as_bool().unwrap_or(false);
    let reason = res["reason"].as_str().unwrap_or("unknown");
    let action = directive_json["action"].as_str().unwrap_or("UNKNOWN");
    let nonce = directive_json["nonce"].as_str().unwrap_or("");

    client
        .execute(
            "INSERT INTO zt_directives (stanza_id, from_jid, to_jid, action, nonce, verified, reason, directive_json)              VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &stanza_id,
                &from_jid,
                &to_jid,
                &action,
                &nonce,
                &valid,
                &reason,
                &directive_json,
            ],
        )
        .await?;

    let ev = if valid {
        "DIRECTIVE_ACCEPTED"
    } else {
        "DIRECTIVE_REJECTED"
    };
    append_audit(
        client,
        ev,
        from_jid,
        &json!({
            "stanza_id": stanza_id,
            "to": to_jid,
            "action": action,
            "nonce": nonce,
            "valid": valid,
            "reason": reason,
        }),
    )
    .await?;

    Ok(res)
}

pub async fn upsert_multisig_proposal(
    client: &Client,
    proposal_json: &Value,
    actor_jid: &str,
) -> Result<String, tokio_postgres::Error> {
    let pid = proposal_json["proposal_id"]
        .as_str()
        .unwrap_or("unknown-proposal")
        .to_string();

    client
        .execute(
            "INSERT INTO zt_multisig_proposals (proposal_id, proposal_json, approvals_json, status)              VALUES ($1, $2, '[]'::jsonb, 'pending')              ON CONFLICT (proposal_id) DO UPDATE SET proposal_json = EXCLUDED.proposal_json, updated_at = now()",
            &[&pid, &proposal_json],
        )
        .await?;

    append_audit(
        client,
        "MULTISIG_PROPOSED",
        actor_jid,
        &json!({
            "proposal_id": pid,
            "action": proposal_json["action"],
            "amount_twd": proposal_json["amount_twd"],
            "threshold": proposal_json["threshold"],
        }),
    )
    .await?;

    Ok(pid)
}

pub async fn add_multisig_ballot_and_verify(
    client: &Client,
    proposal_id: &str,
    approval_json: &Value,
    actor_jid: &str,
    now_epoch: i64,
) -> Result<Value, tokio_postgres::Error> {
    let row = client
        .query_opt(
            "SELECT proposal_json, approvals_json FROM zt_multisig_proposals WHERE proposal_id = $1",
            &[&proposal_id],
        )
        .await?;

    let (proposal_json, mut approvals): (Value, Vec<Value>) = match row {
        Some(r) => {
            let pj: Value = r.get("proposal_json");
            let aj: Value = r.get("approvals_json");
            let arr = aj.as_array().cloned().unwrap_or_default();
            (pj, arr)
        }
        None => {
            return Ok(json!({
                "approved": false,
                "reason": "proposal_not_found",
                "proposal_id": proposal_id,
            }));
        }
    };

    approvals.push(approval_json.clone());
    let approvals_val = Value::Array(approvals);

    let vrow = client
        .query_one(
            "SELECT dgj_proposal_verify($1::jsonb, $2::jsonb, ca_pk, $3::bigint, crl_json) AS res              FROM zt_ca_state WHERE id = 1",
            &[&proposal_json, &approvals_val, &now_epoch],
        )
        .await?;
    let verdict: Value = vrow.get("res");
    let approved = verdict["approved"].as_bool().unwrap_or(false);
    let status = if approved { "approved" } else { "pending" };

    client
        .execute(
            "UPDATE zt_multisig_proposals SET approvals_json = $1, status = $2, verdict_json = $3, updated_at = now()              WHERE proposal_id = $4",
            &[&approvals_val, &status, &verdict, &proposal_id],
        )
        .await?;

    let ev = if approved {
        "MULTISIG_APPROVED"
    } else {
        "MULTISIG_BALLOT"
    };
    append_audit(
        client,
        ev,
        actor_jid,
        &json!({
            "proposal_id": proposal_id,
            "approved": approved,
            "approve_count": verdict["approve_count"],
            "threshold": verdict["threshold"],
            "reason": verdict["reason"],
        }),
    )
    .await?;

    Ok(verdict)
}
