use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use daguanjiu_core::cert::{ca_keygen, issue_cert, member_keygen, revoke_list_sign};
use daguanjiu_core::directive::sign_directive;
use daguanjiu_core::multisig::{proposal_create, proposal_sign};
use heichiyuan_core::group::{
    group_decrypt, group_encrypt, group_init, group_open_distribution, group_rotate,
    group_seal_distribution,
};
use heichiyuan_core::ratchet::{
    prekey_keygen, ratchet_decrypt, ratchet_encrypt, session_accept, session_init,
    HandshakeMessage, PrekeyPublicBundle, RatchetFrame,
};
use yuan_xmpp_client::connection::{ClientError, XmppClient};
use yuan_xmpp_proto::{MessageExt, MessageType, Stanza};
use yuan_xmpp_server::{c2s, db, router::ServerState, ws};
use serde_json::{json, to_value, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test]
async fn live_pg19_zero_trust_xmpp_seven_scenarios() {
    let pg_url = match std::env::var("YUAN_LIVE_PG_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            eprintln!("Skipping live_pg19_zero_trust_xmpp_seven_scenarios (YUAN_LIVE_PG_URL not set)");
            return;
        }
    };

    let t0 = Instant::now();
    let domain = "island.tw";
    let now = now_epoch();

    // 1. Connect to live PG 19.0, initialize schema, clean tables for deterministic run
    let pg = Arc::new(db::connect_pg(&pg_url).await.expect("connect PG 19"));
    db::init_db(&pg).await.expect("init_db");
    pg.batch_execute(
        "TRUNCATE zt_audit_log, zt_multisig_proposals, zt_directives, zt_messages,          zt_replay_windows, zt_room_members, zt_rooms, zt_users, zt_ca_state RESTART IDENTITY CASCADE;",
    )
    .await
    .expect("truncate test tables");

    // Provision Enterprise CA + 4 member certificates (Ed25519 + ML-DSA-65)
    let ca = ca_keygen("Island Holdings", "ca-root-v1").unwrap();
    let ceo_kp = member_keygen("emp-ceo", "Chairman Lin", "CEO", "Executive", "ceo-v1").unwrap();
    let cfo_kp = member_keygen("emp-cfo", "CFO Chen", "CFO", "Finance", "cfo-v1").unwrap();
    let fin_kp = member_keygen("emp-fin", "Treasury Desk", "Finance", "Finance", "fin-v1").unwrap();
    let ex_kp = member_keygen("emp-ex", "Former Staff", "Staff", "Ops", "ex-v1").unwrap();

    let ceo_cert = to_value(
        issue_cert(
            &ca.sk, "Island Holdings", "emp-ceo", "Chairman Lin", "CEO", "Executive",
            &ceo_kp.pk, 100_000_000, now - 3600, now + 86400, "ser-ceo-001",
        ).unwrap()
    ).unwrap();
    let cfo_cert = to_value(
        issue_cert(
            &ca.sk, "Island Holdings", "emp-cfo", "CFO Chen", "CFO", "Finance",
            &cfo_kp.pk, 50_000_000, now - 3600, now + 86400, "ser-cfo-002",
        ).unwrap()
    ).unwrap();
    let fin_cert = to_value(
        issue_cert(
            &ca.sk, "Island Holdings", "emp-fin", "Treasury Desk", "Finance", "Finance",
            &fin_kp.pk, 10_000_000, now - 3600, now + 86400, "ser-fin-003",
        ).unwrap()
    ).unwrap();
    let ex_cert = to_value(
        issue_cert(
            &ca.sk, "Island Holdings", "emp-ex", "Former Staff", "Staff", "Ops",
            &ex_kp.pk, 1_000_000, now - 3600, now + 86400, "ser-ex-004",
        ).unwrap()
    ).unwrap();

    // Empty initial CRL (v1)
    let crl_v1 = to_value(
        revoke_list_sign(&ca.sk, "Island Holdings", vec![], now - 60, 1).unwrap()
    ).unwrap();
    db::upsert_ca_state(&pg, "Island Holdings", &ca.pk, Some(&crl_v1))
        .await
        .expect("upsert CA state");

    // Start real TCP XMPP C2S + WS/healthz server on ephemeral local ports
    let state = Arc::new(ServerState::new(domain.to_string(), Arc::clone(&pg)));
    let c2s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c2s_addr = c2s_listener.local_addr().unwrap().to_string();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap().to_string();

    let c2s_task = tokio::spawn(c2s::run_c2s_listener(c2s_listener, Arc::clone(&state)));
    let ws_task = tokio::spawn(ws::run_ws_listener(ws_listener, Arc::clone(&state)));

    // Quick /healthz check on WS port
    {
        let mut s = TcpStream::connect(&ws_addr).await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK") && resp.contains("yuan-xmpp-server"));
    }

    // -------------------------------------------------------------------------
    // Scenario 1: Enterprise CA & Valid Cert Login (DGJ-CERT SASL over TCP XMPP)
    // -------------------------------------------------------------------------
    let mut ceo = XmppClient::connect_and_auth(&c2s_addr, domain, "ceo@island.tw", &ceo_kp.sk, &ceo_cert)
        .await
        .expect("CEO valid cert login");
    let mut cfo = XmppClient::connect_and_auth(&c2s_addr, domain, "cfo@island.tw", &cfo_kp.sk, &cfo_cert)
        .await
        .expect("CFO valid cert login");
    let mut fin = XmppClient::connect_and_auth(&c2s_addr, domain, "finance@island.tw", &fin_kp.sk, &fin_cert)
        .await
        .expect("Finance valid cert login");
    let ex_initial = XmppClient::connect_and_auth(&c2s_addr, domain, "ex_staff@island.tw", &ex_kp.sk, &ex_cert)
        .await
        .expect("ex_staff initial login before revocation");
    ex_initial.close().await.unwrap();
    println!("[Scenario 1 PASS] 4 valid Ed25519+ML-DSA-65 certs authenticated via PG 19 dgj_verify_cert");

    // -------------------------------------------------------------------------
    // Scenario 2: Revoked Cert Login Rejection
    // -------------------------------------------------------------------------
    let crl_v2 = to_value(
        revoke_list_sign(&ca.sk, "Island Holdings", vec!["ser-ex-004".into()], now, 2).unwrap()
    ).unwrap();
    db::update_crl(&pg, &crl_v2).await.expect("update CRL v2");

    let revoked_attempt =
        XmppClient::connect_and_auth(&c2s_addr, domain, "ex_staff@island.tw", &ex_kp.sk, &ex_cert).await;
    match revoked_attempt {
        Err(ClientError::AuthFailed { condition, text }) => {
            assert_eq!(condition, "not-authorized");
            assert!(text.contains("revoked"), "expected revoked reason, got: {text}");
            println!("[Scenario 2 PASS] Revoked cert rejected by PG 19 CRL: {condition} ({text})");
        }
        other => panic!("expected AuthFailed for revoked cert, got {other:?}"),
    }

    // -------------------------------------------------------------------------
    // Scenario 3: PQ Hybrid Handshake + Out-of-Order Double Ratchet + Replay Rejection
    // -------------------------------------------------------------------------
    let fin_prekey = prekey_keygen("finance@island.tw", "fin-pk-v1").unwrap();
    let cfo_prekey = prekey_keygen("cfo@island.tw", "cfo-pk-v1").unwrap();
    fin.publish_prekey("pk-pub-fin", &serde_json::to_string(&fin_prekey.pk_bundle).unwrap())
        .await
        .unwrap();
    cfo.publish_prekey("pk-pub-cfo", &serde_json::to_string(&cfo_prekey.pk_bundle).unwrap())
        .await
        .unwrap();

    let fetched_fin_pk_json = cfo.fetch_prekey("pk-get-fin", "finance@island.tw").await.unwrap();
    let fetched_fin_pk: PrekeyPublicBundle = serde_json::from_str(&fetched_fin_pk_json).unwrap();

    let init_out = session_init("cfo@island.tw", &fetched_fin_pk).unwrap();
    let mut cfo_ratchet = init_out.state;
    let hs_json = serde_json::to_string(&init_out.handshake_msg).unwrap();

    cfo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Chat,
        id: "hs-01".into(),
        from: Some("cfo@island.tw".into()),
        to: Some("finance@island.tw".into()),
        body: Some("[E2E:hcy-v1]".into()),
        extension: Some(MessageExt::HcyHandshake { json: hs_json }),
        error_text: None,
    })
    .await
    .unwrap();

    let fin_rx_hs = fin.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();
    let hs_msg: HandshakeMessage = match fin_rx_hs {
        Stanza::Message {
            extension: Some(MessageExt::HcyHandshake { json }),
            ..
        } => serde_json::from_str(&json).unwrap(),
        other => panic!("expected HcyHandshake, got {other:?}"),
    };
    let mut fin_ratchet = session_accept("finance@island.tw", &fin_prekey.sk_bundle, &hs_msg)
        .unwrap()
        .state;

    // Encrypt 3 secret messages and deliver out-of-order: seq 2, 0, 1
    let secret_msgs = [
        "SECRET_ALPHA_WIRE_REF_9001: Prepare Q4 supplier settlement",
        "SECRET_BETA_IBAN_8821: Verify TW-004 treasury subaccount",
        "SECRET_GAMMA_CUTOFF_1530: Hold release until 2-of-2 multisig",
    ];
    let aad = "dm:cfo@island.tw|finance@island.tw";
    let mut frames = Vec::new();
    for m in &secret_msgs {
        let enc = ratchet_encrypt(&cfo_ratchet, m, aad).unwrap();
        cfo_ratchet = enc.state;
        frames.push(enc.frame);
    }

    for &seq in &[2usize, 0, 1] {
        cfo.send_stanza(&Stanza::Message {
            msg_type: MessageType::Chat,
            id: format!("r-msg-{seq}"),
            from: Some("cfo@island.tw".into()),
            to: Some("finance@island.tw".into()),
            body: Some("[E2E:hcy-v1]".into()),
            extension: Some(MessageExt::HcyRatchet {
                seq: Some(seq as i64),
                json: serde_json::to_string(&frames[seq]).unwrap(),
            }),
            error_text: None,
        })
        .await
        .unwrap();
    }

    let mut decrypted = Vec::new();
    for _ in 0..3 {
        let st = fin.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();
        let frame: RatchetFrame = match st {
            Stanza::Message {
                extension: Some(MessageExt::HcyRatchet { json, .. }),
                ..
            } => serde_json::from_str(&json).unwrap(),
            other => panic!("expected HcyRatchet, got {other:?}"),
        };
        let dec = ratchet_decrypt(&fin_ratchet, &frame, aad).unwrap();
        fin_ratchet = dec.state;
        decrypted.push((dec.msg_num, dec.plaintext, dec.was_out_of_order));
    }
    assert_eq!(decrypted[0].1, secret_msgs[2]);
    assert!(decrypted[0].2, "seq 2 arrived before 0 and 1");
    assert_eq!(decrypted[1].1, secret_msgs[0]);
    assert_eq!(decrypted[2].1, secret_msgs[1]);

    // Replay seq=1 -> server must reject via PG 19 hcy_replay_check
    cfo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Chat,
        id: "r-msg-replay".into(),
        from: Some("cfo@island.tw".into()),
        to: Some("finance@island.tw".into()),
        body: Some("[E2E:hcy-v1]".into()),
        extension: Some(MessageExt::HcyRatchet {
            seq: Some(1),
            json: serde_json::to_string(&frames[1]).unwrap(),
        }),
        error_text: None,
    })
    .await
    .unwrap();

    let replay_err = cfo.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();
    match replay_err {
        Stanza::Message {
            msg_type: MessageType::Error,
            error_text: Some(err),
            ..
        } => {
            assert!(err.contains("replay_rejected"), "unexpected error: {err}");
            println!("[Scenario 3 PASS] PQ X25519+ML-KEM-768 handshake + out-of-order Double Ratchet (2,0,1) decrypted + replay rejected ({err})");
        }
        other => panic!("expected replay error stanza, got {other:?}"),
    }

    // -------------------------------------------------------------------------
    // Scenario 4: Fake-CEO Impersonation Directive Blocked by PG 19
    // -------------------------------------------------------------------------
    let fake_ca = ca_keygen("Island Holdings", "fake-ca").unwrap();
    let fake_ceo_kp = member_keygen("emp-fake", "Chairman Lin", "CEO", "Executive", "fake-v1").unwrap();
    let fake_ceo_cert = to_value(
        issue_cert(
            &fake_ca.sk, "Island Holdings", "emp-fake", "Chairman Lin", "CEO", "Executive",
            &fake_ceo_kp.pk, 50_000_000, now - 3600, now + 86400, "ser-fake-999",
        ).unwrap()
    ).unwrap();
    let forged_dir = sign_directive(
        &fake_ceo_kp.sk,
        &fake_ceo_cert,
        "WIRE_TRANSFER",
        &json!({
            "amount_twd": 12_800_000,
            "destination": "Hong Kong Shell Account HK-9999",
            "note": "Urgent confidential wire"
        }),
        "nonce-scam-hk-01",
        now - 30,
        now + 600,
    )
    .unwrap();

    cfo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Chat,
        id: "dir-scam-01".into(),
        from: Some("cfo@island.tw".into()),
        to: Some("finance@island.tw".into()),
        body: None,
        extension: Some(MessageExt::DgjDirective {
            required_role: Some("CEO".into()),
            json: serde_json::to_string(&forged_dir).unwrap(),
        }),
        error_text: None,
    })
    .await
    .unwrap();

    let dir_err = cfo.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();
    match dir_err {
        Stanza::Message {
            msg_type: MessageType::Error,
            error_text: Some(err),
            ..
        } => {
            assert!(
                err.contains("directive_rejected") && err.contains("invalid_ca_signature"),
                "expected invalid_ca_signature, got: {err}"
            );
            println!("[Scenario 4 PASS] Fake-CEO NT$12.8M wire directive blocked by PG 19 dgj_verify_directive ({err})");
        }
        other => panic!("expected directive rejection error, got {other:?}"),
    }

    // -------------------------------------------------------------------------
    // Scenario 5: Legitimate M-of-N (2-of-2) Wire Approval via PG 19 dgj_proposal_verify
    // -------------------------------------------------------------------------
    let proposal = proposal_create(
        "prop-wire-3500k",
        "SUPPLIER_WIRE",
        &json!({"supplier": "Formosa Precision Co.", "amount_twd": 3_500_000}),
        2,
        vec!["CEO".into(), "CFO".into()],
        3_500_000,
        now - 10,
        now + 3600,
    )
    .unwrap();
    let prop_val = to_value(&proposal).unwrap();

    ceo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Chat,
        id: "ms-prop-1".into(),
        from: Some("ceo@island.tw".into()),
        to: Some("finance@island.tw".into()),
        body: None,
        extension: Some(MessageExt::DgjMultisig {
            action: "propose".into(),
            proposal_id: Some("prop-wire-3500k".into()),
            json: serde_json::to_string(&proposal).unwrap(),
        }),
        error_text: None,
    })
    .await
    .unwrap();
    let _ = ceo.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();

    let ceo_ballot = proposal_sign(&prop_val, &ceo_kp.sk, &ceo_cert, "approve", now, "CEO approved").unwrap();
    ceo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Chat,
        id: "ms-sign-ceo".into(),
        from: Some("ceo@island.tw".into()),
        to: Some("finance@island.tw".into()),
        body: None,
        extension: Some(MessageExt::DgjMultisig {
            action: "sign".into(),
            proposal_id: Some("prop-wire-3500k".into()),
            json: serde_json::to_string(&ceo_ballot).unwrap(),
        }),
        error_text: None,
    })
    .await
    .unwrap();
    let _ = ceo.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();

    let cfo_ballot = proposal_sign(&prop_val, &cfo_kp.sk, &cfo_cert, "approve", now, "CFO approved").unwrap();
    cfo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Chat,
        id: "ms-sign-cfo".into(),
        from: Some("cfo@island.tw".into()),
        to: Some("finance@island.tw".into()),
        body: None,
        extension: Some(MessageExt::DgjMultisig {
            action: "sign".into(),
            proposal_id: Some("prop-wire-3500k".into()),
            json: serde_json::to_string(&cfo_ballot).unwrap(),
        }),
        error_text: None,
    })
    .await
    .unwrap();
    let _ = cfo.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();

    // Finance receives the verified 2/2 APPROVED verdict stanza
    let fin_verdict_stanza = fin.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();
    match fin_verdict_stanza {
        Stanza::Message {
            extension: Some(MessageExt::DgjMultisig { action, json, .. }),
            ..
        } => {
            assert_eq!(action, "approved");
            let v: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(v["approved"], json!(true));
            assert_eq!(v["approve_count"], json!(2));
            println!("[Scenario 5 PASS] Legitimate NT$3.5M supplier wire 2-of-2 APPROVED delivered to finance@island.tw");
        }
        other => panic!("expected approved multisig stanza, got {other:?}"),
    }

    // -------------------------------------------------------------------------
    // Scenario 6: Group Sender Keys (MUC) + Ex-Employee Epoch 2 Rotation
    // -------------------------------------------------------------------------
    let room = "treasury@conference.island.tw";
    cfo.join_muc(room).await.unwrap();
    fin.join_muc(room).await.unwrap();

    let ex_prekey = prekey_keygen("ex_staff@island.tw", "ex-pk-v1").unwrap();
    let mut grp_sender_e1 = group_init(room, "cfo@island.tw", 1).unwrap();
    let dist_fin_e1 = group_seal_distribution(&grp_sender_e1, &fin_prekey.pk_bundle).unwrap();
    let dist_ex_e1 = group_seal_distribution(&grp_sender_e1, &ex_prekey.pk_bundle).unwrap();
    let mut fin_grp_e1 = group_open_distribution(&fin_prekey.sk_bundle, &dist_fin_e1).unwrap();
    let mut ex_grp_e1 = group_open_distribution(&ex_prekey.sk_bundle, &dist_ex_e1).unwrap();

    let g_enc1 = group_encrypt(&grp_sender_e1, "SECRET_MUC_EPOCH1_BRIEFING", room).unwrap();
    grp_sender_e1 = g_enc1.state;

    cfo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Groupchat,
        id: "muc-e1-0".into(),
        from: Some("cfo@island.tw".into()),
        to: Some(room.into()),
        body: Some("[E2E:hcy-v1]".into()),
        extension: Some(MessageExt::HcyGroup {
            epoch: Some(1),
            seq: Some(0),
            json: serde_json::to_string(&g_enc1.frame).unwrap(),
        }),
        error_text: None,
    })
    .await
    .unwrap();

    let fin_muc_rx1 = fin.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();
    let rx_frame_e1 = match fin_muc_rx1 {
        Stanza::Message {
            extension: Some(MessageExt::HcyGroup { json, .. }),
            ..
        } => serde_json::from_str(&json).unwrap(),
        other => panic!("expected HcyGroup e1, got {other:?}"),
    };
    let dec_fin1 = group_decrypt(&fin_grp_e1, &rx_frame_e1, room).unwrap();
    fin_grp_e1 = dec_fin1.state;
    assert_eq!(dec_fin1.plaintext, "SECRET_MUC_EPOCH1_BRIEFING");
    let dec_ex1 = group_decrypt(&ex_grp_e1, &rx_frame_e1, room).unwrap();
    ex_grp_e1 = dec_ex1.state;
    assert_eq!(dec_ex1.plaintext, "SECRET_MUC_EPOCH1_BRIEFING");

    // Rotate to Epoch 2 after removing ex_staff (only distribute to finance)
    let grp_sender_e2 = group_rotate(&grp_sender_e1, 2).unwrap();
    let dist_fin_e2 = group_seal_distribution(&grp_sender_e2, &fin_prekey.pk_bundle).unwrap();
    let fin_grp_e2 = group_open_distribution(&fin_prekey.sk_bundle, &dist_fin_e2).unwrap();
    let g_enc2 = group_encrypt(&grp_sender_e2, "SECRET_MUC_EPOCH2_POST_DEPARTURE", room).unwrap();

    cfo.send_stanza(&Stanza::Message {
        msg_type: MessageType::Groupchat,
        id: "muc-e2-1".into(),
        from: Some("cfo@island.tw".into()),
        to: Some(room.into()),
        body: Some("[E2E:hcy-v1]".into()),
        extension: Some(MessageExt::HcyGroup {
            epoch: Some(2),
            seq: Some(1),
            json: serde_json::to_string(&g_enc2.frame).unwrap(),
        }),
        error_text: None,
    })
    .await
    .unwrap();

    let fin_muc_rx2 = fin.recv_stanza_timeout(Duration::from_secs(5)).await.unwrap();
    let rx_frame_e2 = match fin_muc_rx2 {
        Stanza::Message {
            extension: Some(MessageExt::HcyGroup { json, .. }),
            ..
        } => serde_json::from_str(&json).unwrap(),
        other => panic!("expected HcyGroup e2, got {other:?}"),
    };
    let dec_fin2 = group_decrypt(&fin_grp_e2, &rx_frame_e2, room).unwrap();
    assert_eq!(dec_fin2.plaintext, "SECRET_MUC_EPOCH2_POST_DEPARTURE");
    assert!(
        group_decrypt(&ex_grp_e1, &rx_frame_e2, room).is_err(),
        "ex_staff must NOT decrypt epoch 2 group message"
    );
    let _ = fin_grp_e1;
    println!("[Scenario 6 PASS] MUC Sender Keys epoch 1 -> epoch 2 rotated; ex_staff locked out of epoch 2");

    // -------------------------------------------------------------------------
    // Scenario 7: Zero-Plaintext DB Audit + Transcript Chain + Audit Chain Verification
    // -------------------------------------------------------------------------
    let secrets_to_check = [
        "SECRET_ALPHA_WIRE_REF_9001",
        "SECRET_BETA_IBAN_8821",
        "SECRET_GAMMA_CUTOFF_1530",
        "SECRET_MUC_EPOCH1_BRIEFING",
        "SECRET_MUC_EPOCH2_POST_DEPARTURE",
    ];
    let mut plaintext_hits: i64 = 0;
    for s in &secrets_to_check {
        let row = pg
            .query_one(
                "SELECT count(*) AS cnt FROM zt_messages WHERE sealed_envelope LIKE $1",
                &[&format!("%{s}%")],
            )
            .await
            .unwrap();
        plaintext_hits += row.get::<_, i64>("cnt");
    }
    assert_eq!(plaintext_hits, 0, "DB must contain ZERO plaintext secrets");

    let msg_count: i64 = pg
        .query_one("SELECT count(*) AS cnt FROM zt_messages", &[])
        .await
        .unwrap()
        .get("cnt");
    assert_eq!(msg_count, 6); // 1 handshake + 3 ratchet + 2 group

    // Verify BLAKE3 transcript chain via PG 19 hcy_transcript_verify
    let tx_verify_row = pg
        .query_one(
            "SELECT hcy_transcript_verify(                (SELECT jsonb_agg(jsonb_build_object(                  'prev_hash', prev_transcript_hash,                  'frame_digest', frame_digest,                  'expected_hash', transcript_hash) ORDER BY id)                 FROM zt_messages WHERE conv_key = 'dm:cfo@island.tw|finance@island.tw'),                'yuan-xmpp-tx-v1') AS res",
            &[],
        )
        .await
        .unwrap();
    let tx_res: Value = tx_verify_row.get("res");
    assert_eq!(tx_res["valid"], json!(true), "transcript verify failed: {tx_res}");

    // Verify BLAKE3 audit log chain via PG 19 dgj_audit_verify
    let audit_verify_row = pg
        .query_one(
            "SELECT dgj_audit_verify(                (SELECT jsonb_agg(jsonb_build_object(                  'prev_hash', prev_hash,                  'record', record_json,                  'hash', entry_hash) ORDER BY id)                 FROM zt_audit_log),                'yuan-xmpp-audit-v1') AS res",
            &[],
        )
        .await
        .unwrap();
    let audit_res: Value = audit_verify_row.get("res");
    assert_eq!(audit_res["valid"], json!(true), "audit verify failed: {audit_res}");

    println!(
        "[Scenario 7 PASS] Zero-plaintext DB audit = {plaintext_hits} hits across {msg_count} sealed messages | hcy_transcript_verify={} (checked={}) | dgj_audit_verify={} (count={}) | total_elapsed={:.2} ms",
        tx_res["valid"],
        tx_res["checked"],
        audit_res["valid"],
        audit_res["count"],
        t0.elapsed().as_secs_f64() * 1000.0
    );

    ceo.close().await.unwrap();
    cfo.close().await.unwrap();
    fin.close().await.unwrap();
    c2s_task.abort();
    ws_task.abort();
}
