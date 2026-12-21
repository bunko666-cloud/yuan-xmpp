use std::collections::BTreeMap;

use heichiyuan_core::group::GroupState;
use heichiyuan_core::ratchet::{PrekeyBundlePair, RatchetState};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactEntry {
    pub jid: String,
    pub display_name: String,
    pub role: String,
    pub badge: String,
    pub cert_fingerprint: String,
    pub crl_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineItem {
    pub timestamp: String,
    pub sender: String,
    pub tag: String,
    pub text: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityInspector {
    pub peer_jid: String,
    pub cert_fingerprint: String,
    pub crl_state: String,
    pub pq_suite: String,
    pub dh_step: u64,
    pub send_count: u64,
    pub recv_count: u64,
    pub replay_highest_seq: i64,
    pub transcript_hash: String,
}

#[derive(Debug, Clone)]
pub struct ClientVault {
    pub jid: String,
    pub display_name: String,
    pub role: String,
    pub cert_serial: String,
    pub prekey_pair: Option<PrekeyBundlePair>,
    pub ratchets: BTreeMap<String, RatchetState>,
    pub groups: BTreeMap<String, GroupState>,
    pub contacts: Vec<ContactEntry>,
    pub timeline: Vec<TimelineItem>,
    pub inspector: SecurityInspector,
}

impl ClientVault {
    pub fn demo_enterprise_state() -> Self {
        let contacts = vec![
            ContactEntry {
                jid: "ceo@island.tw".into(),
                display_name: "Chairman Lin".into(),
                role: "CEO".into(),
                badge: "[CA OK] [PQ-E2E]".into(),
                cert_fingerprint: "b3:9a4f1c2e8d71".into(),
                crl_status: "VALID (v2)".into(),
            },
            ContactEntry {
                jid: "cfo@island.tw".into(),
                display_name: "CFO Chen".into(),
                role: "CFO".into(),
                badge: "[CA OK] [PQ-E2E]".into(),
                cert_fingerprint: "b3:4e7b810c3a52".into(),
                crl_status: "VALID (v2)".into(),
            },
            ContactEntry {
                jid: "treasury@conference.island.tw".into(),
                display_name: "Treasury MUC (Epoch 2)".into(),
                role: "MUC".into(),
                badge: "[SENDER-KEY E2]".into(),
                cert_fingerprint: "muc:epoch-2".into(),
                crl_status: "ROTATED".into(),
            },
            ContactEntry {
                jid: "ex_staff@island.tw".into(),
                display_name: "Former Staff".into(),
                role: "Staff".into(),
                badge: "[REVOKED X]".into(),
                cert_fingerprint: "b3:dead00019999".into(),
                crl_status: "REVOKED (CRL v2)".into(),
            },
        ];

        let timeline = vec![
            TimelineItem {
                timestamp: "15:20:01".into(),
                sender: "cfo@island.tw".into(),
                tag: "[DH#1]".into(),
                text: "PQ Hybrid X25519+ML-KEM-768 session established with finance@island.tw.".into(),
                verified: true,
            },
            TimelineItem {
                timestamp: "15:20:04".into(),
                sender: "server@island.tw".into(),
                tag: "[BLOCKED]".into(),
                text: "Forged CEO wire directive rejected by PG 19 dgj_verify_directive (invalid_ca_signature).".into(),
                verified: false,
            },
            TimelineItem {
                timestamp: "15:20:09".into(),
                sender: "ceo@island.tw + cfo@island.tw".into(),
                tag: "[2/2 APPROVED]".into(),
                text: "Supplier wire NT$3,500,000 verified via PG 19 dgj_proposal_verify.".into(),
                verified: true,
            },
        ];

        let inspector = SecurityInspector {
            peer_jid: "cfo@island.tw".into(),
            cert_fingerprint: "b3:4e7b810c3a52".into(),
            crl_state: "VALID (CRL v2, 1 revoked)".into(),
            pq_suite: "X25519 + ML-KEM-768 / Ed25519 + ML-DSA-65".into(),
            dh_step: 2,
            send_count: 3,
            recv_count: 3,
            replay_highest_seq: 2,
            transcript_hash: "8c4f9b21e0a7d354f1129a08c7e5b312a4f09d88".into(),
        };

        Self {
            jid: "finance@island.tw".into(),
            display_name: "Treasury Desk".into(),
            role: "Finance".into(),
            cert_serial: "ser-fin-003".into(),
            prekey_pair: None,
            ratchets: BTreeMap::new(),
            groups: BTreeMap::new(),
            contacts,
            timeline,
            inspector,
        }
    }
}
