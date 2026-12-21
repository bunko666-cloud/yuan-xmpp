pub mod codec;
pub mod error;
pub mod framer;
pub mod stanza;

pub use codec::{parse_stanza, serialize_stanza};
pub use error::{ProtoError, Result};
pub use framer::StanzaFramer;
pub use stanza::{
    IqPayload, IqType, MessageExt, MessageType, SaslCertAuthPayload, Stanza, NS_DGJ, NS_FRAMING,
    NS_HCY, NS_JABBER_CLIENT, NS_MAM, NS_MUC, NS_SASL, NS_STREAMS, SASL_MECH_DGJ_CERT,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn roundtrip_stream_open_features_close() {
        let open = Stanza::StreamOpen {
            to: Some("island.tw".into()),
            from: Some("ceo@island.tw".into()),
            id: Some("sid-001".into()),
            version: "1.0".into(),
        };
        let xml = serialize_stanza(&open);
        assert_eq!(parse_stanza(&xml).unwrap(), open);

        let features = Stanza::StreamFeatures {
            mechanisms: vec![SASL_MECH_DGJ_CERT.into()],
            challenge: Some("deadbeef01234567".into()),
        };
        assert_eq!(parse_stanza(&serialize_stanza(&features)).unwrap(), features);

        assert_eq!(
            parse_stanza(&serialize_stanza(&Stanza::StreamClose)).unwrap(),
            Stanza::StreamClose
        );
    }

    #[test]
    fn roundtrip_sasl_auth_success_failure() {
        let payload = SaslCertAuthPayload {
            jid: "ceo@island.tw".into(),
            cert: json!({"serial": "ser-001", "role": "CEO"}),
            challenge: "nonce-123".into(),
            challenge_sig: "sig-abc".into(),
        };
        let b64 = payload.to_b64().unwrap();
        assert_eq!(SaslCertAuthPayload::from_b64(&b64).unwrap(), payload);

        let auth = Stanza::SaslAuth {
            mechanism: SASL_MECH_DGJ_CERT.into(),
            payload_b64: b64,
        };
        assert_eq!(parse_stanza(&serialize_stanza(&auth)).unwrap(), auth);

        let ok = Stanza::SaslSuccess { payload_b64: None };
        assert_eq!(parse_stanza(&serialize_stanza(&ok)).unwrap(), ok);

        let fail = Stanza::SaslFailure {
            condition: "not-authorized".into(),
            text: Some("cert_revoked: serial ser-999".into()),
        };
        assert_eq!(parse_stanza(&serialize_stanza(&fail)).unwrap(), fail);
    }

    #[test]
    fn roundtrip_all_iq_payloads() {
        let cases = vec![
            Stanza::Iq {
                iq_type: IqType::Set,
                id: "iq-1".into(),
                from: Some("cfo@island.tw".into()),
                to: Some("island.tw".into()),
                payload: Some(IqPayload::HcyPrekey {
                    action: "publish".into(),
                    jid: Some("cfo@island.tw".into()),
                    json: r#"{"kid":"pk-1","x25519_pk":"abc"}"#.into(),
                }),
            },
            Stanza::Iq {
                iq_type: IqType::Result,
                id: "iq-2".into(),
                from: Some("island.tw".into()),
                to: Some("cfo@island.tw".into()),
                payload: Some(IqPayload::DgjRoster {
                    json: r#"[{"jid":"ceo@island.tw","role":"CEO"}]"#.into(),
                }),
            },
            Stanza::Iq {
                iq_type: IqType::Set,
                id: "iq-3".into(),
                from: Some("ceo@island.tw".into()),
                to: Some("island.tw".into()),
                payload: Some(IqPayload::DgjMultisig {
                    action: "propose".into(),
                    proposal_id: Some("prop-01".into()),
                    json: r#"{"threshold":2}"#.into(),
                }),
            },
            Stanza::Iq {
                iq_type: IqType::Get,
                id: "iq-4".into(),
                from: Some("finance@island.tw".into()),
                to: Some("island.tw".into()),
                payload: Some(IqPayload::MamQuery {
                    query_id: Some("q-1".into()),
                    with_jid: Some("cfo@island.tw".into()),
                    limit: Some(50),
                    results_json: None,
                }),
            },
        ];
        for c in cases {
            let xml = serialize_stanza(&c);
            assert_eq!(parse_stanza(&xml).unwrap(), c);
        }
    }

    #[test]
    fn roundtrip_presence_and_muc_join() {
        let pres = Stanza::Presence {
            from: Some("cfo@island.tw".into()),
            to: Some("treasury@conference.island.tw".into()),
            presence_type: None,
            show: Some("chat".into()),
            status: Some("Zero-Trust Ready".into()),
            muc_join: true,
        };
        assert_eq!(parse_stanza(&serialize_stanza(&pres)).unwrap(), pres);
    }

    #[test]
    fn roundtrip_messages_and_xml_escaping() {
        let tricky = r#"{"note":"A < B & C > D "quoted" 'single'"}"#;
        let exts = vec![
            MessageExt::HcyHandshake {
                json: tricky.into(),
            },
            MessageExt::HcyRatchet {
                seq: Some(42),
                json: tricky.into(),
            },
            MessageExt::HcyGroup {
                epoch: Some(2),
                seq: Some(7),
                json: tricky.into(),
            },
            MessageExt::HcyChunk {
                json: tricky.into(),
            },
            MessageExt::DgjDirective {
                required_role: Some("CEO".into()),
                json: tricky.into(),
            },
            MessageExt::DgjMultisig {
                action: "sign".into(),
                proposal_id: Some("prop-wire-01".into()),
                json: tricky.into(),
            },
        ];
        for (idx, ext) in exts.into_iter().enumerate() {
            let msg = Stanza::Message {
                msg_type: MessageType::Chat,
                id: format!("m-{idx}"),
                from: Some("cfo@island.tw".into()),
                to: Some("finance@island.tw".into()),
                body: Some("[E2E:hcy-v1]".into()),
                extension: Some(ext),
                error_text: None,
            };
            let xml = serialize_stanza(&msg);
            assert_eq!(parse_stanza(&xml).unwrap(), msg);
        }
    }

    #[test]
    fn chunked_tcp_framer_reassembles_stream() {
        let stanzas = vec![
            Stanza::StreamOpen {
                to: Some("island.tw".into()),
                from: None,
                id: None,
                version: "1.0".into(),
            },
            Stanza::StreamFeatures {
                mechanisms: vec![SASL_MECH_DGJ_CERT.into()],
                challenge: Some("ch-01".into()),
            },
            Stanza::Message {
                msg_type: MessageType::Chat,
                id: "m-1".into(),
                from: Some("a@island.tw".into()),
                to: Some("b@island.tw".into()),
                body: Some("[E2E:hcy-v1]".into()),
                extension: Some(MessageExt::HcyRatchet {
                    seq: Some(0),
                    json: r#"{"ct":"xyz"}"#.into(),
                }),
                error_text: None,
            },
            Stanza::StreamClose,
        ];

        let wire: String = stanzas.iter().map(serialize_stanza).collect();
        let mut framer = StanzaFramer::new();
        let mut parsed = Vec::new();
        for chunk in wire.as_bytes().chunks(13) {
            framer.push_bytes(chunk).unwrap();
            while let Some(st) = framer.next_stanza().unwrap() {
                parsed.push(st);
            }
        }
        assert_eq!(parsed, stanzas);
    }
}
