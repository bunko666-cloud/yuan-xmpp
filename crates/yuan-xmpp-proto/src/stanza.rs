use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Result;

pub const NS_JABBER_CLIENT: &str = "jabber:client";
pub const NS_STREAMS: &str = "http://etherx.jabber.org/streams";
pub const NS_FRAMING: &str = "urn:ietf:params:xml:ns:xmpp-framing";
pub const NS_SASL: &str = "urn:ietf:params:xml:ns:xmpp-sasl";
pub const NS_MUC: &str = "http://jabber.org/protocol/muc";
pub const NS_MAM: &str = "urn:xmpp:mam:2";
pub const NS_HCY: &str = "urn:tw-wildlife:heichiyuan:1";
pub const NS_DGJ: &str = "urn:tw-wildlife:daguanjiu:1";
pub const SASL_MECH_DGJ_CERT: &str = "DGJ-CERT";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaslCertAuthPayload {
    pub jid: String,
    pub cert: Value,
    pub challenge: String,
    pub challenge_sig: String,
}

impl SaslCertAuthPayload {
    pub fn to_b64(&self) -> Result<String> {
        let json = serde_json::to_vec(self)?;
        Ok(B64.encode(json))
    }

    pub fn from_b64(input: &str) -> Result<Self> {
        let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = B64.decode(cleaned)?;
        let parsed = serde_json::from_slice(&bytes)?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IqType {
    Get,
    Set,
    Result,
    Error,
}

impl IqType {
    pub fn as_str(&self) -> &'static str {
        match self {
            IqType::Get => "get",
            IqType::Set => "set",
            IqType::Result => "result",
            IqType::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "get" => Some(IqType::Get),
            "set" => Some(IqType::Set),
            "result" => Some(IqType::Result),
            "error" => Some(IqType::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IqPayload {
    HcyPrekey {
        action: String,
        jid: Option<String>,
        json: String,
    },
    DgjRoster {
        json: String,
    },
    DgjMultisig {
        action: String,
        proposal_id: Option<String>,
        json: String,
    },
    MamQuery {
        query_id: Option<String>,
        with_jid: Option<String>,
        limit: Option<u32>,
        results_json: Option<String>,
    },
    Error {
        condition: String,
        text: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageType {
    Chat,
    Groupchat,
    Headline,
    Error,
    Normal,
}

impl MessageType {
    pub fn as_str(&self) -> &'static str {
        match self {
            MessageType::Chat => "chat",
            MessageType::Groupchat => "groupchat",
            MessageType::Headline => "headline",
            MessageType::Error => "error",
            MessageType::Normal => "normal",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "chat" => Some(MessageType::Chat),
            "groupchat" => Some(MessageType::Groupchat),
            "headline" => Some(MessageType::Headline),
            "error" => Some(MessageType::Error),
            "normal" => Some(MessageType::Normal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageExt {
    HcyHandshake {
        json: String,
    },
    HcyRatchet {
        seq: Option<i64>,
        json: String,
    },
    HcyGroup {
        epoch: Option<i32>,
        seq: Option<i64>,
        json: String,
    },
    HcyChunk {
        json: String,
    },
    DgjDirective {
        required_role: Option<String>,
        json: String,
    },
    DgjMultisig {
        action: String,
        proposal_id: Option<String>,
        json: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stanza {
    StreamOpen {
        to: Option<String>,
        from: Option<String>,
        id: Option<String>,
        version: String,
    },
    StreamFeatures {
        mechanisms: Vec<String>,
        challenge: Option<String>,
    },
    StreamClose,
    SaslAuth {
        mechanism: String,
        payload_b64: String,
    },
    SaslSuccess {
        payload_b64: Option<String>,
    },
    SaslFailure {
        condition: String,
        text: Option<String>,
    },
    Iq {
        iq_type: IqType,
        id: String,
        from: Option<String>,
        to: Option<String>,
        payload: Option<IqPayload>,
    },
    Presence {
        from: Option<String>,
        to: Option<String>,
        presence_type: Option<String>,
        show: Option<String>,
        status: Option<String>,
        muc_join: bool,
    },
    Message {
        msg_type: MessageType,
        id: String,
        from: Option<String>,
        to: Option<String>,
        body: Option<String>,
        extension: Option<MessageExt>,
        error_text: Option<String>,
    },
}
