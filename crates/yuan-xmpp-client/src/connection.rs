use std::time::Duration;

use daguanjiu_core::crypto::hybrid_sign;
use yuan_xmpp_proto::{
    serialize_stanza, IqPayload, IqType, SaslCertAuthPayload, Stanza, StanzaFramer,
    SASL_MECH_DGJ_CERT,
};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("proto error: {0}")]
    Proto(#[from] yuan_xmpp_proto::ProtoError),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("authentication failed ({condition}): {text}")]
    AuthFailed { condition: String, text: String },
    #[error("unexpected stanza: {0}")]
    Unexpected(String),
    #[error("timeout waiting for stanza")]
    Timeout,
}

pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Debug)]
pub struct XmppClient {
    pub jid: String,
    pub domain: String,
    stream: TcpStream,
    framer: StanzaFramer,
}

impl XmppClient {
    pub async fn connect_and_auth(
        addr: &str,
        domain: &str,
        jid: &str,
        member_sk: &str,
        cert_val: &Value,
    ) -> Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        let mut client = Self {
            jid: jid.to_string(),
            domain: domain.to_string(),
            stream,
            framer: StanzaFramer::new(),
        };

        client
            .send_stanza(&Stanza::StreamOpen {
                to: Some(domain.to_string()),
                from: Some(jid.to_string()),
                id: None,
                version: "1.0".into(),
            })
            .await?;

        // Expect StreamOpen and StreamFeatures
        let mut challenge = None;
        for _ in 0..4 {
            match client.recv_stanza_timeout(Duration::from_secs(5)).await? {
                Stanza::StreamOpen { .. } => continue,
                Stanza::StreamFeatures {
                    challenge: Some(ch),
                    ..
                } => {
                    challenge = Some(ch);
                    break;
                }
                other => return Err(ClientError::Unexpected(format!("{other:?}"))),
            }
        }
        let challenge =
            challenge.ok_or_else(|| ClientError::Unexpected("missing sasl challenge".into()))?;

        let sig = hybrid_sign(member_sk, "yuan-xmpp-sasl-v1", challenge.as_bytes())
            .map_err(|e| ClientError::Crypto(e.to_string()))?;

        let auth_payload = SaslCertAuthPayload {
            jid: jid.to_string(),
            cert: cert_val.clone(),
            challenge,
            challenge_sig: sig,
        };
        let payload_b64 = auth_payload.to_b64()?;

        client
            .send_stanza(&Stanza::SaslAuth {
                mechanism: SASL_MECH_DGJ_CERT.into(),
                payload_b64,
            })
            .await?;

        match client.recv_stanza_timeout(Duration::from_secs(5)).await? {
            Stanza::SaslSuccess { .. } => Ok(client),
            Stanza::SaslFailure { condition, text } => Err(ClientError::AuthFailed {
                condition,
                text: text.unwrap_or_default(),
            }),
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    pub async fn send_stanza(&mut self, stanza: &Stanza) -> Result<()> {
        let xml = serialize_stanza(stanza);
        self.stream.write_all(xml.as_bytes()).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn recv_stanza(&mut self) -> Result<Stanza> {
        loop {
            if let Some(st) = self.framer.next_stanza()? {
                return Ok(st);
            }
            let mut buf = [0u8; 16384];
            let n = self.stream.read(&mut buf).await?;
            if n == 0 {
                return Err(ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "server closed stream",
                )));
            }
            self.framer.push_bytes(&buf[..n])?;
        }
    }

    pub async fn recv_stanza_timeout(&mut self, dur: Duration) -> Result<Stanza> {
        tokio::time::timeout(dur, self.recv_stanza())
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    pub async fn publish_prekey(&mut self, id: &str, prekey_pk_json: &str) -> Result<Stanza> {
        self.send_stanza(&Stanza::Iq {
            iq_type: IqType::Set,
            id: id.into(),
            from: Some(self.jid.clone()),
            to: Some(self.domain.clone()),
            payload: Some(IqPayload::HcyPrekey {
                action: "publish".into(),
                jid: Some(self.jid.clone()),
                json: prekey_pk_json.into(),
            }),
        })
        .await?;
        self.recv_stanza_timeout(Duration::from_secs(5)).await
    }

    pub async fn fetch_prekey(&mut self, id: &str, target_jid: &str) -> Result<String> {
        self.send_stanza(&Stanza::Iq {
            iq_type: IqType::Get,
            id: id.into(),
            from: Some(self.jid.clone()),
            to: Some(self.domain.clone()),
            payload: Some(IqPayload::HcyPrekey {
                action: "fetch".into(),
                jid: Some(target_jid.into()),
                json: String::new(),
            }),
        })
        .await?;
        match self.recv_stanza_timeout(Duration::from_secs(5)).await? {
            Stanza::Iq {
                iq_type: IqType::Result,
                payload: Some(IqPayload::HcyPrekey { json, .. }),
                ..
            } => Ok(json),
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    pub async fn join_muc(&mut self, room_jid: &str) -> Result<Stanza> {
        self.send_stanza(&Stanza::Presence {
            from: Some(self.jid.clone()),
            to: Some(room_jid.into()),
            presence_type: None,
            show: Some("chat".into()),
            status: Some("online".into()),
            muc_join: true,
        })
        .await?;
        self.recv_stanza_timeout(Duration::from_secs(5)).await
    }

    pub async fn leave_muc(&mut self, room_jid: &str) -> Result<()> {
        self.send_stanza(&Stanza::Presence {
            from: Some(self.jid.clone()),
            to: Some(room_jid.into()),
            presence_type: Some("unavailable".into()),
            show: None,
            status: None,
            muc_join: false,
        })
        .await
    }

    pub async fn close(mut self) -> Result<()> {
        let _ = self.send_stanza(&Stanza::StreamClose).await;
        let _ = self.stream.shutdown().await;
        Ok(())
    }
}
