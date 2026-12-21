use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("XML parse error: {0}")]
    Xml(String),

    #[error("unexpected or unsupported stanza: {0}")]
    UnsupportedStanza(String),

    #[error("missing required attribute or field: {0}")]
    MissingField(String),

    #[error("invalid attribute value for {0}: {1}")]
    InvalidValue(String, String),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("UTF-8 error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

pub type Result<T> = std::result::Result<T, ProtoError>;
