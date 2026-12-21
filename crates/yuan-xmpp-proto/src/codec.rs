use quick_xml::escape::escape;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::error::{ProtoError, Result};
use crate::stanza::{
    IqPayload, IqType, MessageExt, MessageType, Stanza, NS_DGJ, NS_HCY, NS_JABBER_CLIENT, NS_MAM,
    NS_MUC, NS_SASL, NS_STREAMS,
};

fn esc(s: &str) -> String {
    escape(s).into_owned()
}

fn push_attr(out: &mut String, name: &str, val: &str) {
    out.push(' ');
    out.push_str(name);
    out.push_str("=\"");
    out.push_str(&esc(val));
    out.push('"');
}

pub fn serialize_stanza(stanza: &Stanza) -> String {
    let mut out = String::new();
    match stanza {
        Stanza::StreamOpen {
            to,
            from,
            id,
            version,
        } => {
            out.push_str("<stream:stream");
            push_attr(&mut out, "xmlns", NS_JABBER_CLIENT);
            push_attr(&mut out, "xmlns:stream", NS_STREAMS);
            if let Some(t) = to {
                push_attr(&mut out, "to", t);
            }
            if let Some(f) = from {
                push_attr(&mut out, "from", f);
            }
            if let Some(i) = id {
                push_attr(&mut out, "id", i);
            }
            push_attr(&mut out, "version", version);
            out.push('>');
        }
        Stanza::StreamFeatures {
            mechanisms,
            challenge,
        } => {
            out.push_str("<stream:features>");
            if !mechanisms.is_empty() {
                out.push_str("<mechanisms");
                push_attr(&mut out, "xmlns", NS_SASL);
                out.push('>');
                for m in mechanisms {
                    out.push_str("<mechanism>");
                    out.push_str(&esc(m));
                    out.push_str("</mechanism>");
                }
                out.push_str("</mechanisms>");
            }
            if let Some(ch) = challenge {
                out.push_str("<challenge");
                push_attr(&mut out, "xmlns", NS_DGJ);
                out.push('>');
                out.push_str(&esc(ch));
                out.push_str("</challenge>");
            }
            out.push_str("</stream:features>");
        }
        Stanza::StreamClose => {
            out.push_str("</stream:stream>");
        }
        Stanza::SaslAuth {
            mechanism,
            payload_b64,
        } => {
            out.push_str("<auth");
            push_attr(&mut out, "xmlns", NS_SASL);
            push_attr(&mut out, "mechanism", mechanism);
            out.push('>');
            out.push_str(&esc(payload_b64));
            out.push_str("</auth>");
        }
        Stanza::SaslSuccess { payload_b64 } => {
            out.push_str("<success");
            push_attr(&mut out, "xmlns", NS_SASL);
            if let Some(p) = payload_b64 {
                out.push('>');
                out.push_str(&esc(p));
                out.push_str("</success>");
            } else {
                out.push_str("/>");
            }
        }
        Stanza::SaslFailure { condition, text } => {
            out.push_str("<failure");
            push_attr(&mut out, "xmlns", NS_SASL);
            out.push('>');
            out.push('<');
            out.push_str(&esc(condition));
            out.push_str("/>");
            if let Some(t) = text {
                out.push_str("<text>");
                out.push_str(&esc(t));
                out.push_str("</text>");
            }
            out.push_str("</failure>");
        }
        Stanza::Iq {
            iq_type,
            id,
            from,
            to,
            payload,
        } => {
            out.push_str("<iq");
            push_attr(&mut out, "type", iq_type.as_str());
            push_attr(&mut out, "id", id);
            if let Some(f) = from {
                push_attr(&mut out, "from", f);
            }
            if let Some(t) = to {
                push_attr(&mut out, "to", t);
            }
            match payload {
                None => out.push_str("/>"),
                Some(p) => {
                    out.push('>');
                    match p {
                        IqPayload::HcyPrekey { action, jid, json } => {
                            out.push_str("<hcy-prekey");
                            push_attr(&mut out, "xmlns", NS_HCY);
                            push_attr(&mut out, "action", action);
                            if let Some(j) = jid {
                                push_attr(&mut out, "jid", j);
                            }
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</hcy-prekey>");
                        }
                        IqPayload::DgjRoster { json } => {
                            out.push_str("<dgj-roster");
                            push_attr(&mut out, "xmlns", NS_DGJ);
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</dgj-roster>");
                        }
                        IqPayload::DgjMultisig {
                            action,
                            proposal_id,
                            json,
                        } => {
                            out.push_str("<dgj-multisig");
                            push_attr(&mut out, "xmlns", NS_DGJ);
                            push_attr(&mut out, "action", action);
                            if let Some(pid) = proposal_id {
                                push_attr(&mut out, "proposal-id", pid);
                            }
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</dgj-multisig>");
                        }
                        IqPayload::MamQuery {
                            query_id,
                            with_jid,
                            limit,
                            results_json,
                        } => {
                            out.push_str("<query");
                            push_attr(&mut out, "xmlns", NS_MAM);
                            if let Some(qid) = query_id {
                                push_attr(&mut out, "queryid", qid);
                            }
                            if let Some(w) = with_jid {
                                push_attr(&mut out, "with", w);
                            }
                            if let Some(l) = limit {
                                push_attr(&mut out, "limit", &l.to_string());
                            }
                            if let Some(rj) = results_json {
                                out.push('>');
                                out.push_str(&esc(rj));
                                out.push_str("</query>");
                            } else {
                                out.push_str("/>");
                            }
                        }
                        IqPayload::Error { condition, text } => {
                            out.push_str("<error>");
                            out.push('<');
                            out.push_str(&esc(condition));
                            out.push_str("/>");
                            if let Some(t) = text {
                                out.push_str("<text>");
                                out.push_str(&esc(t));
                                out.push_str("</text>");
                            }
                            out.push_str("</error>");
                        }
                    }
                    out.push_str("</iq>");
                }
            }
        }
        Stanza::Presence {
            from,
            to,
            presence_type,
            show,
            status,
            muc_join,
        } => {
            out.push_str("<presence");
            if let Some(f) = from {
                push_attr(&mut out, "from", f);
            }
            if let Some(t) = to {
                push_attr(&mut out, "to", t);
            }
            if let Some(pt) = presence_type {
                push_attr(&mut out, "type", pt);
            }
            if show.is_none() && status.is_none() && !muc_join {
                out.push_str("/>");
            } else {
                out.push('>');
                if let Some(sh) = show {
                    out.push_str("<show>");
                    out.push_str(&esc(sh));
                    out.push_str("</show>");
                }
                if let Some(st) = status {
                    out.push_str("<status>");
                    out.push_str(&esc(st));
                    out.push_str("</status>");
                }
                if *muc_join {
                    out.push_str("<x");
                    push_attr(&mut out, "xmlns", NS_MUC);
                    out.push_str("/>");
                }
                out.push_str("</presence>");
            }
        }
        Stanza::Message {
            msg_type,
            id,
            from,
            to,
            body,
            extension,
            error_text,
        } => {
            out.push_str("<message");
            push_attr(&mut out, "type", msg_type.as_str());
            push_attr(&mut out, "id", id);
            if let Some(f) = from {
                push_attr(&mut out, "from", f);
            }
            if let Some(t) = to {
                push_attr(&mut out, "to", t);
            }
            if body.is_none() && extension.is_none() && error_text.is_none() {
                out.push_str("/>");
            } else {
                out.push('>');
                if let Some(b) = body {
                    out.push_str("<body>");
                    out.push_str(&esc(b));
                    out.push_str("</body>");
                }
                if let Some(ext) = extension {
                    match ext {
                        MessageExt::HcyHandshake { json } => {
                            out.push_str("<hcy-handshake");
                            push_attr(&mut out, "xmlns", NS_HCY);
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</hcy-handshake>");
                        }
                        MessageExt::HcyRatchet { seq, json } => {
                            out.push_str("<hcy-ratchet");
                            push_attr(&mut out, "xmlns", NS_HCY);
                            if let Some(s) = seq {
                                push_attr(&mut out, "seq", &s.to_string());
                            }
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</hcy-ratchet>");
                        }
                        MessageExt::HcyGroup { epoch, seq, json } => {
                            out.push_str("<hcy-group");
                            push_attr(&mut out, "xmlns", NS_HCY);
                            if let Some(e) = epoch {
                                push_attr(&mut out, "epoch", &e.to_string());
                            }
                            if let Some(s) = seq {
                                push_attr(&mut out, "seq", &s.to_string());
                            }
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</hcy-group>");
                        }
                        MessageExt::HcyChunk { json } => {
                            out.push_str("<hcy-chunk");
                            push_attr(&mut out, "xmlns", NS_HCY);
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</hcy-chunk>");
                        }
                        MessageExt::DgjDirective {
                            required_role,
                            json,
                        } => {
                            out.push_str("<dgj-directive");
                            push_attr(&mut out, "xmlns", NS_DGJ);
                            if let Some(r) = required_role {
                                push_attr(&mut out, "required-role", r);
                            }
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</dgj-directive>");
                        }
                        MessageExt::DgjMultisig {
                            action,
                            proposal_id,
                            json,
                        } => {
                            out.push_str("<dgj-multisig");
                            push_attr(&mut out, "xmlns", NS_DGJ);
                            push_attr(&mut out, "action", action);
                            if let Some(pid) = proposal_id {
                                push_attr(&mut out, "proposal-id", pid);
                            }
                            out.push('>');
                            out.push_str(&esc(json));
                            out.push_str("</dgj-multisig>");
                        }
                    }
                }
                if let Some(err) = error_text {
                    out.push_str("<error><text>");
                    out.push_str(&esc(err));
                    out.push_str("</text></error>");
                }
                out.push_str("</message>");
            }
        }
    }
    out
}

fn get_attr(e: &BytesStart<'_>, key: &str) -> Result<Option<String>> {
    for attr in e.attributes() {
        let attr = attr.map_err(|err| ProtoError::Xml(err.to_string()))?;
        if attr.key.as_ref() == key.as_bytes() {
            let val = attr
                .unescape_value()
                .map_err(|err| ProtoError::Xml(err.to_string()))?;
            return Ok(Some(val.into_owned()));
        }
    }
    Ok(None)
}

fn read_text_until_end(reader: &mut Reader<&[u8]>, end_tag: &[u8]) -> Result<String> {
    let mut text = String::new();
    loop {
        match reader
            .read_event()
            .map_err(|e| ProtoError::Xml(e.to_string()))?
        {
            Event::Text(t) => {
                let s = t
                    .unescape()
                    .map_err(|e| ProtoError::Xml(e.to_string()))?;
                text.push_str(&s);
            }
            Event::CData(c) => {
                text.push_str(&String::from_utf8(c.into_inner().into_owned())?);
            }
            Event::End(e) if e.name().as_ref() == end_tag => break,
            Event::Eof => {
                return Err(ProtoError::Xml(format!(
                    "unexpected EOF waiting for </{}>",
                    String::from_utf8_lossy(end_tag)
                )))
            }
            _ => {}
        }
    }
    Ok(text)
}

pub fn parse_stanza(xml: &str) -> Result<Stanza> {
    let trimmed = xml.trim();
    if trimmed == "</stream:stream>" || trimmed.starts_with("<close") {
        return Ok(Stanza::StreamClose);
    }

    let mut reader = Reader::from_str(trimmed);
    reader.config_mut().trim_text(false);

    let (root_name, root_elem, is_empty) = loop {
        match reader
            .read_event()
            .map_err(|e| ProtoError::Xml(e.to_string()))?
        {
            Event::Start(e) => {
                let name = String::from_utf8(e.name().as_ref().to_vec())?;
                break (name, e.into_owned(), false);
            }
            Event::Empty(e) => {
                let name = String::from_utf8(e.name().as_ref().to_vec())?;
                break (name, e.into_owned(), true);
            }
            Event::Decl(_) | Event::Comment(_) => continue,
            Event::Text(t) if t.trim_ascii().is_empty() => continue,
            Event::Eof => return Err(ProtoError::Xml("empty stanza".into())),
            other => {
                return Err(ProtoError::UnsupportedStanza(format!("{other:?}")));
            }
        }
    };

    match root_name.as_str() {
        "stream:stream" | "open" => Ok(Stanza::StreamOpen {
            to: get_attr(&root_elem, "to")?,
            from: get_attr(&root_elem, "from")?,
            id: get_attr(&root_elem, "id")?,
            version: get_attr(&root_elem, "version")?.unwrap_or_else(|| "1.0".into()),
        }),
        "stream:features" => {
            let mut mechanisms = Vec::new();
            let mut challenge = None;
            if !is_empty {
                loop {
                    match reader
                        .read_event()
                        .map_err(|e| ProtoError::Xml(e.to_string()))?
                    {
                        Event::Start(e) => match e.name().as_ref() {
                            b"mechanism" => {
                                mechanisms.push(read_text_until_end(&mut reader, b"mechanism")?);
                            }
                            b"challenge" => {
                                challenge = Some(read_text_until_end(&mut reader, b"challenge")?);
                            }
                            _ => {}
                        },
                        Event::End(e) if e.name().as_ref() == b"stream:features" => break,
                        Event::Eof => break,
                        _ => {}
                    }
                }
            }
            Ok(Stanza::StreamFeatures {
                mechanisms,
                challenge,
            })
        }
        "auth" => {
            let mechanism = get_attr(&root_elem, "mechanism")?
                .ok_or_else(|| ProtoError::MissingField("auth/@mechanism".into()))?;
            let payload_b64 = if is_empty {
                String::new()
            } else {
                read_text_until_end(&mut reader, b"auth")?
            };
            Ok(Stanza::SaslAuth {
                mechanism,
                payload_b64,
            })
        }
        "success" => {
            let payload_b64 = if is_empty {
                None
            } else {
                let txt = read_text_until_end(&mut reader, b"success")?;
                if txt.is_empty() {
                    None
                } else {
                    Some(txt)
                }
            };
            Ok(Stanza::SaslSuccess { payload_b64 })
        }
        "failure" => {
            let mut condition = String::from("not-authorized");
            let mut text = None;
            if !is_empty {
                loop {
                    match reader
                        .read_event()
                        .map_err(|e| ProtoError::Xml(e.to_string()))?
                    {
                        Event::Empty(e) => {
                            let tag = String::from_utf8(e.name().as_ref().to_vec())?;
                            if tag != "text" {
                                condition = tag;
                            }
                        }
                        Event::Start(e) => {
                            let tag = String::from_utf8(e.name().as_ref().to_vec())?;
                            if tag == "text" {
                                text = Some(read_text_until_end(&mut reader, b"text")?);
                            } else {
                                condition = tag.clone();
                                let _ = read_text_until_end(&mut reader, tag.as_bytes())?;
                            }
                        }
                        Event::End(e) if e.name().as_ref() == b"failure" => break,
                        Event::Eof => break,
                        _ => {}
                    }
                }
            }
            Ok(Stanza::SaslFailure { condition, text })
        }
        "iq" => parse_iq(&root_elem, &mut reader, is_empty),
        "presence" => parse_presence(&root_elem, &mut reader, is_empty),
        "message" => parse_message(&root_elem, &mut reader, is_empty),
        other => Err(ProtoError::UnsupportedStanza(other.to_string())),
    }
}

fn parse_iq(root: &BytesStart<'_>, reader: &mut Reader<&[u8]>, is_empty: bool) -> Result<Stanza> {
    let type_str = get_attr(root, "type")?
        .ok_or_else(|| ProtoError::MissingField("iq/@type".into()))?;
    let iq_type = IqType::parse(&type_str)
        .ok_or_else(|| ProtoError::InvalidValue("iq/@type".into(), type_str))?;
    let id = get_attr(root, "id")?.ok_or_else(|| ProtoError::MissingField("iq/@id".into()))?;
    let from = get_attr(root, "from")?;
    let to = get_attr(root, "to")?;
    let mut payload = None;

    if !is_empty {
        loop {
            match reader
                .read_event()
                .map_err(|e| ProtoError::Xml(e.to_string()))?
            {
                Event::Start(e) => match e.name().as_ref() {
                    b"hcy-prekey" => {
                        let action = get_attr(&e, "action")?.unwrap_or_else(|| "fetch".into());
                        let jid = get_attr(&e, "jid")?;
                        let json = read_text_until_end(reader, b"hcy-prekey")?;
                        payload = Some(IqPayload::HcyPrekey { action, jid, json });
                    }
                    b"dgj-roster" => {
                        let json = read_text_until_end(reader, b"dgj-roster")?;
                        payload = Some(IqPayload::DgjRoster { json });
                    }
                    b"dgj-multisig" => {
                        let action = get_attr(&e, "action")?.unwrap_or_else(|| "query".into());
                        let proposal_id = get_attr(&e, "proposal-id")?;
                        let json = read_text_until_end(reader, b"dgj-multisig")?;
                        payload = Some(IqPayload::DgjMultisig {
                            action,
                            proposal_id,
                            json,
                        });
                    }
                    b"query" => {
                        let query_id = get_attr(&e, "queryid")?;
                        let with_jid = get_attr(&e, "with")?;
                        let limit = get_attr(&e, "limit")?.and_then(|s| s.parse::<u32>().ok());
                        let txt = read_text_until_end(reader, b"query")?;
                        let results_json = if txt.is_empty() { None } else { Some(txt) };
                        payload = Some(IqPayload::MamQuery {
                            query_id,
                            with_jid,
                            limit,
                            results_json,
                        });
                    }
                    b"error" => {
                        let mut condition = String::from("bad-request");
                        let mut text = None;
                        loop {
                            match reader
                                .read_event()
                                .map_err(|er| ProtoError::Xml(er.to_string()))?
                            {
                                Event::Empty(ce) => {
                                    let t = String::from_utf8(ce.name().as_ref().to_vec())?;
                                    if t != "text" {
                                        condition = t;
                                    }
                                }
                                Event::Start(ce) => {
                                    let t = String::from_utf8(ce.name().as_ref().to_vec())?;
                                    if t == "text" {
                                        text = Some(read_text_until_end(reader, b"text")?);
                                    } else {
                                        condition = t.clone();
                                        let _ = read_text_until_end(reader, t.as_bytes())?;
                                    }
                                }
                                Event::End(ce) if ce.name().as_ref() == b"error" => break,
                                Event::Eof => break,
                                _ => {}
                            }
                        }
                        payload = Some(IqPayload::Error { condition, text });
                    }
                    _ => {}
                },
                Event::Empty(e) => match e.name().as_ref() {
                    b"hcy-prekey" => {
                        let action = get_attr(&e, "action")?.unwrap_or_else(|| "fetch".into());
                        let jid = get_attr(&e, "jid")?;
                        payload = Some(IqPayload::HcyPrekey {
                            action,
                            jid,
                            json: String::new(),
                        });
                    }
                    b"dgj-roster" => {
                        payload = Some(IqPayload::DgjRoster {
                            json: String::new(),
                        });
                    }
                    b"query" => {
                        let query_id = get_attr(&e, "queryid")?;
                        let with_jid = get_attr(&e, "with")?;
                        let limit = get_attr(&e, "limit")?.and_then(|s| s.parse::<u32>().ok());
                        payload = Some(IqPayload::MamQuery {
                            query_id,
                            with_jid,
                            limit,
                            results_json: None,
                        });
                    }
                    _ => {}
                },
                Event::End(e) if e.name().as_ref() == b"iq" => break,
                Event::Eof => break,
                _ => {}
            }
        }
    }

    Ok(Stanza::Iq {
        iq_type,
        id,
        from,
        to,
        payload,
    })
}

fn parse_presence(
    root: &BytesStart<'_>,
    reader: &mut Reader<&[u8]>,
    is_empty: bool,
) -> Result<Stanza> {
    let from = get_attr(root, "from")?;
    let to = get_attr(root, "to")?;
    let presence_type = get_attr(root, "type")?;
    let mut show = None;
    let mut status = None;
    let mut muc_join = false;

    if !is_empty {
        loop {
            match reader
                .read_event()
                .map_err(|e| ProtoError::Xml(e.to_string()))?
            {
                Event::Start(e) => match e.name().as_ref() {
                    b"show" => show = Some(read_text_until_end(reader, b"show")?),
                    b"status" => status = Some(read_text_until_end(reader, b"status")?),
                    b"x" => {
                        if get_attr(&e, "xmlns")?.as_deref() == Some(NS_MUC) {
                            muc_join = true;
                        }
                        let _ = read_text_until_end(reader, b"x")?;
                    }
                    _ => {}
                },
                Event::Empty(e) if e.name().as_ref() == b"x" => {
                    if get_attr(&e, "xmlns")?.as_deref() == Some(NS_MUC) {
                        muc_join = true;
                    }
                }
                Event::End(e) if e.name().as_ref() == b"presence" => break,
                Event::Eof => break,
                _ => {}
            }
        }
    }

    Ok(Stanza::Presence {
        from,
        to,
        presence_type,
        show,
        status,
        muc_join,
    })
}

fn parse_message(
    root: &BytesStart<'_>,
    reader: &mut Reader<&[u8]>,
    is_empty: bool,
) -> Result<Stanza> {
    let type_str = get_attr(root, "type")?.unwrap_or_else(|| "chat".into());
    let msg_type = MessageType::parse(&type_str)
        .ok_or_else(|| ProtoError::InvalidValue("message/@type".into(), type_str))?;
    let id = get_attr(root, "id")?.unwrap_or_else(|| "msg-0".into());
    let from = get_attr(root, "from")?;
    let to = get_attr(root, "to")?;
    let mut body = None;
    let mut extension = None;
    let mut error_text = None;

    if !is_empty {
        loop {
            match reader
                .read_event()
                .map_err(|e| ProtoError::Xml(e.to_string()))?
            {
                Event::Start(e) => match e.name().as_ref() {
                    b"body" => body = Some(read_text_until_end(reader, b"body")?),
                    b"hcy-handshake" => {
                        let json = read_text_until_end(reader, b"hcy-handshake")?;
                        extension = Some(MessageExt::HcyHandshake { json });
                    }
                    b"hcy-ratchet" => {
                        let seq = get_attr(&e, "seq")?.and_then(|s| s.parse::<i64>().ok());
                        let json = read_text_until_end(reader, b"hcy-ratchet")?;
                        extension = Some(MessageExt::HcyRatchet { seq, json });
                    }
                    b"hcy-group" => {
                        let epoch = get_attr(&e, "epoch")?.and_then(|s| s.parse::<i32>().ok());
                        let seq = get_attr(&e, "seq")?.and_then(|s| s.parse::<i64>().ok());
                        let json = read_text_until_end(reader, b"hcy-group")?;
                        extension = Some(MessageExt::HcyGroup { epoch, seq, json });
                    }
                    b"hcy-chunk" => {
                        let json = read_text_until_end(reader, b"hcy-chunk")?;
                        extension = Some(MessageExt::HcyChunk { json });
                    }
                    b"dgj-directive" => {
                        let required_role = get_attr(&e, "required-role")?;
                        let json = read_text_until_end(reader, b"dgj-directive")?;
                        extension = Some(MessageExt::DgjDirective {
                            required_role,
                            json,
                        });
                    }
                    b"dgj-multisig" => {
                        let action = get_attr(&e, "action")?.unwrap_or_else(|| "sign".into());
                        let proposal_id = get_attr(&e, "proposal-id")?;
                        let json = read_text_until_end(reader, b"dgj-multisig")?;
                        extension = Some(MessageExt::DgjMultisig {
                            action,
                            proposal_id,
                            json,
                        });
                    }
                    b"error" => {
                        loop {
                            match reader
                                .read_event()
                                .map_err(|er| ProtoError::Xml(er.to_string()))?
                            {
                                Event::Start(ce) if ce.name().as_ref() == b"text" => {
                                    error_text = Some(read_text_until_end(reader, b"text")?);
                                }
                                Event::End(ce) if ce.name().as_ref() == b"error" => break,
                                Event::Eof => break,
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                },
                Event::End(e) if e.name().as_ref() == b"message" => break,
                Event::Eof => break,
                _ => {}
            }
        }
    }

    Ok(Stanza::Message {
        msg_type,
        id,
        from,
        to,
        body,
        extension,
        error_text,
    })
}
