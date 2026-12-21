use crate::codec::parse_stanza;
use crate::error::Result;
use crate::stanza::Stanza;

/// Incremental TCP XML stanza framer for RFC 6120 XMPP streams.
#[derive(Debug, Default)]
pub struct StanzaFramer {
    buf: String,
}

impl StanzaFramer {
    pub fn new() -> Self {
        Self { buf: String::new() }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let s = std::str::from_utf8(bytes)
            .map_err(|e| crate::error::ProtoError::Xml(e.to_string()))?;
        self.buf.push_str(s);
        Ok(())
    }

    pub fn next_stanza(&mut self) -> Result<Option<Stanza>> {
        let raw = match self.extract_next_raw() {
            Some(r) => r,
            None => return Ok(None),
        };
        Ok(Some(parse_stanza(&raw)?))
    }

    fn extract_next_raw(&mut self) -> Option<String> {
        // Trim leading whitespace and XML declarations
        loop {
            let trimmed_start = self.buf.len() - self.buf.trim_start().len();
            if trimmed_start > 0 {
                self.buf.drain(..trimmed_start);
            }
            if self.buf.starts_with("<?xml") {
                let end = self.buf.find("?>")?;
                self.buf.drain(..end + 2);
                continue;
            }
            break;
        }

        if self.buf.is_empty() {
            return None;
        }

        // Stream close
        if self.buf.starts_with("</stream:stream>") {
            let raw = self.buf.drain(.."</stream:stream>".len()).collect();
            return Some(raw);
        }

        // Stream open tag does not have a matching closing tag until end of session
        if self.buf.starts_with("<stream:stream") {
            let end = find_tag_end(&self.buf, 0)?;
            let raw = self.buf.drain(..=end).collect();
            return Some(raw);
        }

        // Standard top-level stanza element
        let bytes = self.buf.as_bytes();
        if bytes[0] != b'<' {
            return None;
        }
        let first_end = find_tag_end(&self.buf, 0)?;
        let open_slice = &self.buf[..=first_end];

        // Self-closing top-level element
        if open_slice.ends_with("/>") {
            let raw = self.buf.drain(..=first_end).collect();
            return Some(raw);
        }

        // Extract tag name
        let name_end = open_slice[1..]
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .map(|i| i + 1)
            .unwrap_or(open_slice.len() - 1);
        let root_tag = &open_slice[1..name_end];

        // Scan nested depth for matching </root_tag>
        let mut depth: usize = 1;
        let mut idx = first_end + 1;
        while idx < self.buf.len() {
            let next_lt = idx + self.buf[idx..].find('<')?;
            let tag_end = find_tag_end(&self.buf, next_lt)?;
            let tag = &self.buf[next_lt..=tag_end];
            if tag.starts_with("</") {
                let close_name = tag[2..tag.len() - 1].trim();
                if close_name == root_tag {
                    depth -= 1;
                    if depth == 0 {
                        let raw = self.buf.drain(..=tag_end).collect();
                        return Some(raw);
                    }
                }
            } else if !tag.ends_with("/>") && !tag.starts_with("<!--") && !tag.starts_with("<![CDATA[") {
                let inner_end = tag[1..]
                    .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
                    .map(|i| i + 1)
                    .unwrap_or(tag.len() - 1);
                if &tag[1..inner_end] == root_tag {
                    depth += 1;
                }
            }
            idx = tag_end + 1;
        }
        None
    }
}

fn find_tag_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            Some(q) => {
                if b == q {
                    in_quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'>' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}
