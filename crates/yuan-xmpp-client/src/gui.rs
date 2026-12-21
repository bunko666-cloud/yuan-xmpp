use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

use crate::state::{ClientVault, TimelineItem};

pub const DESKTOP_GUI_HTML: &str = r#"<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>yuan-xmpp Zero-Trust Enterprise Messenger</title>
<style>
  :root {
    --bg: #0f172a; --panel: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
    --ok: #22c55e; --bad: #ef4444; --warn: #f59e0b;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); height: 100vh; display: flex; flex-direction: column; }
  header { padding: 12px 18px; background: #020617; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }
  header h1 { font-size: 16px; color: var(--accent); letter-spacing: 0.4px; }
  .pill { font-size: 12px; padding: 3px 8px; border-radius: 999px; background: #1e293b; border: 1px solid var(--border); color: var(--ok); }
  main { flex: 1; display: grid; grid-template-columns: 280px 1fr 310px; gap: 1px; background: var(--border); overflow: hidden; }
  section { background: var(--panel); padding: 14px; display: flex; flex-direction: column; overflow: auto; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); margin-bottom: 10px; }
  .contact { padding: 10px; border: 1px solid var(--border); border-radius: 8px; margin-bottom: 8px; background: #0f172a; }
  .contact.revoked { border-color: var(--bad); }
  .contact .name { font-weight: 600; font-size: 14px; }
  .contact .meta { font-size: 12px; color: var(--muted); margin-top: 3px; }
  .timeline { flex: 1; overflow: auto; display: flex; flex-direction: column; gap: 8px; }
  .msg { padding: 10px 12px; border-radius: 8px; background: #0f172a; border-left: 3px solid var(--ok); font-size: 13px; }
  .msg.blocked { border-left-color: var(--bad); }
  .msg .head { font-size: 11px; color: var(--muted); margin-bottom: 4px; }
  .composer { margin-top: 12px; display: flex; gap: 8px; }
  input { flex: 1; padding: 9px 12px; border-radius: 6px; border: 1px solid var(--border); background: #0f172a; color: var(--text); }
  button { padding: 9px 14px; border-radius: 6px; border: none; background: var(--accent); color: #020617; font-weight: 600; cursor: pointer; }
  .kv { display: flex; justify-content: space-between; padding: 7px 0; border-bottom: 1px solid var(--border); font-size: 12px; gap: 8px; }
  .kv span:first-child { color: var(--muted); }
  .kv span:last-child { font-family: ui-monospace, monospace; text-align: right; word-break: break-all; }
</style>
</head>
<body>
<header>
  <h1>yuan-xmpp v0.1.0 — Enterprise Zero-Trust Messenger</h1>
  <div class="pill">Pure Rust / Zero OpenSSL / PQ-E2E</div>
</header>
<main>
  <section>
    <h2>Contacts &amp; MUC Rooms</h2>
    <div id="contacts"></div>
  </section>
  <section>
    <h2>Live E2E Chat, Directives &amp; M-of-N Approvals</h2>
    <div class="timeline" id="timeline"></div>
    <div class="composer">
      <input id="msgInput" placeholder="Type E2E message...">
      <button onclick="sendMsg()">Send E2E</button>
    </div>
  </section>
  <section>
    <h2>Zero-Trust Security Inspector</h2>
    <div id="inspector"></div>
  </section>
</main>
<script>
async function refresh() {
  const res = await fetch('/api/state');
  const data = await res.json();
  const cEl = document.getElementById('contacts');
  cEl.innerHTML = data.contacts.map(c =>
    '<div class="contact ' + (c.badge.includes('REVOKED') ? 'revoked' : '') + '">' +
    '<div class="name">' + c.display_name + ' (' + c.role + ')</div>' +
    '<div class="meta">' + c.jid + ' · ' + c.badge + '</div></div>'
  ).join('');
  const tEl = document.getElementById('timeline');
  tEl.innerHTML = data.timeline.map(m =>
    '<div class="msg ' + (m.verified ? '' : 'blocked') + '">' +
    '<div class="head">' + m.timestamp + ' · ' + m.tag + ' · ' + m.sender + '</div>' +
    '<div>' + m.text + '</div></div>'
  ).join('');
  const i = data.inspector;
  const rows = [
    ['Peer JID', i.peer_jid], ['Cert FP', i.cert_fingerprint],
    ['CRL State', i.crl_state], ['PQ Suite', i.pq_suite],
    ['DH Step', '#' + i.dh_step], ['Ratchet TX/RX', i.send_count + '/' + i.recv_count],
    ['Replay High Seq', i.replay_highest_seq], ['BLAKE3 TX', i.transcript_hash]
  ];
  document.getElementById('inspector').innerHTML = rows.map(r =>
    '<div class="kv"><span>' + r[0] + '</span><span>' + r[1] + '</span></div>'
  ).join('');
}
async function sendMsg() {
  const input = document.getElementById('msgInput');
  const text = input.value.trim();
  if (text.length === 0) return;
  input.value = '';
  await fetch('/api/send', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ text }) });
  refresh();
}
refresh();
</script>
</body>
</html>
"#;

pub async fn run_gui_server(bind_addr: &str, vault: ClientVault) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let state = Arc::new(RwLock::new(vault));
    println!("yuan-xmpp-client Desktop Web GUI listening on http://{bind_addr}");
    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_http(stream, st).await;
        });
    }
}

async fn handle_http(mut stream: TcpStream, state: Arc<RwLock<ClientVault>>) -> std::io::Result<()> {
    let mut buf = vec![0u8; 16384];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");

    let (status, content_type, body) = match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => (
            "200 OK",
            "text/html; charset=utf-8",
            DESKTOP_GUI_HTML.to_string(),
        ),
        ("GET", "/healthz") => (
            "200 OK",
            "application/json",
            json!({
                "status": "ok",
                "service": "yuan-xmpp-client-gui",
                "version": env!("CARGO_PKG_VERSION"),
                "zero_cdn": true
            })
            .to_string(),
        ),
        ("GET", "/api/state") => {
            let guard = state.read().await;
            let payload = json!({
                "jid": guard.jid,
                "display_name": guard.display_name,
                "role": guard.role,
                "contacts": guard.contacts,
                "timeline": guard.timeline,
                "inspector": guard.inspector,
            });
            ("200 OK", "application/json", payload.to_string())
        }
        ("POST", "/api/send") => {
            let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let text = serde_json::from_str::<Value>(body_str)
                .ok()
                .and_then(|v| v["text"].as_str().map(String::from))
                .unwrap_or_default();
            if !text.is_empty() {
                let mut guard = state.write().await;
                guard.inspector.send_count += 1;
                guard.inspector.replay_highest_seq += 1;
                let jid = guard.jid.clone();
                let step = guard.inspector.dh_step;
                guard.timeline.push(TimelineItem {
                    timestamp: "now".into(),
                    sender: jid,
                    tag: format!("[DH#{step}]"),
                    text,
                    verified: true,
                });
            }
            ("200 OK", "application/json", r#"{"status":"ok"}"#.into())
        }
        _ => (
            "404 Not Found",
            "application/json",
            r#"{"error":"not_found"}"#.into(),
        ),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_gui_html_has_zero_external_cdn_and_zero_exclamation_marks() {
        assert!(!DESKTOP_GUI_HTML.contains("http://"));
        assert!(!DESKTOP_GUI_HTML.contains("https://"));
        assert!(!DESKTOP_GUI_HTML.contains("cdn."));
        assert!(!DESKTOP_GUI_HTML.replace("<!DOCTYPE html>", "").contains('!'));
    }
}
