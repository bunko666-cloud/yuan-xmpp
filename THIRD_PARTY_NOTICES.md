# Third-Party Notices

`yuan-xmpp` is a pure-Rust workspace with zero OpenSSL or C cryptography dependencies. It directly depends on the following open-source crates (MIT, Apache-2.0, or BSD-licensed):

- `daguanjiu-core` (MIT OR Apache-2.0) — Hybrid PQC `Ed25519 + ML-DSA-65` enterprise identity, CRL, directives, M-of-N approvals, and BLAKE3 audit chain.
- `heichiyuan-core` (MIT OR Apache-2.0) — Hybrid PQC `X25519 + ML-KEM-768` Double Ratchet, Group Sender Keys, sliding-window anti-replay, chunking, and BLAKE3 transcript chain.
- `quick-xml` (MIT) — Streaming XML reader and writer.
- `tokio` (MIT) — Asynchronous runtime.
- `tokio-postgres` (MIT OR Apache-2.0) — Pure-Rust asynchronous PostgreSQL client.
- `tokio-tungstenite` (MIT OR Apache-2.0) — Asynchronous WebSocket transport for RFC 7395.
- `ratatui` / `crossterm` (MIT) — Cross-platform terminal user interface.
- `clap` (MIT OR Apache-2.0) — Command-line argument parsing.
- `serde` / `serde_json` (MIT OR Apache-2.0) — Serialization framework.
- `blake3` (CC0-1.0 OR Apache-2.0) — Pure-Rust cryptographic hash function.
- `base64` / `hex` / `rand` / `thiserror` / `tracing` / `tracing-subscriber` / `futures-util` (MIT OR Apache-2.0).
