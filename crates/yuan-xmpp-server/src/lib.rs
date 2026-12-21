pub mod c2s;
pub mod db;
pub mod router;
pub mod ws;

#[cfg(test)]
mod tests {
    use crate::router::ServerState;

    #[test]
    fn canonical_conv_key_is_symmetric_for_dm_and_distinct_for_muc() {
        assert_eq!(
            ServerState::canonical_conv_key("cfo@island.tw", "finance@island.tw", false),
            ServerState::canonical_conv_key("finance@island.tw", "cfo@island.tw", false)
        );
        assert_eq!(
            ServerState::canonical_conv_key("cfo@island.tw", "treasury@conference.island.tw", true),
            "muc:treasury@conference.island.tw"
        );
    }
}
