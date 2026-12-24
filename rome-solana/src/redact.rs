//! Scrub provider/RPC URLs before they reach a log line.
//!
//! Provider keys travel in the userinfo (`user:key@host`), the query string
//! (Helius `?api-key=`) or the path (QuickNode `/<TOKEN>/`). Only scheme, host
//! and port are safe to log.

use solana_client::client_error::{ClientError, ClientErrorKind};

/// Placeholder returned when the input cannot be parsed into a URL with a host.
/// The raw input is never echoed back, since it may carry the key.
pub const UNPARSEABLE_URL: &str = "<unparseable url>";

/// Reduce a single URL to scheme, host and port. A non-empty path (other than
/// `/`) becomes `/<redacted>`; query, fragment and userinfo are dropped.
pub fn redact_url(raw: &str) -> String {
    let Ok(u) = url::Url::parse(raw) else {
        return UNPARSEABLE_URL.to_string();
    };
    let Some(host) = u.host_str() else {
        return UNPARSEABLE_URL.to_string();
    };
    let mut out = format!("{}://{}", u.scheme(), host);
    if let Some(port) = u.port() {
        out.push_str(&format!(":{port}"));
    }
    if u.path().is_empty() || u.path() == "/" {
        out.push('/');
    } else {
        out.push_str("/<redacted>");
    }
    out
}

/// Redact URLs embedded inside a free-form string (typically a formatted
/// `reqwest::Error`, whose `Display` impl interpolates the failing URL).
///
/// Matches `http`, `https`, `ws` and `wss` (any case). A URL runs to the next
/// whitespace, quote, backslash, `<`, `>` or backtick: `)` and `'` are legal in
/// a path, so they do not end it. Text glued to the URL (a closing `)`, a
/// comma) goes with it, which is fine: only scheme, host and port survive.
pub fn redact_urls_in(s: &str) -> String {
    const SCHEMES: [&str; 4] = ["http://", "https://", "ws://", "wss://"];
    // ASCII lowercasing keeps byte offsets, so indices carry over to `s`.
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut pos = 0;
    while let Some(rel) = SCHEMES.iter().filter_map(|p| lower[pos..].find(p)).min() {
        let start = pos + rel;
        out.push_str(&s[pos..start]);
        let tail = &s[start..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>' | '`' | '\\'))
            .unwrap_or(tail.len());
        out.push_str(&redact_url(&tail[..end]));
        pos = start + end;
    }
    out.push_str(&s[pos..]);
    out
}

/// Rebuild a `ClientError` with provider URLs removed from the text it carries,
/// keeping its kind (and `request`) so callers that classify by type still work.
/// Reqwest errors lose their URL (`without_url`); string-carrying variants are
/// passed through [`redact_urls_in`]; every other kind is returned untouched.
pub fn sanitize_client_error(err: ClientError) -> ClientError {
    use solana_client::rpc_request::RpcError;
    let ClientError { request, kind } = err;
    let kind = match *kind {
        ClientErrorKind::Reqwest(e) => ClientErrorKind::Reqwest(e.without_url()),
        // `is_transient_read_error` downcasts the inner reqwest error, so keep it a
        // reqwest error (without its URL) rather than flattening it to text.
        ClientErrorKind::Middleware(e) => ClientErrorKind::Middleware(
            match e.downcast::<solana_client::client_error::reqwest::Error>() {
                Ok(r) => anyhow::Error::new(r.without_url()),
                Err(e) => anyhow::anyhow!(redact_urls_in(&format!("{e:#}"))),
            },
        ),
        ClientErrorKind::Custom(s) => ClientErrorKind::Custom(redact_urls_in(&s)),
        ClientErrorKind::RpcError(e) => ClientErrorKind::RpcError(match e {
            RpcError::RpcRequestError(s) => RpcError::RpcRequestError(redact_urls_in(&s)),
            RpcError::ParseError(s) => RpcError::ParseError(redact_urls_in(&s)),
            RpcError::ForUser(s) => RpcError::ForUser(redact_urls_in(&s)),
            RpcError::RpcResponseError {
                code,
                message,
                data,
            } => RpcError::RpcResponseError {
                code,
                message: redact_urls_in(&message),
                data,
            },
        }),
        other => other,
    };
    ClientError {
        request,
        kind: Box::new(kind),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Inputs that carry a credential are built at run time, so that no source line holds a
    // URL shaped like a real one.

    /// A URL that carries the key in its query.
    fn api_key_url(scheme: &str, host: &str, key: &str) -> String {
        format!("{scheme}://{host}/?api-key={key}")
    }

    /// A URL with a login before the host.
    fn login_url(scheme: &str, user: &str, password: &str, rest: &str) -> String {
        format!("{scheme}://{user}:{password}@{rest}")
    }

    /// `url` with a token in its query.
    fn with_token(url: &str, value: &str) -> String {
        format!("{url}?token={value}")
    }

    #[test]
    fn drops_query() {
        let url = api_key_url("https", "devnet.helius-rpc.com", "00000000-0000-0000-0000-000000000000");
        let r = redact_url(&url);
        assert_eq!(r, "https://devnet.helius-rpc.com/");
    }

    #[test]
    fn drops_userinfo() {
        let r = redact_url(&login_url("https", "user", "secret", "example.com/"));
        assert_eq!(r, "https://example.com/");
    }

    #[test]
    fn drops_quicknode_path_token() {
        let r = redact_url("https://foo-bar.solana-mainnet.quiknode.pro/FAKE-KEY1/");
        assert_eq!(r, "https://foo-bar.solana-mainnet.quiknode.pro/<redacted>");
        assert!(!r.contains("FAKE-KEY1"));
        // Without the trailing slash, and with a query on top.
        let r = redact_url("https://x.quiknode.pro/FAKE-KEY1?k=FAKE-KEY2#frag");
        assert_eq!(r, "https://x.quiknode.pro/<redacted>");
    }

    #[test]
    fn keeps_port_and_redacts_path() {
        let url = login_url("http", "user", "pw", "host.example:8899/v1/foo");
        let r = redact_url(&with_token(&url, "abc"));
        assert_eq!(r, "http://host.example:8899/<redacted>");
    }

    #[test]
    fn redacts_ws_urls() {
        assert_eq!(
            redact_url("wss://x.quiknode.pro/FAKE-KEY1/"),
            "wss://x.quiknode.pro/<redacted>"
        );
        assert_eq!(
            redact_url(&api_key_url("wss", "mainnet.helius-rpc.com", "FAKE-KEY1")),
            "wss://mainnet.helius-rpc.com/"
        );
    }

    #[test]
    fn bare_host_stays() {
        assert_eq!(redact_url("https://api.example.com"), "https://api.example.com/");
        assert_eq!(redact_url("https://api.example.com/"), "https://api.example.com/");
        assert_eq!(redact_url("http://localhost:8899"), "http://localhost:8899/");
    }

    #[test]
    fn parse_failure_returns_placeholder_not_input() {
        assert_eq!(redact_url("not a url FAKE-KEY1"), UNPARSEABLE_URL);
        assert_eq!(redact_url(""), UNPARSEABLE_URL);
        // Parses, but has no host: still must not echo the input.
        assert_eq!(redact_url("mailto:FAKE-KEY1@example.com"), UNPARSEABLE_URL);
    }

    #[test]
    fn urls_in_strips_helius_embedded_url() {
        // Mirrors a real reqwest::Error display from a 429 against Helius.
        let url = api_key_url("https", "devnet.helius-rpc.com", "00000000-0000-0000-0000-000000000000");
        let msg = format!("HTTP status client error (429 Too Many Requests) for url ({url})");
        let r = redact_urls_in(&msg);
        assert!(!r.contains("api-key"), "got: {r}");
        assert!(!r.contains("00000000-0000"), "got: {r}");
        assert!(r.contains("Too Many Requests"));
        assert!(r.contains("https://devnet.helius-rpc.com/"));
    }

    #[test]
    fn urls_in_strips_quicknode_path_token() {
        let msg = "error sending request for url (https://x.quiknode.pro/FAKE-KEY1/)";
        let r = redact_urls_in(msg);
        // The glued `)` goes with the URL; the token does not survive.
        assert_eq!(r, "error sending request for url (https://x.quiknode.pro/<redacted>");
        // Debug-formatted (quoted) and bare-at-end forms.
        let r = redact_urls_in("Reqwest { url: \"https://x.quiknode.pro/FAKE-KEY1/\" }");
        assert!(!r.contains("FAKE-KEY1"), "got: {r}");
        let r = redact_urls_in("failed https://x.quiknode.pro/FAKE-KEY1/");
        assert!(!r.contains("FAKE-KEY1"), "got: {r}");
        let r = redact_urls_in("failed https://x.quiknode.pro/FAKE-KEY1/, retrying");
        assert!(!r.contains("FAKE-KEY1"), "got: {r}");
    }

    #[test]
    fn urls_in_strips_debug_escaped_url() {
        // A `String` run through `{:?}` escapes the quotes around the URL.
        let msg = format!("{:?}", "send failed: \"https://x.quiknode.pro/FAKE-KEY1/\" refused");
        assert!(msg.contains("\\\"https://"), "fixture not escaped: {msg}");
        let r = redact_urls_in(&msg);
        assert!(!r.contains("FAKE-KEY1"), "got: {r}");
        assert!(r.contains("https://x.quiknode.pro/<redacted>"), "got: {r}");
    }

    #[test]
    fn urls_in_strips_ws_and_wss_urls() {
        let r = redact_urls_in("pubsub connect wss://x.quiknode.pro/FAKE-KEY1/ failed");
        assert_eq!(r, "pubsub connect wss://x.quiknode.pro/<redacted> failed");
        let r = redact_urls_in("dial ws://node:8900/FAKE-KEY1?k=FAKE-KEY2 (retry)");
        assert_eq!(r, "dial ws://node:8900/<redacted> (retry)");
        let r = redact_urls_in("both wss://a.example/FAKE-KEY1 and https://b.example/FAKE-KEY2.");
        assert!(!r.contains("FAKE"), "got: {r}");
    }

    #[test]
    fn urls_in_path_with_paren_and_quote_chars() {
        let r = redact_urls_in("for url (https://h.example/)FAKE-KEY1)");
        assert!(!r.contains("FAKE-KEY1"), "got: {r}");
        let r = redact_urls_in("bad https://h.example/a'FAKE-KEY1 end");
        assert_eq!(r, "bad https://h.example/<redacted> end");
        let r = redact_urls_in("for url (https://h.example/FAKE-KEY1)");
        assert!(!r.contains("FAKE-KEY1"), "got: {r}");
    }

    #[test]
    fn urls_in_matches_scheme_case_insensitively() {
        let r = redact_urls_in("x HTTPS://H.example/FAKE-KEY1 y WSS://H.example/FAKE-KEY1 z");
        assert_eq!(r, "x https://h.example/<redacted> y wss://h.example/<redacted> z");
    }

    #[test]
    fn urls_in_handles_multiple_urls() {
        let msg = "primary https://a.com/?k=1 failed, falling back to https://b.com/FAKE-KEY1";
        let r = redact_urls_in(msg);
        assert!(!r.contains("k=1"));
        assert!(!r.contains("FAKE-KEY1"));
        assert!(r.contains("https://a.com/"));
        assert!(r.contains("https://b.com/<redacted>"));
    }

    #[test]
    fn sanitize_client_error_keeps_kind_and_drops_urls() {
        use solana_client::rpc_request::RpcError;
        let e = sanitize_client_error(ClientError::from(ClientErrorKind::Custom(
            "boom for url (https://x.quiknode.pro/FAKE-KEY1/)".into(),
        )));
        assert!(matches!(*e.kind, ClientErrorKind::Custom(_)));
        assert!(!e.to_string().contains("FAKE-KEY1"), "got: {e}");

        let e = sanitize_client_error(ClientError::from(ClientErrorKind::RpcError(
            RpcError::RpcResponseError {
                code: -32007,
                message: "see https://x.quiknode.pro/FAKE-KEY1/".into(),
                data: solana_client::rpc_request::RpcResponseErrorData::Empty,
            },
        )));
        match &*e.kind {
            ClientErrorKind::RpcError(RpcError::RpcResponseError { code, message, .. }) => {
                assert_eq!(*code, -32007);
                assert!(!message.contains("FAKE-KEY1"), "got: {message}");
            }
            other => panic!("kind changed: {other:?}"),
        }

        // A kind with no free text passes through unchanged.
        let e = sanitize_client_error(ClientError::from(ClientErrorKind::Io(
            std::io::Error::other("disk"),
        )));
        assert!(matches!(*e.kind, ClientErrorKind::Io(_)));
    }

    #[tokio::test]
    async fn sanitize_client_error_middleware_keeps_reqwest_downcast() {
        let err = solana_client::client_error::reqwest::Client::new()
            .get("http://127.0.0.1:1/FAKE-KEY1")
            .send()
            .await
            .unwrap_err();
        let e = sanitize_client_error(ClientError::from(ClientErrorKind::Middleware(
            anyhow::Error::new(err),
        )));
        match &*e.kind {
            ClientErrorKind::Middleware(inner) => {
                assert!(
                    inner
                        .downcast_ref::<solana_client::client_error::reqwest::Error>()
                        .is_some(),
                    "reqwest downcast lost"
                );
            }
            other => panic!("kind changed: {other:?}"),
        }
        assert!(!e.to_string().contains("FAKE-KEY1"), "got: {e}");
        assert!(!format!("{e:?}").contains("FAKE-KEY1"), "got: {e:?}");

        let e = sanitize_client_error(ClientError::from(ClientErrorKind::Middleware(
            anyhow::anyhow!("hop https://x.quiknode.pro/FAKE-KEY1/"),
        )));
        assert!(!e.to_string().contains("FAKE-KEY1"), "got: {e}");
    }

    #[tokio::test]
    async fn sanitize_client_error_strips_reqwest_url() {
        // Connection refused against a closed local port, URL carries a fake token.
        let err = solana_client::client_error::reqwest::Client::new()
            .get("http://127.0.0.1:1/FAKE-KEY1")
            .send()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("FAKE-KEY1"), "fixture: {err}");
        let e = sanitize_client_error(ClientError::from(ClientErrorKind::Reqwest(err)));
        assert!(matches!(*e.kind, ClientErrorKind::Reqwest(_)));
        assert!(!e.to_string().contains("FAKE-KEY1"), "got: {e}");
        assert!(!format!("{e:?}").contains("FAKE-KEY1"), "got: {e:?}");
    }

    #[test]
    fn urls_in_passes_through_when_no_url() {
        let s = "no url here, just text";
        assert_eq!(redact_urls_in(s), s);
    }
}
