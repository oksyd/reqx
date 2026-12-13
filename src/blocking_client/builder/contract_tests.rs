use crate::core::error::{Error, ErrorCode};

#[test]
fn blocking_add_no_proxy_rejects_invalid_rule() {
    crate::test_support::install_crypto_provider();
    let result = crate::blocking_client::Client::builder("https://api.example.com")
        .add_no_proxy("[::1]not-a-port");
    let error = match result {
        Ok(_) => panic!("invalid no_proxy rule should fail"),
        Err(error) => error,
    };

    assert_eq!(error.code(), ErrorCode::InvalidNoProxyRule);
}

#[test]
fn blocking_no_proxy_rejects_invalid_rules() {
    crate::test_support::install_crypto_provider();
    let result = crate::blocking_client::Client::builder("https://api.example.com")
        .no_proxy(["example.com", "[::1]not-a-port"]);
    let error = match result {
        Ok(_) => panic!("invalid no_proxy rule should fail immediately"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::InvalidNoProxyRule);
}

#[test]
fn blocking_no_proxy_rejects_sensitive_url_shaped_rule() {
    crate::test_support::install_crypto_provider();
    let result = crate::blocking_client::Client::builder("https://api.example.com")
        .no_proxy(["https://user:pass@api.example.com/v1?token=secret"]);
    let error = match result {
        Ok(_) => panic!("sensitive invalid no_proxy rule should fail immediately"),
        Err(error) => error,
    };

    assert_eq!(error.code(), ErrorCode::InvalidNoProxyRule);
    match error {
        Error::InvalidNoProxyRule { rule } => assert_eq!(rule, "https://api.example.com/v1"),
        other => panic!("unexpected error variant: {other}"),
    }
}

#[test]
fn blocking_build_rejects_non_http_proxy_scheme() {
    crate::test_support::install_crypto_provider();
    let proxy_uri: http::Uri = "https://proxy.example.com:8443"
        .parse()
        .expect("proxy uri should parse");
    let result = crate::blocking_client::Client::builder("https://api.example.com")
        .http_proxy(proxy_uri)
        .build();
    let error = match result {
        Ok(_) => panic!("non-http proxy scheme should fail at build time"),
        Err(error) => error,
    };
    match error {
        Error::InvalidProxyConfig { proxy_uri, message } => {
            assert_eq!(proxy_uri, "https://proxy.example.com:8443/");
            assert!(message.contains("http scheme"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn blocking_build_rejects_http_proxy_uri_with_invalid_authority() {
    crate::test_support::install_crypto_provider();
    let proxy_uri: http::Uri = "http://proxy.example.com:invalid"
        .parse()
        .expect("proxy uri should parse");
    let result = crate::blocking_client::Client::builder("https://api.example.com")
        .http_proxy(proxy_uri)
        .build();
    let error = match result {
        Ok(_) => panic!("http_proxy URI with invalid authority should fail at build time"),
        Err(error) => error,
    };
    match error {
        Error::InvalidProxyConfig { proxy_uri, message } => {
            assert_eq!(proxy_uri, "http://proxy.example.com:invalid/");
            assert!(message.contains("valid authority"));
            assert!(message.contains("numeric port"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn blocking_build_rejects_http_proxy_uri_with_empty_port() {
    crate::test_support::install_crypto_provider();
    let proxy_uri: http::Uri = "http://proxy.example.com:/"
        .parse()
        .expect("proxy uri should parse");
    let result = crate::blocking_client::Client::builder("https://api.example.com")
        .http_proxy(proxy_uri)
        .build();
    let error = match result {
        Ok(_) => panic!("http_proxy URI with empty port should fail at build time"),
        Err(error) => error,
    };
    match error {
        Error::InvalidProxyConfig { proxy_uri, message } => {
            assert_eq!(proxy_uri, "http://proxy.example.com:/");
            assert!(message.contains("valid authority"));
            assert!(message.contains("numeric port"));
        }
        other => panic!("unexpected error: {other}"),
    }
}
