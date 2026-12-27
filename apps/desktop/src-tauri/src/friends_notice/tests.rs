use super::*;

/// The pages are exactly the three Bob named, each on OpenRouter over
/// https; the page passes a name, never a URL.
#[test]
fn the_pages_are_the_closed_list() {
    assert_eq!(
        PAGES,
        &[
            ("credits", "https://openrouter.ai/settings/credits"),
            ("keys", "https://openrouter.ai/keys"),
            ("openrouter", "https://openrouter.ai"),
        ]
    );
    let src = include_str!("../friends_notice.rs");
    let params = src
        .split("pub fn friends_open_page<R: Runtime>(")
        .nth(1)
        .and_then(|s| s.split(") ->").next())
        .unwrap();
    assert_eq!(params, "webview: Webview<R>, page: String");
}

/// Each command checks the caller is `main` first; "Check again" passes
/// the terms gate before it asks the connector.
#[test]
fn main_only_and_the_terms_gate_first() {
    let src = include_str!("../friends_notice.rs");
    for name in [
        "pub fn friends_open_page<",
        "pub async fn friends_check_again(",
    ] {
        let body = src.split(name).nth(1).unwrap();
        let first = body.split('{').nth(1).unwrap_or_default();
        assert!(
            first
                .trim_start()
                .starts_with("windows::require(&webview, Window::Main)?"),
            "{name}"
        );
    }
    let body = src
        .split("pub async fn friends_check_again(")
        .nth(1)
        .unwrap();
    let gate = body.find("crate::terms::require(").unwrap();
    assert!(gate < body.find("friends_check()").unwrap());
}
