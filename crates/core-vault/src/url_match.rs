use std::net::IpAddr;

use psl::{List, Psl};
use regex::RegexBuilder;
use url::Url;

use crate::error::VaultError;
use crate::model::{Item, ItemKind, UrlEntry, UrlMatchMode};

const REGEX_SIZE_LIMIT_BYTES: usize = 64 * 1024;
const ANDROID_APP_SCHEME: &str = "androidapp";

fn parse_android_app(uri: &str) -> Option<&str> {
    let trimmed = uri.trim();
    if trimmed.len() <= ANDROID_APP_SCHEME.len() + 3 {
        return None;
    }
    let prefix = &trimmed[..ANDROID_APP_SCHEME.len()];
    if !prefix.eq_ignore_ascii_case(ANDROID_APP_SCHEME) {
        return None;
    }
    let rest = trimmed[ANDROID_APP_SCHEME.len()..].strip_prefix("://")?;
    let pkg = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    (!pkg.is_empty()).then_some(pkg)
}

fn parse_web_url(raw: &str) -> Option<(Url, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || parse_android_app(trimmed).is_some() {
        return None;
    }
    if let Ok(url) = Url::parse(trimmed)
        && url.has_host()
    {
        return Some((url, true));
    }
    let candidate = format!("https://{trimmed}");
    let url = Url::parse(&candidate).ok()?;
    url.has_host().then_some((url, false))
}

fn normalized_host(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// Extracts the registrable base domain (eTLD+1) using the embedded Public Suffix List.
/// Returns `None` for IP addresses, `localhost`, or invalid URIs.
#[must_use]
pub fn extract_base_domain(uri: &str) -> Option<String> {
    let (url, _) = parse_web_url(uri)?;
    let host = normalized_host(&url)?;
    if host.parse::<IpAddr>().is_ok() || host == "localhost" {
        return None;
    }
    let domain = List.domain(host.as_bytes())?;
    std::str::from_utf8(domain.as_bytes())
        .ok()
        .map(str::to_owned)
}

/// Evaluates whether a single [`UrlEntry`] matches `target_uri` according to its [`UrlMatchMode`].
pub fn match_url(entry: &UrlEntry, target_uri: &str) -> Result<bool, VaultError> {
    let entry_uri = entry.uri.trim();
    let target = target_uri.trim();

    if entry.match_mode == UrlMatchMode::Never || entry_uri.is_empty() || target.is_empty() {
        return Ok(false);
    }

    if entry.match_mode == UrlMatchMode::Regex {
        let re = RegexBuilder::new(entry_uri)
            .size_limit(REGEX_SIZE_LIMIT_BYTES)
            .dfa_size_limit(REGEX_SIZE_LIMIT_BYTES)
            .build()
            .map_err(|e| VaultError::InvalidUrlPattern(format!("invalid regex: {e}")))?;
        return Ok(re.is_match(target));
    }

    // Handle androidapp://<package_name> URIs explicitly.
    match (parse_android_app(entry_uri), parse_android_app(target)) {
        (Some(entry_pkg), Some(target_pkg)) => {
            return Ok(match entry.match_mode {
                UrlMatchMode::StartsWith => target_pkg.starts_with(entry_pkg),
                UrlMatchMode::BaseDomain | UrlMatchMode::Host | UrlMatchMode::Exact => {
                    entry_pkg == target_pkg
                }
                UrlMatchMode::Regex | UrlMatchMode::Never => false,
            });
        }
        (Some(_), None) | (None, Some(_)) => return Ok(false),
        (None, None) => {}
    }

    match entry.match_mode {
        UrlMatchMode::Exact => {
            if let (Some((entry_url, entry_has_scheme)), Some((target_url, target_has_scheme))) =
                (parse_web_url(entry_uri), parse_web_url(target))
            {
                if entry_has_scheme && target_has_scheme {
                    Ok(entry_url == target_url)
                } else {
                    Ok(entry_uri == target)
                }
            } else {
                Ok(entry_uri == target)
            }
        }
        UrlMatchMode::StartsWith => {
            if target.starts_with(entry_uri) {
                return Ok(true);
            }
            if let (Some((entry_url, true)), Some((target_url, true))) =
                (parse_web_url(entry_uri), parse_web_url(target))
            {
                Ok(target_url.as_str().starts_with(entry_url.as_str()))
            } else {
                Ok(false)
            }
        }
        UrlMatchMode::Host => {
            let Some((entry_url, entry_has_scheme)) = parse_web_url(entry_uri) else {
                return Ok(false);
            };
            let Some((target_url, _)) = parse_web_url(target) else {
                return Ok(false);
            };
            if entry_has_scheme && entry_url.scheme() != target_url.scheme() {
                return Ok(false);
            }
            let Some(entry_host) = normalized_host(&entry_url) else {
                return Ok(false);
            };
            let Some(target_host) = normalized_host(&target_url) else {
                return Ok(false);
            };
            if entry_host != target_host {
                return Ok(false);
            }
            if let Some(entry_port) = entry_url.port() {
                return Ok(target_url.port_or_known_default() == Some(entry_port));
            }
            Ok(true)
        }
        UrlMatchMode::BaseDomain => {
            let Some((entry_url, _)) = parse_web_url(entry_uri) else {
                return Ok(false);
            };
            let Some((target_url, _)) = parse_web_url(target) else {
                return Ok(false);
            };
            let Some(entry_host) = normalized_host(&entry_url) else {
                return Ok(false);
            };
            let Some(target_host) = normalized_host(&target_url) else {
                return Ok(false);
            };
            // Exact host match covers IP addresses, localhost, and intranet hostnames.
            if entry_host == target_host {
                return Ok(true);
            }
            if entry_host.parse::<IpAddr>().is_ok() || target_host.parse::<IpAddr>().is_ok() {
                return Ok(false);
            }
            let entry_domain = List.domain(entry_host.as_bytes()).map(|d| d.as_bytes());
            let target_domain = List.domain(target_host.as_bytes()).map(|d| d.as_bytes());
            match (entry_domain, target_domain) {
                (Some(ed), Some(td)) => Ok(ed == td),
                _ => Ok(false),
            }
        }
        UrlMatchMode::Regex | UrlMatchMode::Never => Ok(false),
    }
}

/// Returns all login items that have at least one URL entry matching `target_uri`.
/// Invalid regex patterns on individual entries are safely skipped.
#[must_use]
pub fn match_items_for_uri<'a>(items: &'a [Item], target_uri: &str) -> Vec<&'a Item> {
    items
        .iter()
        .filter(|item| match &item.kind {
            ItemKind::Login(login) => login
                .urls
                .iter()
                .any(|entry| match_url(entry, target_uri).unwrap_or(false)),
            _ => false,
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::*;
    use crate::model::{LoginData, SCHEMA_VERSION_V1};

    fn entry(uri: &str, match_mode: UrlMatchMode) -> UrlEntry {
        UrlEntry {
            uri: uri.to_owned(),
            match_mode,
        }
    }

    #[test]
    fn base_domain_uses_embedded_psl() {
        assert!(
            match_url(
                &entry("https://login.example.co.jp/auth", UrlMatchMode::BaseDomain),
                "https://app.example.co.jp/dashboard"
            )
            .unwrap()
        );
        assert!(
            !match_url(
                &entry("https://a.co.jp", UrlMatchMode::BaseDomain),
                "https://b.co.jp"
            )
            .unwrap()
        );
        // Private public suffix: github.io
        assert!(
            !match_url(
                &entry("https://alice.github.io", UrlMatchMode::BaseDomain),
                "https://bob.github.io"
            )
            .unwrap()
        );
        assert!(
            match_url(
                &entry("https://sub.alice.github.io", UrlMatchMode::BaseDomain),
                "https://alice.github.io"
            )
            .unwrap()
        );
        assert_eq!(
            extract_base_domain("https://login.example.co.jp/login").as_deref(),
            Some("example.co.jp")
        );
        assert_eq!(extract_base_domain("https://127.0.0.1:8080"), None);
        assert_eq!(extract_base_domain("https://localhost:3000"), None);
    }

    #[test]
    fn host_starts_with_exact_never_and_regex() {
        assert!(
            match_url(
                &entry("https://app.example.com/a", UrlMatchMode::Host),
                "https://app.example.com/b"
            )
            .unwrap()
        );
        assert!(
            !match_url(
                &entry("https://app.example.com", UrlMatchMode::Host),
                "https://admin.example.com"
            )
            .unwrap()
        );
        assert!(
            !match_url(
                &entry("https://app.example.com:8443", UrlMatchMode::Host),
                "https://app.example.com:443"
            )
            .unwrap()
        );
        assert!(
            match_url(
                &entry("https://example.com/admin", UrlMatchMode::StartsWith),
                "https://example.com/admin/users"
            )
            .unwrap()
        );
        assert!(
            !match_url(
                &entry("https://example.com/admin", UrlMatchMode::StartsWith),
                "https://example.com/home"
            )
            .unwrap()
        );
        assert!(
            match_url(
                &entry("https://example.com/login", UrlMatchMode::Exact),
                "https://example.com/login"
            )
            .unwrap()
        );
        assert!(
            !match_url(
                &entry("https://example.com/login", UrlMatchMode::Exact),
                "https://example.com/login?next=/"
            )
            .unwrap()
        );
        assert!(
            !match_url(
                &entry("https://example.com", UrlMatchMode::Never),
                "https://example.com"
            )
            .unwrap()
        );
        assert!(
            match_url(
                &entry(
                    r"^https://([a-z]+\.)?internal\.corp/login$",
                    UrlMatchMode::Regex
                ),
                "https://sso.internal.corp/login"
            )
            .unwrap()
        );
        assert!(
            match_url(
                &entry("[unclosed", UrlMatchMode::Regex),
                "https://example.com"
            )
            .is_err()
        );
    }

    #[test]
    fn android_app_matching() {
        let e = entry("androidapp://com.example.app", UrlMatchMode::BaseDomain);
        assert!(match_url(&e, "androidapp://com.example.app").unwrap());
        assert!(!match_url(&e, "androidapp://com.example.app.dev").unwrap());
        assert!(!match_url(&e, "https://com.example.app").unwrap());
    }

    #[test]
    fn match_items_for_uri_filters_without_duplicates() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let vault_id = Uuid::now_v7();
        let make_login = |title: &str, urls: Vec<UrlEntry>| Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id,
            title: title.to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::Login(LoginData {
                username: Some("u".to_owned()),
                email: None,
                password: Some("p".to_owned()),
                urls,
                totp: None,
                passkeys: vec![],
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };

        let items = vec![
            make_login(
                "Example",
                vec![
                    entry("https://login.example.co.jp", UrlMatchMode::BaseDomain),
                    entry("https://example.co.jp", UrlMatchMode::BaseDomain),
                ],
            ),
            make_login(
                "Other",
                vec![entry("https://other.co.jp", UrlMatchMode::BaseDomain)],
            ),
            make_login("BadRegex", vec![entry("(abc", UrlMatchMode::Regex)]),
        ];

        let matches = match_items_for_uri(&items, "https://app.example.co.jp");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].title, "Example");
    }
}
