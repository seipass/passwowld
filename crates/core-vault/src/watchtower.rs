//! Security monitoring (Watchtower): HIBP k-Anonymity helpers and vault health analysis.
//!
//! Plaintext passwords are never stored in [`WatchtowerReport`] or sent over the network.
//! Only the 5-character uppercase hex SHA-1 prefix leaves the client when querying HIBP.

use std::collections::HashMap;

use data_encoding::HEXUPPER;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use time::{Date, Month, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::generator::estimate_entropy;
use crate::model::{Item, ItemKind};

/// Base URL of the Have I Been Pwned k-Anonymity range API.
pub const HIBP_RANGE_API_PREFIX: &str = "https://api.pwnedpasswords.com/range/";

/// Entropy threshold (bits) below which a password is flagged as weak.
pub const WEAK_ENTROPY_THRESHOLD_BITS: f64 = 50.0;
/// Length threshold below which a password is flagged as weak.
pub const WEAK_PASSWORD_MIN_LENGTH: usize = 10;
/// Number of days ahead used to classify payment cards as "expiring soon".
pub const CARD_EXPIRING_SOON_DAYS: i64 = 60;

/// Lightweight reference to an item inside Watchtower findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRef {
    pub item_id: Uuid,
    pub vault_id: Uuid,
    pub title: String,
}

/// Item whose password appeared in known data breaches (via HIBP k-Anonymity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreachedItemFinding {
    pub item_id: Uuid,
    pub vault_id: Uuid,
    pub title: String,
    pub breach_count: u64,
}

/// Group of two or more login items sharing the exact same non-empty password.
///
/// Intentionally contains only item identifiers and titles — never the plaintext password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReusedPasswordGroup {
    pub item_ids: Vec<Uuid>,
    pub items: Vec<ItemRef>,
    pub count: usize,
}

/// Login item flagged for weak password entropy or insufficient length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeakPasswordFinding {
    pub item_id: Uuid,
    pub vault_id: Uuid,
    pub title: String,
    pub entropy_bits: u32,
    pub length: usize,
    pub reason: String,
}

/// Payment card that is expired or expiring soon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardExpiryFinding {
    pub item_id: Uuid,
    pub vault_id: Uuid,
    pub title: String,
    pub exp_month: u8,
    pub exp_year: u16,
    pub days_until_expiry: i64,
}

/// Aggregate counts summarizing a [`WatchtowerReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerSummary {
    pub total_items: usize,
    pub login_items: usize,
    pub logins_with_password: usize,
    pub card_items: usize,
    pub breached_count: usize,
    pub reused_count: usize,
    pub reused_group_count: usize,
    pub weak_count: usize,
    pub missing_2fa_count: usize,
    pub expired_card_count: usize,
    pub expiring_soon_card_count: usize,
}

/// Complete Watchtower security health report for a set of vault items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerReport {
    pub overall_score: u8,
    pub summary: WatchtowerSummary,
    pub breached_items: Vec<BreachedItemFinding>,
    pub reused_password_groups: Vec<ReusedPasswordGroup>,
    pub weak_passwords: Vec<WeakPasswordFinding>,
    pub missing_2fa_items: Vec<ItemRef>,
    pub expired_cards: Vec<CardExpiryFinding>,
    pub expiring_soon_cards: Vec<CardExpiryFinding>,
}

/// Computes the uppercase hex SHA-1 digest of `password` and splits it into
/// `(prefix_5_chars, suffix_35_chars)` for HIBP k-Anonymity range queries.
#[must_use]
pub fn hibp_sha1_prefix_suffix(password: &str) -> (String, String) {
    let digest = Zeroizing::new(Sha1::digest(password.as_bytes()));
    let full_hex = Zeroizing::new(HEXUPPER.encode(digest.as_slice()));
    let prefix = full_hex[..5].to_owned();
    let suffix = full_hex[5..].to_owned();
    (prefix, suffix)
}

/// Parses a Have I Been Pwned `/range/{prefix}` response body (`SUFFIX:COUNT`)
/// case-insensitively and returns the breach count for `suffix` (`0` if absent).
#[must_use]
pub fn parse_hibp_range_response(suffix: &str, response_body: &str) -> u64 {
    let target = suffix.trim();
    if target.is_empty() {
        return 0;
    }
    for line in response_body.lines() {
        let Some((candidate, count_str)) = line.split_once(':') else {
            continue;
        };
        if candidate.trim().eq_ignore_ascii_case(target) {
            return count_str.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

fn card_expiry_date(exp_month: u8, exp_year: u16) -> Option<Date> {
    let full_year = if exp_year < 100 {
        i32::from(exp_year) + 2000
    } else {
        i32::from(exp_year)
    };
    let last_day = days_in_month(full_year, exp_month)?;
    let month = Month::try_from(exp_month).ok()?;
    Date::from_calendar_date(full_year, month, last_day).ok()
}

fn compute_score(summary: &WatchtowerSummary) -> u8 {
    if summary.logins_with_password == 0 && summary.card_items == 0 {
        return 100;
    }
    let breached_penalty = (summary.breached_count as f64 * 20.0).min(45.0);
    let reused_penalty = (summary.reused_count as f64 * 8.0).min(25.0);
    let weak_penalty = (summary.weak_count as f64 * 8.0).min(20.0);
    let missing_2fa_penalty = (summary.missing_2fa_count as f64 * 3.0).min(10.0);
    let expired_card_penalty = (summary.expired_card_count as f64 * 5.0).min(10.0);
    let expiring_soon_penalty = (summary.expiring_soon_card_count as f64 * 2.0).min(5.0);

    let raw = 100.0
        - breached_penalty
        - reused_penalty
        - weak_penalty
        - missing_2fa_penalty
        - expired_card_penalty
        - expiring_soon_penalty;
    raw.round().clamp(0.0, 100.0) as u8
}

fn keyed_password_tag(key: &[u8; 32], password: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) {
        mac.update(password.as_bytes());
        let tag = mac.finalize().into_bytes();
        out.copy_from_slice(&tag);
    }
    out
}

/// Analyzes vault items against security health criteria and external HIBP breach counts.
///
/// The returned [`WatchtowerReport`] never contains any plaintext password values.
#[must_use]
pub fn analyze_vault_health(
    items: &[Item],
    now: OffsetDateTime,
    breached_counts: &HashMap<Uuid, u64>,
) -> WatchtowerReport {
    let mut summary = WatchtowerSummary {
        total_items: items.len(),
        ..WatchtowerSummary::default()
    };

    let mut breached_items = Vec::new();
    let mut weak_passwords = Vec::new();
    let mut missing_2fa_items = Vec::new();
    let mut expired_cards = Vec::new();
    let mut expiring_soon_cards = Vec::new();

    // Random per-invocation HMAC key so plaintext passwords never become HashMap keys.
    let mut group_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(group_key.as_mut());
    let mut pw_groups: HashMap<[u8; 32], Vec<ItemRef>> = HashMap::new();

    let today = now.date();

    for item in items {
        let item_ref = ItemRef {
            item_id: item.id,
            vault_id: item.vault_id,
            title: item.title.clone(),
        };

        if let Some(&count) = breached_counts.get(&item.id)
            && count > 0
        {
            breached_items.push(BreachedItemFinding {
                item_id: item.id,
                vault_id: item.vault_id,
                title: item.title.clone(),
                breach_count: count,
            });
        }

        match &item.kind {
            ItemKind::Login(login) => {
                summary.login_items += 1;
                if let Some(password) = login.password.as_deref()
                    && !password.is_empty()
                {
                    summary.logins_with_password += 1;

                    let tag = keyed_password_tag(&group_key, password);
                    pw_groups.entry(tag).or_default().push(item_ref.clone());

                    let entropy = estimate_entropy(password);
                    let too_short = entropy.length < WEAK_PASSWORD_MIN_LENGTH;
                    let low_entropy = entropy.bits < WEAK_ENTROPY_THRESHOLD_BITS;
                    if too_short || low_entropy {
                        let reason = match (too_short, low_entropy) {
                            (true, true) => format!(
                                "shorter than {WEAK_PASSWORD_MIN_LENGTH} characters ({}) and low entropy ({:.1} bits)",
                                entropy.length, entropy.bits
                            ),
                            (true, false) => format!(
                                "shorter than {WEAK_PASSWORD_MIN_LENGTH} characters ({})",
                                entropy.length
                            ),
                            (false, true) => format!(
                                "low entropy ({:.1} bits < {WEAK_ENTROPY_THRESHOLD_BITS:.0} bits)",
                                entropy.bits
                            ),
                            (false, false) => String::new(),
                        };
                        weak_passwords.push(WeakPasswordFinding {
                            item_id: item.id,
                            vault_id: item.vault_id,
                            title: item.title.clone(),
                            entropy_bits: entropy.bits.round().max(0.0) as u32,
                            length: entropy.length,
                            reason,
                        });
                    }

                    if !login.urls.is_empty() && login.totp.is_none() && login.passkeys.is_empty() {
                        missing_2fa_items.push(item_ref);
                    }
                }
            }
            ItemKind::Card(card) => {
                summary.card_items += 1;
                if let (Some(month), Some(year)) = (card.exp_month, card.exp_year)
                    && let Some(expiry_date) = card_expiry_date(month, year)
                {
                    let days_until_expiry = (expiry_date - today).whole_days();
                    let finding = CardExpiryFinding {
                        item_id: item.id,
                        vault_id: item.vault_id,
                        title: item.title.clone(),
                        exp_month: month,
                        exp_year: year,
                        days_until_expiry,
                    };
                    if days_until_expiry < 0 {
                        expired_cards.push(finding);
                    } else if days_until_expiry <= CARD_EXPIRING_SOON_DAYS {
                        expiring_soon_cards.push(finding);
                    }
                }
            }
            ItemKind::SecureNote(_)
            | ItemKind::Identity(_)
            | ItemKind::SshKey(_)
            | ItemKind::ApiCredential(_) => {}
        }
    }

    let mut reused_password_groups: Vec<ReusedPasswordGroup> = pw_groups
        .into_values()
        .filter(|group| group.len() >= 2)
        .map(|mut group| {
            group.sort_by(|a, b| {
                a.title
                    .cmp(&b.title)
                    .then_with(|| a.item_id.cmp(&b.item_id))
            });
            let item_ids = group.iter().map(|r| r.item_id).collect();
            let count = group.len();
            ReusedPasswordGroup {
                item_ids,
                items: group,
                count,
            }
        })
        .collect();

    reused_password_groups.sort_by(|a, b| {
        b.count.cmp(&a.count).then_with(|| {
            let a_title = a.items.first().map(|i| i.title.as_str()).unwrap_or("");
            let b_title = b.items.first().map(|i| i.title.as_str()).unwrap_or("");
            a_title.cmp(b_title)
        })
    });
    breached_items.sort_by(|a, b| {
        b.breach_count
            .cmp(&a.breach_count)
            .then_with(|| a.title.cmp(&b.title))
    });
    weak_passwords.sort_by(|a, b| {
        a.entropy_bits
            .cmp(&b.entropy_bits)
            .then_with(|| a.title.cmp(&b.title))
    });
    missing_2fa_items.sort_by(|a, b| a.title.cmp(&b.title));
    expired_cards.sort_by_key(|a| a.days_until_expiry);
    expiring_soon_cards.sort_by_key(|a| a.days_until_expiry);

    summary.breached_count = breached_items.len();
    summary.reused_group_count = reused_password_groups.len();
    summary.reused_count = reused_password_groups.iter().map(|g| g.count).sum();
    summary.weak_count = weak_passwords.len();
    summary.missing_2fa_count = missing_2fa_items.len();
    summary.expired_card_count = expired_cards.len();
    summary.expiring_soon_card_count = expiring_soon_cards.len();

    let overall_score = compute_score(&summary);

    WatchtowerReport {
        overall_score,
        summary,
        breached_items,
        reused_password_groups,
        weak_passwords,
        missing_2fa_items,
        expired_cards,
        expiring_soon_cards,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use time::Time;

    use super::*;
    use crate::model::{
        CardData, LoginData, SCHEMA_VERSION_V1, TotpAlgorithm, TotpConfig, UrlEntry, UrlMatchMode,
    };

    fn make_now(year: i32, month: u8, day: u8) -> OffsetDateTime {
        Date::from_calendar_date(year, Month::try_from(month).unwrap(), day)
            .unwrap()
            .with_time(Time::MIDNIGHT)
            .assume_utc()
    }

    fn make_login(title: &str, password: Option<&str>, with_url: bool, with_totp: bool) -> Item {
        let now = OffsetDateTime::UNIX_EPOCH;
        Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: Uuid::now_v7(),
            title: title.to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::Login(LoginData {
                username: Some("alice".to_owned()),
                email: None,
                password: password.map(str::to_owned),
                urls: if with_url {
                    vec![UrlEntry {
                        uri: format!("https://{}.example.com", title.to_ascii_lowercase()),
                        match_mode: UrlMatchMode::BaseDomain,
                    }]
                } else {
                    vec![]
                },
                totp: if with_totp {
                    Some(TotpConfig {
                        secret: "JBSWY3DPEHPK3PXP".to_owned(),
                        algorithm: TotpAlgorithm::Sha1,
                        digits: 6,
                        period: 30,
                    })
                } else {
                    None
                },
                passkeys: vec![],
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        }
    }

    fn make_card(title: &str, exp_month: u8, exp_year: u16) -> Item {
        let now = OffsetDateTime::UNIX_EPOCH;
        Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: Uuid::now_v7(),
            title: title.to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::Card(CardData {
                cardholder_name: Some("Alice".to_owned()),
                number: Some("4111111111111111".to_owned()),
                exp_month: Some(exp_month),
                exp_year: Some(exp_year),
                cvv: Some("123".to_owned()),
                brand: Some("Visa".to_owned()),
                pin: None,
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn hibp_sha1_known_vector_for_password() {
        let (prefix, suffix) = hibp_sha1_prefix_suffix("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn parses_hibp_range_responses_crlf_lf_and_missing() {
        let suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
        let body_crlf = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1e4c9b93f3f0682250b6cf8331b7ee68fd8:3861493\r\n";
        assert_eq!(parse_hibp_range_response(suffix, body_crlf), 3_861_493);

        let body_lf =
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\n";
        assert_eq!(parse_hibp_range_response(suffix, body_lf), 42);

        let body_missing =
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:7\n";
        assert_eq!(parse_hibp_range_response(suffix, body_missing), 0);
    }

    #[test]
    fn analyzes_full_vault_health_and_omits_plaintext_passwords() {
        let now = make_now(2026, 12, 20);
        let reused_secret = "SuperShared!Pass2026#Unique";
        let weak_secret = "abc123";

        let breached = make_login("BreachedSite", Some("P@ssw0rd!StrongEnough99"), true, true);
        let reuse_a = make_login("SiteA", Some(reused_secret), true, false);
        let reuse_b = make_login("SiteB", Some(reused_secret), true, true);
        let weak = make_login("WeakSite", Some(weak_secret), true, false);
        let strong = make_login("StrongSite", Some("k9!Qz#7vL2@pX8$mR4&n"), true, true);
        let expired_card = make_card("ExpiredCard", 11, 2026);
        let expiring_card = make_card("SoonCard", 1, 2027);
        let valid_card = make_card("ValidCard", 12, 2028);

        let mut breached_counts = HashMap::new();
        breached_counts.insert(breached.id, 150);

        let report = analyze_vault_health(
            &[
                breached.clone(),
                reuse_a.clone(),
                reuse_b.clone(),
                weak.clone(),
                strong,
                expired_card.clone(),
                expiring_card.clone(),
                valid_card,
            ],
            now,
            &breached_counts,
        );

        assert_eq!(report.summary.breached_count, 1);
        assert_eq!(report.breached_items[0].item_id, breached.id);
        assert_eq!(report.breached_items[0].breach_count, 150);

        assert_eq!(report.summary.reused_group_count, 1);
        assert_eq!(report.summary.reused_count, 2);
        assert_eq!(report.reused_password_groups[0].count, 2);
        assert!(
            report.reused_password_groups[0]
                .item_ids
                .contains(&reuse_a.id)
        );
        assert!(
            report.reused_password_groups[0]
                .item_ids
                .contains(&reuse_b.id)
        );

        assert_eq!(report.summary.weak_count, 1);
        assert_eq!(report.weak_passwords[0].item_id, weak.id);

        assert_eq!(report.summary.missing_2fa_count, 2); // reuse_a + weak

        assert_eq!(report.summary.expired_card_count, 1);
        assert_eq!(report.expired_cards[0].item_id, expired_card.id);
        assert_eq!(report.summary.expiring_soon_card_count, 1);
        assert_eq!(report.expiring_soon_cards[0].item_id, expiring_card.id);

        // Expected deterministic score:
        // 100 - 20(breach) - 16(reused*2) - 8(weak) - 6(missing2fa*2) - 5(expired) - 2(soon) = 43
        assert_eq!(report.overall_score, 43);

        // Ensure no plaintext password ever leaks into serialized report JSON.
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(reused_secret));
        assert!(!json.contains(weak_secret));
    }

    #[test]
    fn empty_or_clean_vault_scores_100() {
        let now = make_now(2026, 12, 20);
        assert_eq!(
            analyze_vault_health(&[], now, &HashMap::new()).overall_score,
            100
        );

        let clean = make_login("Clean", Some("X9!vB2#mK5@pQ8$zR3&t"), true, true);
        let card = make_card("FutureCard", 6, 2030);
        let report = analyze_vault_health(&[clean, card], now, &HashMap::new());
        assert_eq!(report.overall_score, 100);
        assert_eq!(report.summary.weak_count, 0);
        assert_eq!(report.summary.reused_count, 0);
        assert_eq!(report.summary.missing_2fa_count, 0);
    }
}
