use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{CustomFieldKind, Item, ItemKind};

/// Options controlling fuzzy search behavior over decrypted vault items.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchOptions {
    /// When `false` (the default), passwords, secrets, CVV, PIN, private keys,
    /// TOTP secrets, and hidden custom fields are NEVER inspected.
    #[serde(default)]
    pub include_secrets: bool,
    /// Optional maximum number of hits returned.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Optional filter to restrict search to a single vault.
    #[serde(default)]
    pub vault_id: Option<Uuid>,
    /// When `true`, only favorite items are returned.
    #[serde(default)]
    pub only_favorites: bool,
}

/// Identifies which field contributed to a search match.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchedField {
    Title,
    Username,
    Email,
    Url,
    Tag,
    Notes,
    Service,
    Endpoint,
    CardholderName,
    FullName,
    CustomField(String),
    Secret,
}

/// A single ranked fuzzy search result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub item_id: Uuid,
    pub score: u32,
    pub matched_fields: Vec<MatchedField>,
}

fn score_text(haystack_raw: &str, needle_lower: &str, weight: u32) -> Option<u32> {
    if haystack_raw.is_empty() || needle_lower.is_empty() {
        return None;
    }
    let haystack_lower = haystack_raw.to_lowercase();

    if haystack_lower == needle_lower {
        return Some(weight * 4);
    }
    if haystack_lower.starts_with(needle_lower) {
        return Some(weight * 3);
    }
    if let Some(pos) = haystack_lower.find(needle_lower) {
        let boundary_bonus = if pos == 0 {
            weight / 2
        } else {
            let prev = haystack_lower[..pos].chars().next_back();
            if matches!(
                prev,
                Some(' ' | '-' | '_' | '.' | '/' | ':' | '@' | '(' | '[')
            ) {
                weight / 2
            } else {
                0
            }
        };
        let pos_penalty = (pos as u32).min(weight / 2);
        return Some(weight * 2 + boundary_bonus - pos_penalty);
    }

    // Subsequence fuzzy match with consecutive & word-boundary bonuses.
    let mut needle_chars = needle_lower.chars().peekable();
    let mut prev_matched = false;
    let mut prev_char: Option<char> = None;
    let mut bonus = 0u32;
    let mut span_start: Option<usize> = None;
    let mut span_end = 0usize;

    for (idx, ch) in haystack_lower.chars().enumerate() {
        if needle_chars.peek() == Some(&ch) {
            needle_chars.next();
            if span_start.is_none() {
                span_start = Some(idx);
            }
            span_end = idx;
            if prev_matched {
                bonus += 6;
            }
            if matches!(
                prev_char,
                None | Some(' ' | '-' | '_' | '.' | '/' | ':' | '@')
            ) {
                bonus += 5;
            }
            prev_matched = true;
        } else {
            prev_matched = false;
        }
        prev_char = Some(ch);
    }

    if needle_chars.peek().is_none() {
        let needle_len = needle_lower.chars().count();
        let span = span_end.saturating_sub(span_start.unwrap_or(0)) + 1;
        let compactness = ((needle_len as u32) * 20) / (span.max(1) as u32);
        let base = weight / 2;
        Some(base + bonus.min(weight) + compactness)
    } else {
        None
    }
}

fn collect_searchable_fields(item: &Item, include_secrets: bool) -> Vec<(MatchedField, &str, u32)> {
    let mut fields: Vec<(MatchedField, &str, u32)> = Vec::new();
    fields.push((MatchedField::Title, &item.title, 100));

    for tag in &item.tags {
        fields.push((MatchedField::Tag, tag, 60));
    }
    if let Some(notes) = &item.notes {
        fields.push((MatchedField::Notes, notes, 30));
    }

    for cf in &item.custom_fields {
        fields.push((MatchedField::CustomField(cf.label.clone()), &cf.label, 40));
        let is_secret_field = matches!(cf.kind, CustomFieldKind::Hidden | CustomFieldKind::Totp);
        if !is_secret_field {
            fields.push((MatchedField::CustomField(cf.label.clone()), &cf.value, 45));
        } else if include_secrets {
            fields.push((MatchedField::Secret, &cf.value, 25));
        }
    }

    match &item.kind {
        ItemKind::Login(login) => {
            if let Some(u) = &login.username {
                fields.push((MatchedField::Username, u, 70));
            }
            if let Some(e) = &login.email {
                fields.push((MatchedField::Email, e, 70));
            }
            for url in &login.urls {
                fields.push((MatchedField::Url, &url.uri, 65));
            }
            if include_secrets {
                if let Some(pw) = &login.password {
                    fields.push((MatchedField::Secret, pw, 25));
                }
                if let Some(totp) = &login.totp {
                    fields.push((MatchedField::Secret, &totp.secret, 20));
                }
            }
        }
        ItemKind::SecureNote(note) => {
            fields.push((MatchedField::Notes, &note.body_markdown, 30));
        }
        ItemKind::Card(card) => {
            if let Some(name) = &card.cardholder_name {
                fields.push((MatchedField::CardholderName, name, 60));
            }
            if let Some(brand) = &card.brand {
                fields.push((MatchedField::Service, brand, 45));
            }
            if include_secrets {
                if let Some(num) = &card.number {
                    fields.push((MatchedField::Secret, num, 25));
                }
                if let Some(cvv) = &card.cvv {
                    fields.push((MatchedField::Secret, cvv, 20));
                }
                if let Some(pin) = &card.pin {
                    fields.push((MatchedField::Secret, pin, 20));
                }
            }
        }
        ItemKind::Identity(id) => {
            if let Some(name) = &id.full_name {
                fields.push((MatchedField::FullName, name, 65));
            }
            if let Some(email) = &id.email {
                fields.push((MatchedField::Email, email, 70));
            }
            if let Some(company) = &id.company {
                fields.push((MatchedField::Service, company, 55));
            }
            if include_secrets {
                if let Some(passport) = &id.passport_number {
                    fields.push((MatchedField::Secret, passport, 25));
                }
                if let Some(license) = &id.license_number {
                    fields.push((MatchedField::Secret, license, 25));
                }
            }
        }
        ItemKind::SshKey(ssh) => {
            fields.push((MatchedField::Endpoint, &ssh.public_key, 40));
            if let Some(fp) = &ssh.fingerprint {
                fields.push((MatchedField::Service, fp, 50));
            }
            if include_secrets {
                fields.push((MatchedField::Secret, &ssh.private_key_pem, 20));
                if let Some(pp) = &ssh.passphrase {
                    fields.push((MatchedField::Secret, pp, 20));
                }
            }
        }
        ItemKind::ApiCredential(api) => {
            if let Some(service) = &api.service {
                fields.push((MatchedField::Service, service, 60));
            }
            if let Some(endpoint) = &api.endpoint {
                fields.push((MatchedField::Endpoint, endpoint, 60));
            }
            fields.push((MatchedField::Username, &api.key, 50));
            if include_secrets && let Some(secret) = &api.secret {
                fields.push((MatchedField::Secret, secret, 25));
            }
        }
    }

    fields
}

/// Performs fast case-insensitive fuzzy search over decrypted items.
/// Secret fields are excluded unless `options.include_secrets` is explicitly `true`.
#[must_use]
pub fn search_items(items: &[Item], query: &str, options: &SearchOptions) -> Vec<SearchHit> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(str::to_lowercase)
        .filter(|t| !t.is_empty())
        .collect();

    let mut ranked: Vec<(SearchHit, &str)> = Vec::new();

    for item in items {
        if let Some(vid) = options.vault_id
            && item.vault_id != vid
        {
            continue;
        }
        if options.only_favorites && !item.favorite {
            continue;
        }

        if tokens.is_empty() {
            ranked.push((
                SearchHit {
                    item_id: item.id,
                    score: if item.favorite { 15 } else { 0 },
                    matched_fields: vec![],
                },
                &item.title,
            ));
            continue;
        }

        let fields = collect_searchable_fields(item, options.include_secrets);
        let mut total_score = 0u32;
        let mut matched_fields: Vec<MatchedField> = Vec::new();
        let mut all_tokens_matched = true;

        for token in &tokens {
            let mut best_score: Option<u32> = None;
            let mut best_field: Option<MatchedField> = None;

            for (field_kind, value, weight) in &fields {
                if let Some(score) = score_text(value, token, *weight)
                    && best_score.is_none_or(|prev| score > prev)
                {
                    best_score = Some(score);
                    best_field = Some(field_kind.clone());
                }
            }

            if let (Some(score), Some(field)) = (best_score, best_field) {
                total_score += score;
                if !matched_fields.contains(&field) {
                    matched_fields.push(field);
                }
            } else {
                all_tokens_matched = false;
                break;
            }
        }

        if all_tokens_matched {
            if item.favorite {
                total_score += 15;
            }
            ranked.push((
                SearchHit {
                    item_id: item.id,
                    score: total_score,
                    matched_fields,
                },
                &item.title,
            ));
        }
    }

    ranked.sort_by(|(a_hit, a_title), (b_hit, b_title)| {
        b_hit
            .score
            .cmp(&a_hit.score)
            .then_with(|| a_title.to_lowercase().cmp(&b_title.to_lowercase()))
            .then_with(|| a_hit.item_id.cmp(&b_hit.item_id))
    });

    if let Some(limit) = options.limit {
        ranked.truncate(limit);
    }

    ranked.into_iter().map(|(hit, _)| hit).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::*;
    use crate::model::{
        CardData, CustomField, LoginData, SCHEMA_VERSION_V1, UrlEntry, UrlMatchMode,
    };

    fn sample_items() -> Vec<Item> {
        let now = OffsetDateTime::UNIX_EPOCH;
        let vault_id = Uuid::now_v7();
        vec![
            Item {
                schema_version: SCHEMA_VERSION_V1,
                id: Uuid::now_v7(),
                vault_id,
                title: "GitHub".to_owned(),
                favorite: true,
                tags: vec!["dev".to_owned(), "code".to_owned()],
                notes: Some("Primary work account".to_owned()),
                custom_fields: vec![CustomField {
                    id: Uuid::now_v7(),
                    label: "Backup Code".to_owned(),
                    value: "SUPER-HIDDEN-RECOVERY-999".to_owned(),
                    kind: CustomFieldKind::Hidden,
                }],
                kind: ItemKind::Login(LoginData {
                    username: Some("octocat".to_owned()),
                    email: Some("octo@example.com".to_owned()),
                    password: Some("ULTRA-SECRET-PASS-XYZ".to_owned()),
                    urls: vec![UrlEntry {
                        uri: "https://github.com/login".to_owned(),
                        match_mode: UrlMatchMode::BaseDomain,
                    }],
                    totp: None,
                    passkeys: vec![],
                }),
                password_history: vec![],
                attachments: vec![],
                created_at: now,
                updated_at: now,
            },
            Item {
                schema_version: SCHEMA_VERSION_V1,
                id: Uuid::now_v7(),
                vault_id,
                title: "Corporate Visa".to_owned(),
                favorite: false,
                tags: vec!["finance".to_owned()],
                notes: None,
                custom_fields: vec![],
                kind: ItemKind::Card(CardData {
                    cardholder_name: Some("Alice Tanaka".to_owned()),
                    number: Some("4242424242424242".to_owned()),
                    exp_month: Some(12),
                    exp_year: Some(2030),
                    cvv: Some("987".to_owned()),
                    brand: Some("Visa".to_owned()),
                    pin: Some("1357".to_owned()),
                }),
                password_history: vec![],
                attachments: vec![],
                created_at: now,
                updated_at: now,
            },
        ]
    }

    #[test]
    fn fuzzy_and_multi_token_search_ranks_title_highest() {
        let items = sample_items();
        let hits = search_items(&items, "ghb", &SearchOptions::default());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].item_id, items[0].id);
        assert!(hits[0].matched_fields.contains(&MatchedField::Title));

        let hits_multi = search_items(&items, "octo dev", &SearchOptions::default());
        assert_eq!(hits_multi.len(), 1);
        assert_eq!(hits_multi[0].item_id, items[0].id);
    }

    #[test]
    fn excludes_secrets_by_default() {
        let items = sample_items();
        let opts = SearchOptions::default();

        assert!(search_items(&items, "ULTRA-SECRET-PASS-XYZ", &opts).is_empty());
        assert!(search_items(&items, "SUPER-HIDDEN-RECOVERY-999", &opts).is_empty());
        assert!(search_items(&items, "4242424242424242", &opts).is_empty());
        assert!(search_items(&items, "987", &opts).is_empty());
        assert!(search_items(&items, "1357", &opts).is_empty());

        let with_secrets = SearchOptions {
            include_secrets: true,
            ..SearchOptions::default()
        };
        let hits = search_items(&items, "ULTRA-SECRET-PASS-XYZ", &with_secrets);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].matched_fields, vec![MatchedField::Secret]);
    }
}
