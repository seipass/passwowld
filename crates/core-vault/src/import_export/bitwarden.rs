use std::collections::HashMap;

use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::error::VaultError;
use crate::import_export::ImportResult;
use crate::import_export::pwld::strip_utf8_bom;
use crate::model::{
    CardData, CustomField, CustomFieldKind, IdentityData, Item, ItemKind, LoginData,
    PasskeyAlgorithm, PasskeyCredential, PasswordHistoryEntry, SCHEMA_VERSION_V1, SecureNoteData,
    UrlEntry, UrlMatchMode, VaultMetadata,
};
use crate::totp::parse_totp_input;

#[derive(Debug, Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BitwardenFolder>,
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Debug, Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(rename = "type")]
    item_type: u8,
    name: String,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    fields: Vec<BitwardenField>,
    #[serde(default)]
    login: Option<BitwardenLogin>,
    #[serde(default)]
    card: Option<BitwardenCard>,
    #[serde(default)]
    identity: Option<BitwardenIdentity>,
    #[serde(default)]
    password_history: Vec<BitwardenPasswordHistory>,
    #[serde(default)]
    creation_date: Option<String>,
    #[serde(default)]
    revision_date: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BitwardenField {
    name: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(rename = "type", default)]
    field_type: u8,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
    #[serde(default)]
    fido2_credentials: Vec<BitwardenFido2Credential>,
}

#[derive(Debug, Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
    #[serde(rename = "match", default)]
    match_mode: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenFido2Credential {
    credential_id: String,
    rp_id: String,
    #[serde(default)]
    rp_name: Option<String>,
    #[serde(default)]
    user_handle: String,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    key_algorithm: Option<String>,
    #[serde(default)]
    key_value: String,
    #[serde(default)]
    counter: Option<String>,
    #[serde(default)]
    creation_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenCard {
    #[serde(default)]
    cardholder_name: Option<String>,
    #[serde(default)]
    number: Option<String>,
    #[serde(default)]
    exp_month: Option<String>,
    #[serde(default)]
    exp_year: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    brand: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenIdentity {
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    middle_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    address1: Option<String>,
    #[serde(default)]
    address2: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    passport_number: Option<String>,
    #[serde(default)]
    license_number: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenPasswordHistory {
    password: String,
    #[serde(default)]
    last_used_date: Option<String>,
}

fn parse_rfc3339_or(raw: Option<&str>, fallback: OffsetDateTime) -> OffsetDateTime {
    raw.and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
        .unwrap_or(fallback)
}

fn map_uri_match(mode: Option<u8>) -> UrlMatchMode {
    match mode {
        Some(1) => UrlMatchMode::Host,
        Some(2) => UrlMatchMode::StartsWith,
        Some(3) => UrlMatchMode::Exact,
        Some(4) => UrlMatchMode::Regex,
        Some(5) => UrlMatchMode::Never,
        _ => UrlMatchMode::BaseDomain,
    }
}

/// Imports vaults and items from an unencrypted Bitwarden / Vaultwarden JSON export.
pub fn import_bitwarden_json(data: &[u8]) -> Result<ImportResult, VaultError> {
    let content = strip_utf8_bom(data);
    let export: BitwardenExport = serde_json::from_slice(content)
        .map_err(|e| VaultError::ImportError(format!("invalid Bitwarden JSON: {e}")))?;

    if export.encrypted {
        return Err(VaultError::ImportError(
            "encrypted Bitwarden exports are not supported; please export as unencrypted JSON"
                .to_owned(),
        ));
    }

    let now = OffsetDateTime::now_utc();
    let mut vaults = Vec::new();
    let mut folder_map: HashMap<String, (Uuid, String)> = HashMap::new();

    for folder in export.folders {
        let vault_id = Uuid::parse_str(&folder.id).unwrap_or_else(|_| Uuid::now_v7());
        let name = if folder.name.trim().is_empty() {
            "Imported Folder".to_owned()
        } else {
            folder.name.trim().to_owned()
        };
        vaults.push(VaultMetadata {
            schema_version: SCHEMA_VERSION_V1,
            id: vault_id,
            name: name.clone(),
            icon: None,
            color: None,
            created_at: now,
            updated_at: now,
        });
        folder_map.insert(folder.id, (vault_id, name));
    }

    let mut unassigned_vault_id: Option<Uuid> = None;
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0usize;

    for bw in export.items {
        let title = if bw.name.trim().is_empty() {
            "Untitled".to_owned()
        } else {
            bw.name.trim().to_owned()
        };

        let (vault_id, folder_tag) = match bw.folder_id.as_deref() {
            Some(fid) if folder_map.contains_key(fid) => {
                let (vid, fname) = &folder_map[fid];
                (*vid, Some(fname.clone()))
            }
            _ => {
                let vid = *unassigned_vault_id.get_or_insert_with(|| {
                    let id = Uuid::now_v7();
                    vaults.push(VaultMetadata {
                        schema_version: SCHEMA_VERSION_V1,
                        id,
                        name: "Imported".to_owned(),
                        icon: None,
                        color: None,
                        created_at: now,
                        updated_at: now,
                    });
                    id
                });
                (vid, None)
            }
        };

        let created_at = parse_rfc3339_or(bw.creation_date.as_deref(), now);
        let updated_at = parse_rfc3339_or(bw.revision_date.as_deref(), created_at);
        let notes = bw
            .notes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let custom_fields: Vec<CustomField> = bw
            .fields
            .into_iter()
            .filter_map(|f| {
                let value = f.value?;
                if value.is_empty() {
                    return None;
                }
                let kind = match f.field_type {
                    1 => CustomFieldKind::Hidden,
                    _ => CustomFieldKind::Text,
                };
                Some(CustomField {
                    id: Uuid::now_v7(),
                    label: f.name,
                    value,
                    kind,
                })
            })
            .collect();

        let password_history: Vec<PasswordHistoryEntry> = bw
            .password_history
            .into_iter()
            .map(|h| PasswordHistoryEntry {
                password: h.password,
                changed_at: parse_rfc3339_or(h.last_used_date.as_deref(), created_at),
            })
            .collect();

        let kind = match bw.item_type {
            // Login
            1 => {
                let login = bw.login.unwrap_or(BitwardenLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: vec![],
                    fido2_credentials: vec![],
                });
                let totp = if let Some(raw_totp) = login
                    .totp
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match parse_totp_input(raw_totp) {
                        Ok(cfg) => Some(cfg),
                        Err(e) => {
                            warnings.push(format!("item '{title}': ignored invalid TOTP: {e}"));
                            None
                        }
                    }
                } else {
                    None
                };

                let urls = login
                    .uris
                    .into_iter()
                    .filter_map(|u| {
                        let uri = u.uri?.trim().to_owned();
                        if uri.is_empty() {
                            return None;
                        }
                        Some(UrlEntry {
                            uri,
                            match_mode: map_uri_match(u.match_mode),
                        })
                    })
                    .collect();

                let passkeys = login
                    .fido2_credentials
                    .into_iter()
                    .map(|c| {
                        let algorithm = match c.key_algorithm.as_deref() {
                            Some("Ed25519") | Some("EdDSA") => PasskeyAlgorithm::EdDSA,
                            _ => PasskeyAlgorithm::ES256,
                        };
                        let sign_count = c
                            .counter
                            .as_deref()
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(0);
                        PasskeyCredential {
                            credential_id: c.credential_id,
                            rp_id: c.rp_id,
                            rp_name: c.rp_name,
                            user_handle: c.user_handle,
                            user_name: c.user_name,
                            algorithm,
                            private_key_pkcs8: c.key_value,
                            sign_count,
                            created_at: parse_rfc3339_or(c.creation_date.as_deref(), created_at),
                        }
                    })
                    .collect();

                ItemKind::Login(LoginData {
                    username: login.username,
                    email: None,
                    password: login.password,
                    urls,
                    totp,
                    passkeys,
                })
            }
            // Secure Note
            2 => ItemKind::SecureNote(SecureNoteData {
                body_markdown: notes.clone().unwrap_or_default(),
            }),
            // Card
            3 => {
                let card = bw.card.unwrap_or(BitwardenCard {
                    cardholder_name: None,
                    number: None,
                    exp_month: None,
                    exp_year: None,
                    code: None,
                    brand: None,
                });
                let exp_month = card
                    .exp_month
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u8>().ok())
                    .filter(|m| (1..=12).contains(m));
                let exp_year = card
                    .exp_year
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u16>().ok());
                ItemKind::Card(CardData {
                    cardholder_name: card.cardholder_name,
                    number: card.number,
                    exp_month,
                    exp_year,
                    cvv: card.code,
                    brand: card.brand,
                    pin: None,
                })
            }
            // Identity
            4 => {
                let id = bw.identity.unwrap_or(BitwardenIdentity {
                    first_name: None,
                    middle_name: None,
                    last_name: None,
                    email: None,
                    phone: None,
                    company: None,
                    address1: None,
                    address2: None,
                    city: None,
                    state: None,
                    postal_code: None,
                    country: None,
                    passport_number: None,
                    license_number: None,
                });
                let full_name = [id.first_name, id.middle_name, id.last_name]
                    .into_iter()
                    .flatten()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                ItemKind::Identity(IdentityData {
                    full_name: (!full_name.is_empty()).then_some(full_name),
                    email: id.email,
                    phone: id.phone,
                    company: id.company,
                    birth_date: None,
                    address_line1: id.address1,
                    address_line2: id.address2,
                    city: id.city,
                    state: id.state,
                    postal_code: id.postal_code,
                    country: id.country,
                    passport_number: id.passport_number,
                    license_number: id.license_number,
                })
            }
            other => {
                warnings.push(format!(
                    "item '{title}': skipped unsupported Bitwarden item type {other}"
                ));
                skipped += 1;
                continue;
            }
        };

        let tags = folder_tag.into_iter().collect();

        items.push(Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id,
            title,
            favorite: bw.favorite,
            tags,
            notes,
            custom_fields,
            kind,
            password_history,
            attachments: vec![],
            created_at,
            updated_at,
        });
    }

    Ok(ImportResult {
        vaults,
        items,
        warnings,
        skipped,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn imports_bitwarden_fixture_and_rejects_encrypted() {
        let encrypted = r#"{ "encrypted": true, "items": [] }"#;
        assert!(import_bitwarden_json(encrypted.as_bytes()).is_err());

        let fixture = r#"{
            "encrypted": false,
            "folders": [{ "id": "01940000-0000-7000-8000-000000000010", "name": "Dev" }],
            "items": [
                {
                    "type": 1,
                    "name": "GitHub",
                    "folderId": "01940000-0000-7000-8000-000000000010",
                    "favorite": true,
                    "notes": "Main GitHub",
                    "creationDate": "2025-01-01T00:00:00Z",
                    "revisionDate": "2025-02-01T00:00:00Z",
                    "fields": [{ "name": "Token", "value": "tok_secret", "type": 1 }],
                    "login": {
                        "username": "octocat",
                        "password": "pw!",
                        "totp": "JBSWY3DPEHPK3PXP",
                        "uris": [
                            { "uri": "https://github.com/login", "match": 0 },
                            { "uri": "https://gist.github.com", "match": 1 }
                        ],
                        "fido2Credentials": [{
                            "credentialId": "cred-1",
                            "rpId": "github.com",
                            "rpName": "GitHub",
                            "userHandle": "uh-1",
                            "userName": "octocat",
                            "keyAlgorithm": "ES256",
                            "keyValue": "pk8-data",
                            "counter": "5"
                        }]
                    },
                    "passwordHistory": [{ "password": "old!", "lastUsedDate": "2024-06-01T00:00:00Z" }]
                },
                {
                    "type": 2,
                    "name": "Note",
                    "notes": "Remember milk"
                },
                {
                    "type": 3,
                    "name": "Card",
                    "card": {
                        "cardholderName": "Alice",
                        "number": "4242",
                        "expMonth": "09",
                        "expYear": "2029",
                        "code": "123",
                        "brand": "Visa"
                    }
                },
                {
                    "type": 4,
                    "name": "Me",
                    "identity": {
                        "firstName": "Alice",
                        "lastName": "Example",
                        "email": "alice@example.com",
                        "city": "Tokyo"
                    }
                },
                {
                    "type": 9,
                    "name": "Unknown"
                }
            ]
        }"#;

        let res = import_bitwarden_json(fixture.as_bytes()).unwrap();
        assert_eq!(res.vaults.len(), 2); // Dev + Imported (for unassigned items)
        assert_eq!(res.items.len(), 4);
        assert_eq!(res.skipped, 1);

        match &res.items[0].kind {
            ItemKind::Login(l) => {
                assert_eq!(l.username.as_deref(), Some("octocat"));
                assert_eq!(l.urls[0].match_mode, UrlMatchMode::BaseDomain);
                assert_eq!(l.urls[1].match_mode, UrlMatchMode::Host);
                assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
                assert_eq!(l.passkeys.len(), 1);
                assert_eq!(l.passkeys[0].sign_count, 5);
            }
            _ => panic!("expected login"),
        }
        assert_eq!(res.items[0].tags, vec!["Dev"]);
        assert_eq!(res.items[0].custom_fields[0].kind, CustomFieldKind::Hidden);
        assert_eq!(res.items[0].password_history.len(), 1);

        match &res.items[2].kind {
            ItemKind::Card(c) => {
                assert_eq!(c.exp_month, Some(9));
                assert_eq!(c.exp_year, Some(2029));
                assert_eq!(c.cvv.as_deref(), Some("123"));
            }
            _ => panic!("expected card"),
        }
        match &res.items[3].kind {
            ItemKind::Identity(id) => {
                assert_eq!(id.full_name.as_deref(), Some("Alice Example"));
                assert_eq!(id.city.as_deref(), Some("Tokyo"));
            }
            _ => panic!("expected identity"),
        }
    }
}
