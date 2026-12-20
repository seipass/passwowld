use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use serde::Deserialize;
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;
use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::error::VaultError;
use crate::import_export::ImportResult;
use crate::import_export::pwld::strip_utf8_bom;
use crate::model::{
    CardData, CustomField, CustomFieldKind, IdentityData, Item, ItemKind, LoginData,
    PasskeyAlgorithm, PasskeyCredential, SCHEMA_VERSION_V1, SecureNoteData, UrlEntry, UrlMatchMode,
    VaultMetadata,
};
use crate::totp::parse_totp_input;

/// Maximum allowed decompressed size of Proton Pass `data.json` inside a `.zip` export (64 MiB).
const MAX_EXPORT_DATA_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ProtonPassExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    vaults: BTreeMap<String, ProtonPassVault>,
}

#[derive(Debug, Deserialize)]
struct ProtonPassVault {
    #[serde(default)]
    name: String,
    #[serde(default)]
    items: Vec<ProtonPassItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonPassItem {
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    state: Option<i64>,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    create_time: Option<i64>,
    #[serde(default)]
    modify_time: Option<i64>,
    data: ProtonPassItemData,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonPassItemData {
    #[serde(default)]
    metadata: ProtonPassMetadata,
    #[serde(rename = "type", default)]
    item_type: String,
    #[serde(default)]
    content: Value,
    #[serde(default)]
    extra_fields: Vec<ProtonPassExtraField>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonPassMetadata {
    #[serde(default)]
    name: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    item_uuid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonPassExtraField {
    #[serde(default)]
    field_name: String,
    #[serde(rename = "type", default)]
    field_type: String,
    #[serde(default)]
    data: Value,
}

fn non_empty_str(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn get_non_empty_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn unix_or_fallback(ts: Option<i64>, fallback: OffsetDateTime) -> OffsetDateTime {
    ts.and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .unwrap_or(fallback)
}

fn is_zip_archive(data: &[u8]) -> bool {
    data.len() >= 4
        && matches!(
            &data[..4],
            [0x50, 0x4B, 0x03, 0x04] | [0x50, 0x4B, 0x05, 0x06] | [0x50, 0x4B, 0x07, 0x08]
        )
}

fn extract_json_from_zip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut archive = ZipArchive::new(Cursor::new(data))
        .map_err(|e| VaultError::Zip(format!("failed to open Proton Pass ZIP archive: {e}")))?;

    let mut target_name: Option<String> = None;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| VaultError::Zip(format!("failed to inspect ZIP entry: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| VaultError::Zip(format!("invalid ZIP entry name: {e}")))?;
        if name == "Proton Pass/data.json" {
            target_name = Some(name.into_owned());
            break;
        }
        if name == "data.json" || (target_name.is_none() && name.ends_with("/data.json")) {
            target_name = Some(name.into_owned());
        }
    }

    let entry_name = target_name.ok_or_else(|| {
        VaultError::Zip(
            "missing 'Proton Pass/data.json' or 'data.json' inside Proton Pass ZIP archive"
                .to_owned(),
        )
    })?;

    let mut file = archive
        .by_name(&entry_name)
        .map_err(|e| VaultError::Zip(format!("failed to open '{entry_name}': {e}")))?;

    if file.size() > MAX_EXPORT_DATA_BYTES {
        return Err(VaultError::Zip(
            "Proton Pass data.json exceeds maximum allowed size (64 MiB)".to_owned(),
        ));
    }

    let mut raw_json = Zeroizing::new(Vec::new());
    file.by_ref()
        .take(MAX_EXPORT_DATA_BYTES + 1)
        .read_to_end(&mut raw_json)
        .map_err(|e| VaultError::Zip(format!("failed to read '{entry_name}': {e}")))?;

    if (raw_json.len() as u64) > MAX_EXPORT_DATA_BYTES {
        return Err(VaultError::Zip(
            "Proton Pass data.json exceeded maximum allowed size while decompressing".to_owned(),
        ));
    }

    Ok(raw_json)
}

fn parse_expiration_date(raw: &str) -> (Option<u8>, Option<u16>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }

    // YYYY-MM or YYYY/MM
    if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once('/')) {
        let a = a.trim();
        let b = b.trim();
        if a.len() == 4
            && let (Ok(y), Ok(m)) = (a.parse::<u16>(), b.parse::<u8>())
            && (1..=12).contains(&m)
        {
            return (Some(m), Some(y));
        }
        if b.len() == 4
            && let (Ok(m), Ok(y)) = (a.parse::<u8>(), b.parse::<u16>())
            && (1..=12).contains(&m)
        {
            return (Some(m), Some(y));
        }
        if b.len() == 2
            && let (Ok(m), Ok(y)) = (a.parse::<u8>(), b.parse::<u16>())
            && (1..=12).contains(&m)
        {
            return (Some(m), Some(2000 + y));
        }
    }

    // Compact YYYYMM
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 6 {
        let y = digits[0..4].parse::<u16>().ok();
        let m = digits[4..6]
            .parse::<u8>()
            .ok()
            .filter(|v| (1..=12).contains(v));
        if y.is_some() && m.is_some() {
            return (m, y);
        }
    }

    (None, None)
}

fn parse_passkeys(content: &Value, fallback_created_at: OffsetDateTime) -> Vec<PasskeyCredential> {
    let Some(arr) = content.get("passkeys").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(credential_id) = get_non_empty_str(obj, &["credentialId", "credential_id"]) else {
            continue;
        };
        let Some(rp_id) = get_non_empty_str(obj, &["rpId", "rp_id", "domain"]) else {
            continue;
        };
        let user_handle =
            get_non_empty_str(obj, &["userHandle", "user_handle"]).unwrap_or_default();
        let user_name = get_non_empty_str(obj, &["userName", "user_name"]);
        let rp_name = get_non_empty_str(obj, &["rpName", "rp_name"]);
        let private_key_pkcs8 =
            get_non_empty_str(obj, &["privateKey", "private_key", "key"]).unwrap_or_default();
        let alg = match obj.get("algorithm").and_then(Value::as_str) {
            Some("EdDSA") | Some("Ed25519") | Some("-8") => PasskeyAlgorithm::EdDSA,
            _ => PasskeyAlgorithm::ES256,
        };
        let sign_count = obj
            .get("counter")
            .or_else(|| obj.get("signCount"))
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let created_at = unix_or_fallback(
            obj.get("createTime")
                .or_else(|| obj.get("createdAt"))
                .and_then(Value::as_i64),
            fallback_created_at,
        );

        out.push(PasskeyCredential {
            credential_id,
            rp_id,
            rp_name,
            user_handle,
            user_name,
            algorithm: alg,
            private_key_pkcs8,
            sign_count,
            created_at,
        });
    }
    out
}

fn format_timestamp_value(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(trimmed.to_owned());
    }
    if let Some(ts) = val.as_i64() {
        return OffsetDateTime::from_unix_timestamp(ts)
            .ok()
            .and_then(|dt| dt.format(&Rfc3339).ok())
            .or_else(|| Some(ts.to_string()));
    }
    None
}

fn map_extra_fields(
    fields: &[ProtonPassExtraField],
    item_title: &str,
    warnings: &mut Vec<String>,
) -> Vec<CustomField> {
    let mut out = Vec::new();
    for field in fields {
        let label = field.field_name.trim();
        if label.is_empty() {
            continue;
        }
        let data_obj = field.data.as_object();
        let (kind, value) = match field.field_type.as_str() {
            "text" => {
                let v = data_obj
                    .and_then(|o| o.get("content"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                (CustomFieldKind::Text, v)
            }
            "hidden" => {
                let v = data_obj
                    .and_then(|o| o.get("content"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                (CustomFieldKind::Hidden, v)
            }
            "totp" => {
                let v = data_obj
                    .and_then(|o| o.get("totpUri").or_else(|| o.get("content")))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                (CustomFieldKind::Totp, v)
            }
            "timestamp" => {
                let v = data_obj
                    .and_then(|o| o.get("timestamp").or_else(|| o.get("content")))
                    .and_then(format_timestamp_value);
                (CustomFieldKind::Text, v)
            }
            other => {
                warnings.push(format!(
                    "item '{item_title}': ignored unsupported Proton Pass extra field '{label}' of type '{other}'"
                ));
                continue;
            }
        };

        if let Some(value) = value {
            out.push(CustomField {
                id: Uuid::now_v7(),
                label: label.to_owned(),
                value,
                kind,
            });
        }
    }
    out
}

/// Imports vaults and items from a Proton Pass v1 export (raw `data.json` or `.zip` archive).
///
/// Behavior notes:
/// - Encrypted Proton Pass exports (`"encrypted": true`) are rejected with [`VaultError::ImportError`].
/// - Trashed items (`state == 2`) are skipped and recorded in `skipped` + `warnings`.
/// - Email alias items (`type == "alias"`) are intentionally out of scope and are skipped
///   with an explicit warning summary (`skipped += 1`, zero alias items emitted).
pub fn import_proton_pass(data: &[u8]) -> Result<ImportResult, VaultError> {
    let zip_buf;
    let raw_slice: &[u8] = if is_zip_archive(data) {
        zip_buf = extract_json_from_zip(data)?;
        &zip_buf
    } else {
        strip_utf8_bom(data)
    };

    let parsed: ProtonPassExport = serde_json::from_slice(strip_utf8_bom(raw_slice))
        .map_err(|e| VaultError::ImportError(format!("invalid Proton Pass export JSON: {e}")))?;

    if parsed.encrypted {
        return Err(VaultError::ImportError(
            "encrypted Proton Pass exports are not supported; export as unencrypted JSON/ZIP first"
                .to_owned(),
        ));
    }

    let now = OffsetDateTime::now_utc();
    let mut vaults = Vec::new();
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0usize;

    for (raw_vault_id, vault) in parsed.vaults {
        let vault_id = Uuid::parse_str(&raw_vault_id).unwrap_or_else(|_| Uuid::now_v7());
        let vault_name = if vault.name.trim().is_empty() {
            "Imported Proton Pass".to_owned()
        } else {
            vault.name.trim().to_owned()
        };

        vaults.push(VaultMetadata {
            schema_version: SCHEMA_VERSION_V1,
            id: vault_id,
            name: vault_name,
            icon: None,
            color: None,
            created_at: now,
            updated_at: now,
        });

        for pp_item in vault.items {
            let title = if pp_item.data.metadata.name.trim().is_empty() {
                "Untitled".to_owned()
            } else {
                pp_item.data.metadata.name.trim().to_owned()
            };

            // Proton Pass item state: 1 = active, 2 = trashed.
            if pp_item.state == Some(2) {
                warnings.push(format!("Skipped trashed Proton Pass item '{title}'"));
                skipped += 1;
                continue;
            }

            let created_at = unix_or_fallback(pp_item.create_time, now);
            let updated_at = unix_or_fallback(pp_item.modify_time, created_at);
            let notes = non_empty_str(pp_item.data.metadata.note.as_deref());
            let mut custom_fields =
                map_extra_fields(&pp_item.data.extra_fields, &title, &mut warnings);

            let kind = match pp_item.data.item_type.as_str() {
                "alias" => {
                    warnings.push(format!(
                        "Skipped Proton Pass email alias item '{title}' (email aliases are intentionally out of scope)"
                    ));
                    skipped += 1;
                    continue;
                }
                "login" => {
                    let obj = pp_item.data.content.as_object();
                    let email = obj.and_then(|o| get_non_empty_str(o, &["itemEmail", "email"]));
                    let username =
                        obj.and_then(|o| get_non_empty_str(o, &["itemUsername", "username"]));
                    let password = obj.and_then(|o| {
                        o.get("password")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    });

                    let mut urls: Vec<UrlEntry> = Vec::new();
                    if let Some(arr) = obj.and_then(|o| o.get("urls")).and_then(Value::as_array) {
                        for u in arr {
                            if let Some(raw_url) = u.as_str() {
                                let trimmed = raw_url.trim();
                                if !trimmed.is_empty() && !urls.iter().any(|e| e.uri == trimmed) {
                                    urls.push(UrlEntry {
                                        uri: trimmed.to_owned(),
                                        match_mode: UrlMatchMode::BaseDomain,
                                    });
                                }
                            }
                        }
                    }

                    let mut totp = None;
                    if let Some(totp_uri) = obj.and_then(|o| get_non_empty_str(o, &["totpUri"])) {
                        match parse_totp_input(&totp_uri) {
                            Ok(cfg) => totp = Some(cfg),
                            Err(e) => warnings.push(format!(
                                "item '{title}': ignored invalid Proton Pass TOTP URI: {e}"
                            )),
                        }
                    }

                    // Promote the first TOTP extra field if the primary totpUri is absent.
                    if totp.is_none()
                        && let Some(pos) = custom_fields
                            .iter()
                            .position(|cf| cf.kind == CustomFieldKind::Totp)
                    {
                        let cf = custom_fields.remove(pos);
                        match parse_totp_input(&cf.value) {
                            Ok(cfg) => totp = Some(cfg),
                            Err(e) => {
                                warnings.push(format!(
                                    "item '{title}': ignored invalid TOTP extra field '{}': {e}",
                                    cf.label
                                ));
                                custom_fields.insert(pos, cf);
                            }
                        }
                    }

                    let passkeys = parse_passkeys(&pp_item.data.content, created_at);

                    ItemKind::Login(LoginData {
                        username,
                        email,
                        password,
                        urls,
                        totp,
                        passkeys,
                    })
                }
                "note" => ItemKind::SecureNote(SecureNoteData {
                    body_markdown: notes.clone().unwrap_or_default(),
                }),
                "creditCard" => {
                    let obj = pp_item.data.content.as_object();
                    let (exp_month, exp_year) = obj
                        .and_then(|o| get_non_empty_str(o, &["expirationDate"]))
                        .map(|raw| parse_expiration_date(&raw))
                        .unwrap_or((None, None));
                    ItemKind::Card(CardData {
                        cardholder_name: obj
                            .and_then(|o| get_non_empty_str(o, &["cardholderName"])),
                        number: obj.and_then(|o| get_non_empty_str(o, &["number"])),
                        exp_month,
                        exp_year,
                        cvv: obj.and_then(|o| get_non_empty_str(o, &["verificationNumber", "cvv"])),
                        brand: obj.and_then(|o| get_non_empty_str(o, &["brand"])),
                        pin: obj.and_then(|o| get_non_empty_str(o, &["pin"])),
                    })
                }
                "identity" => {
                    let obj = pp_item.data.content.as_object();
                    let full_name = obj
                        .and_then(|o| get_non_empty_str(o, &["fullName"]))
                        .or_else(|| {
                            let obj = obj?;
                            let parts: Vec<String> = ["firstName", "middleName", "lastName"]
                                .iter()
                                .filter_map(|k| get_non_empty_str(obj, &[*k]))
                                .collect();
                            (!parts.is_empty()).then(|| parts.join(" "))
                        });
                    ItemKind::Identity(IdentityData {
                        full_name,
                        email: obj.and_then(|o| get_non_empty_str(o, &["email"])),
                        phone: obj.and_then(|o| get_non_empty_str(o, &["phoneNumber", "phone"])),
                        company: obj
                            .and_then(|o| get_non_empty_str(o, &["organization", "company"])),
                        birth_date: obj
                            .and_then(|o| get_non_empty_str(o, &["birthdate", "birthDate"])),
                        address_line1: obj
                            .and_then(|o| get_non_empty_str(o, &["streetAddress", "addressLine1"])),
                        address_line2: obj
                            .and_then(|o| get_non_empty_str(o, &["floor", "addressLine2"])),
                        city: obj.and_then(|o| get_non_empty_str(o, &["city"])),
                        state: obj
                            .and_then(|o| get_non_empty_str(o, &["stateOrProvince", "county"])),
                        postal_code: obj
                            .and_then(|o| get_non_empty_str(o, &["zipOrPostalCode", "postalCode"])),
                        country: obj
                            .and_then(|o| get_non_empty_str(o, &["countryOrRegion", "country"])),
                        passport_number: obj
                            .and_then(|o| get_non_empty_str(o, &["passportNumber"])),
                        license_number: obj.and_then(|o| get_non_empty_str(o, &["licenseNumber"])),
                    })
                }
                other => {
                    warnings.push(format!(
                        "Skipped unsupported Proton Pass item '{title}' of type '{other}'"
                    ));
                    skipped += 1;
                    continue;
                }
            };

            let id = pp_item
                .data
                .metadata
                .item_uuid
                .as_deref()
                .or(pp_item.item_id.as_deref())
                .and_then(|s| Uuid::parse_str(s).ok())
                .unwrap_or_else(Uuid::now_v7);

            items.push(Item {
                schema_version: SCHEMA_VERSION_V1,
                id,
                vault_id,
                title,
                favorite: pp_item.pinned,
                tags: Vec::new(),
                notes,
                custom_fields,
                kind,
                password_history: Vec::new(),
                attachments: Vec::new(),
                created_at,
                updated_at,
            });
        }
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
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::import_export::import_bytes;
    use crate::model::{ImportFormat, TotpAlgorithm};

    const SAMPLE_JSON: &str = r##"{
        "encrypted": false,
        "userId": "user-123",
        "version": 1,
        "vaults": {
            "01940000-0000-7000-8000-000000000010": {
                "name": "Personal",
                "items": [
                    {
                        "itemId": "01940000-0000-7000-8000-000000000011",
                        "state": 1,
                        "pinned": true,
                        "createTime": 1700000000,
                        "modifyTime": 1700001000,
                        "data": {
                            "metadata": { "name": "GitHub", "note": "Main dev account" },
                            "type": "login",
                            "content": {
                                "itemEmail": "alice@example.com",
                                "itemUsername": "octocat",
                                "password": "correct-horse-password",
                                "urls": ["https://github.com/login", "https://github.com/login", "https://gist.github.com"],
                                "totpUri": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30",
                                "passkeys": [
                                    {
                                        "credentialId": "cred-1",
                                        "rpId": "github.com",
                                        "rpName": "GitHub",
                                        "userHandle": "uh-1",
                                        "userName": "octocat",
                                        "key": "pkcs8-b64",
                                        "algorithm": "ES256",
                                        "counter": 3,
                                        "createTime": 1700000500
                                    }
                                ]
                            },
                            "extraFields": [
                                { "fieldName": "Tenant", "type": "text", "data": { "content": "acme" } },
                                { "fieldName": "Recovery PIN", "type": "hidden", "data": { "content": "8492" } },
                                { "fieldName": "Backup OTP", "type": "totp", "data": { "totpUri": "otpauth://totp/Backup?secret=GEZDGNBVGY3TQOJQ&digits=6&period=30" } },
                                { "fieldName": "Rotated", "type": "timestamp", "data": { "timestamp": 1700000000 } }
                            ]
                        }
                    },
                    {
                        "itemId": "alias-item-1",
                        "state": 1,
                        "pinned": false,
                        "data": {
                            "metadata": { "name": "newsletter.abc@passmail.net", "note": "alias" },
                            "type": "alias",
                            "content": {}
                        }
                    },
                    {
                        "itemId": "trashed-item-1",
                        "state": 2,
                        "pinned": false,
                        "data": {
                            "metadata": { "name": "Old Deleted Login", "note": "" },
                            "type": "login",
                            "content": { "itemUsername": "gone", "password": "old" }
                        }
                    },
                    {
                        "itemId": "note-1",
                        "state": 1,
                        "pinned": false,
                        "data": {
                            "metadata": { "name": "Wi-Fi Note", "note": "# Home Wi-Fi\npass: 1234" },
                            "type": "note",
                            "content": {}
                        }
                    },
                    {
                        "itemId": "card-1",
                        "state": 1,
                        "pinned": false,
                        "data": {
                            "metadata": { "name": "Corp Visa" },
                            "type": "creditCard",
                            "content": {
                                "cardholderName": "Alice Example",
                                "number": "4111111111111111",
                                "expirationDate": "2030-08",
                                "verificationNumber": "789",
                                "pin": "1234"
                            }
                        }
                    },
                    {
                        "itemId": "identity-1",
                        "state": 1,
                        "pinned": false,
                        "data": {
                            "metadata": { "name": "Alice ID" },
                            "type": "identity",
                            "content": {
                                "fullName": "Alice Example",
                                "email": "alice@example.com",
                                "phoneNumber": "+81-90-0000-0000",
                                "organization": "Example Inc",
                                "birthdate": "1990-01-15",
                                "streetAddress": "1-2-3 Shibuya",
                                "city": "Tokyo",
                                "stateOrProvince": "Tokyo",
                                "zipOrPostalCode": "150-0002",
                                "countryOrRegion": "JP",
                                "passportNumber": "TK123456",
                                "licenseNumber": "DL987654"
                            }
                        }
                    }
                ]
            }
        }
    }"##;

    fn build_zip(entry_name: &str, payload: &str) -> Vec<u8> {
        let buf = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(buf);
        zip.start_file(entry_name, SimpleFileOptions::default())
            .unwrap();
        zip.write_all(payload.as_bytes()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn imports_raw_json_and_skips_alias_and_trashed_items() {
        let result =
            import_bytes(ImportFormat::ProtonPassJson, SAMPLE_JSON.as_bytes(), None).unwrap();

        assert_eq!(result.vaults.len(), 1);
        assert_eq!(result.vaults[0].name, "Personal");
        assert_eq!(result.items.len(), 4);
        assert_eq!(result.skipped, 2);
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("email alias") && w.contains("newsletter.abc@passmail.net")),
            "expected alias skip warning, got: {:?}",
            result.warnings
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("trashed") && w.contains("Old Deleted Login")),
            "expected trashed skip warning, got: {:?}",
            result.warnings
        );
        assert!(
            result
                .items
                .iter()
                .all(|i| !i.title.contains("passmail.net")),
            "alias item must never be emitted"
        );

        let login = &result.items[0];
        assert!(login.favorite);
        assert_eq!(login.title, "GitHub");
        assert_eq!(login.custom_fields.len(), 4);
        assert_eq!(login.custom_fields[0].kind, CustomFieldKind::Text);
        assert_eq!(login.custom_fields[1].kind, CustomFieldKind::Hidden);
        assert_eq!(login.custom_fields[2].kind, CustomFieldKind::Totp);
        assert_eq!(login.custom_fields[3].value, "2023-11-14T22:13:20Z");
        match &login.kind {
            ItemKind::Login(data) => {
                assert_eq!(data.email.as_deref(), Some("alice@example.com"));
                assert_eq!(data.username.as_deref(), Some("octocat"));
                assert_eq!(data.password.as_deref(), Some("correct-horse-password"));
                assert_eq!(data.urls.len(), 2);
                assert_eq!(data.totp.as_ref().unwrap().algorithm, TotpAlgorithm::Sha1);
                assert_eq!(data.passkeys.len(), 1);
                assert_eq!(data.passkeys[0].rp_id, "github.com");
                assert_eq!(data.passkeys[0].sign_count, 3);
            }
            other => panic!("expected login, got {other:?}"),
        }

        match &result.items[1].kind {
            ItemKind::SecureNote(note) => {
                assert!(note.body_markdown.contains("Home Wi-Fi"));
            }
            other => panic!("expected secure note, got {other:?}"),
        }

        match &result.items[2].kind {
            ItemKind::Card(card) => {
                assert_eq!(card.cardholder_name.as_deref(), Some("Alice Example"));
                assert_eq!(card.exp_year, Some(2030));
                assert_eq!(card.exp_month, Some(8));
                assert_eq!(card.cvv.as_deref(), Some("789"));
                assert_eq!(card.pin.as_deref(), Some("1234"));
            }
            other => panic!("expected card, got {other:?}"),
        }

        match &result.items[3].kind {
            ItemKind::Identity(id) => {
                assert_eq!(id.full_name.as_deref(), Some("Alice Example"));
                assert_eq!(id.company.as_deref(), Some("Example Inc"));
                assert_eq!(id.postal_code.as_deref(), Some("150-0002"));
                assert_eq!(id.country.as_deref(), Some("JP"));
                assert_eq!(id.passport_number.as_deref(), Some("TK123456"));
            }
            other => panic!("expected identity, got {other:?}"),
        }
    }

    #[test]
    fn imports_zip_with_proton_pass_folder_and_root_data_json() {
        for path in ["Proton Pass/data.json", "data.json"] {
            let zip_bytes = build_zip(path, SAMPLE_JSON);
            let result = import_proton_pass(&zip_bytes).unwrap();
            assert_eq!(result.vaults.len(), 1);
            assert_eq!(result.items.len(), 4);
            assert_eq!(result.skipped, 2);
        }
    }

    #[test]
    fn rejects_encrypted_proton_pass_export() {
        let encrypted = r#"{ "encrypted": true, "payload": "YWJj" }"#;
        let err = import_proton_pass(encrypted.as_bytes()).unwrap_err();
        assert!(
            err.to_string().contains("encrypted"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn skips_alias_items_with_zero_emitted_items_when_vault_only_has_aliases() {
        let only_alias = r#"{
            "encrypted": false,
            "vaults": {
                "v1": {
                    "name": "Aliases",
                    "items": [
                        {
                            "itemId": "a1",
                            "state": 1,
                            "data": {
                                "metadata": { "name": "shop@simplelogin.com" },
                                "type": "alias",
                                "content": {}
                            }
                        }
                    ]
                }
            }
        }"#;
        let result = import_proton_pass(only_alias.as_bytes()).unwrap();
        assert!(result.items.is_empty());
        assert_eq!(result.skipped, 1);
        assert_eq!(result.warnings.len(), 1);
        assert!(result.warnings[0].contains("shop@simplelogin.com"));
        assert!(result.warnings[0].contains("out of scope"));
    }

    #[test]
    fn promotes_totp_extra_field_when_primary_totp_missing() {
        let json = r#"{
            "encrypted": false,
            "vaults": {
                "v1": {
                    "name": "Main",
                    "items": [{
                        "itemId": "l1",
                        "state": 1,
                        "data": {
                            "metadata": { "name": "Service" },
                            "type": "login",
                            "content": { "itemUsername": "bob", "password": "pw" },
                            "extraFields": [{
                                "fieldName": "OTP",
                                "type": "totp",
                                "data": { "totpUri": "JBSWY3DPEHPK3PXP" }
                            }]
                        }
                    }]
                }
            }
        }"#;
        let result = import_proton_pass(json.as_bytes()).unwrap();
        assert_eq!(result.items.len(), 1);
        assert!(result.items[0].custom_fields.is_empty());
        match &result.items[0].kind {
            ItemKind::Login(data) => {
                assert_eq!(data.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
            }
            other => panic!("expected login, got {other:?}"),
        }
    }
}
