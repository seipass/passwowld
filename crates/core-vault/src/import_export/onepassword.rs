use std::io::{Cursor, Read};

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::error::VaultError;
use crate::import_export::ImportResult;
use crate::model::{
    ApiCredentialData, CardData, CustomField, CustomFieldKind, IdentityData, Item, ItemKind,
    LoginData, PasskeyAlgorithm, PasskeyCredential, PasswordHistoryEntry, SCHEMA_VERSION_V1,
    SecureNoteData, SshKeyData, UrlEntry, UrlMatchMode, VaultMetadata,
};
use crate::totp::parse_totp_input;

const MAX_EXPORT_DATA_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct OnePasswordExport {
    #[serde(default)]
    accounts: Vec<OnePasswordAccount>,
}

#[derive(Debug, Deserialize)]
struct OnePasswordAccount {
    #[serde(default)]
    vaults: Vec<OnePasswordVault>,
}

#[derive(Debug, Deserialize)]
struct OnePasswordVault {
    attrs: OnePasswordVaultAttrs,
    #[serde(default)]
    items: Vec<OnePasswordItem>,
}

#[derive(Debug, Deserialize)]
struct OnePasswordVaultAttrs {
    #[serde(default)]
    uuid: Option<String>,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordItem {
    #[serde(default)]
    category_uuid: String,
    #[serde(default)]
    fave: i64,
    #[serde(default)]
    created_at: Option<i64>,
    #[serde(default)]
    updated_at: Option<i64>,
    #[serde(default)]
    overview: OnePasswordOverview,
    #[serde(default)]
    details: OnePasswordDetails,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordOverview {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    urls: Vec<OnePasswordUrl>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OnePasswordUrl {
    url: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordDetails {
    #[serde(default)]
    notes_plain: Option<String>,
    #[serde(default)]
    login_fields: Vec<OnePasswordLoginField>,
    #[serde(default)]
    sections: Vec<OnePasswordSection>,
    #[serde(default)]
    password_history: Vec<OnePasswordPasswordHistory>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OnePasswordLoginField {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    designation: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OnePasswordSection {
    #[serde(default)]
    fields: Vec<OnePasswordSectionField>,
}

#[derive(Debug, Deserialize)]
struct OnePasswordSectionField {
    #[serde(default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    value: Value,
}

#[derive(Debug, Deserialize)]
struct OnePasswordPasswordHistory {
    value: String,
    #[serde(default)]
    time: Option<i64>,
}

fn unix_or_now(ts: Option<i64>, fallback: OffsetDateTime) -> OffsetDateTime {
    ts.and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .unwrap_or(fallback)
}

fn value_as_non_empty_str(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
    if let Some(obj) = val.as_object() {
        for key in [
            "string",
            "concealed",
            "totp",
            "url",
            "email",
            "phone",
            "creditCardNumber",
            "creditCardType",
            "menu",
            "reference",
            "date",
            "monthYear",
        ] {
            if let Some(v) = obj.get(key) {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                } else if let Some(n) = v.as_i64() {
                    return Some(n.to_string());
                }
            }
        }
    }
    None
}

fn parse_expiry_month_year(raw: &str) -> (Option<u8>, Option<u16>) {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 6 {
        let year = digits[0..4].parse::<u16>().ok();
        let month = digits[4..6]
            .parse::<u8>()
            .ok()
            .filter(|m| (1..=12).contains(m));
        return (month, year);
    }
    (None, None)
}

fn parse_passkey_value(val: &Value, created_at: OffsetDateTime) -> Option<PasskeyCredential> {
    let pk = val.get("passkey")?;
    let credential_id = pk.get("credentialId")?.as_str()?.to_owned();
    let rp_id = pk
        .get("relyingPartyId")
        .or_else(|| pk.get("rpId"))?
        .as_str()?
        .to_owned();
    let user_handle = pk
        .get("userHandle")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let user_name = pk
        .get("userName")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let rp_name = pk.get("rpName").and_then(Value::as_str).map(str::to_owned);
    let private_key_pkcs8 = pk
        .get("privateKey")
        .or_else(|| pk.get("key"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let alg = match pk.get("algorithm").and_then(Value::as_str) {
        Some("EdDSA") | Some("Ed25519") => PasskeyAlgorithm::EdDSA,
        _ => PasskeyAlgorithm::ES256,
    };

    Some(PasskeyCredential {
        credential_id,
        rp_id,
        rp_name,
        user_handle,
        user_name,
        algorithm: alg,
        private_key_pkcs8,
        sign_count: 0,
        created_at,
    })
}

fn build_custom_field(field: &OnePasswordSectionField) -> Option<CustomField> {
    let label = if !field.title.trim().is_empty() {
        field.title.trim().to_owned()
    } else if !field.id.trim().is_empty() {
        field.id.trim().to_owned()
    } else {
        return None;
    };

    let obj = field.value.as_object();
    let (kind, value) = if let Some(v) = obj.and_then(|o| o.get("totp")).and_then(Value::as_str) {
        (CustomFieldKind::Totp, v.to_owned())
    } else if let Some(v) = obj.and_then(|o| o.get("concealed")).and_then(Value::as_str) {
        (CustomFieldKind::Hidden, v.to_owned())
    } else if let Some(v) = obj.and_then(|o| o.get("url")).and_then(Value::as_str) {
        (CustomFieldKind::Url, v.to_owned())
    } else {
        (CustomFieldKind::Text, value_as_non_empty_str(&field.value)?)
    };

    if value.trim().is_empty() {
        return None;
    }

    Some(CustomField {
        id: Uuid::now_v7(),
        label,
        value,
        kind,
    })
}

/// Imports vaults and items from a 1Password `.1pux` ZIP archive.
pub fn import_onepassword_1pux(data: &[u8]) -> Result<ImportResult, VaultError> {
    let mut archive = ZipArchive::new(Cursor::new(data))
        .map_err(|e| VaultError::Zip(format!("failed to open .1pux archive: {e}")))?;

    let mut export_file = archive
        .by_name("export.data")
        .map_err(|e| VaultError::Zip(format!("missing 'export.data' inside .1pux: {e}")))?;

    if export_file.size() > MAX_EXPORT_DATA_BYTES {
        return Err(VaultError::Zip(
            "export.data exceeds maximum allowed size (64 MiB)".to_owned(),
        ));
    }

    let mut raw_json = Zeroizing::new(Vec::new());
    export_file
        .by_ref()
        .take(MAX_EXPORT_DATA_BYTES + 1)
        .read_to_end(&mut raw_json)
        .map_err(|e| VaultError::Zip(format!("failed to read export.data: {e}")))?;

    if (raw_json.len() as u64) > MAX_EXPORT_DATA_BYTES {
        return Err(VaultError::Zip(
            "export.data exceeded maximum allowed size while decompressing".to_owned(),
        ));
    }

    let parsed: OnePasswordExport = serde_json::from_slice(&raw_json)
        .map_err(|e| VaultError::ImportError(format!("invalid 1Password export.data JSON: {e}")))?;
    drop(raw_json);

    let now = OffsetDateTime::now_utc();
    let mut vaults = Vec::new();
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0usize;

    for account in parsed.accounts {
        for v in account.vaults {
            let vault_id = v
                .attrs
                .uuid
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok())
                .unwrap_or_else(Uuid::now_v7);

            vaults.push(VaultMetadata {
                schema_version: SCHEMA_VERSION_V1,
                id: vault_id,
                name: if v.attrs.name.trim().is_empty() {
                    "Imported 1Password".to_owned()
                } else {
                    v.attrs.name.trim().to_owned()
                },
                icon: None,
                color: None,
                created_at: now,
                updated_at: now,
            });

            for op_item in v.items {
                let title = if op_item.overview.title.trim().is_empty() {
                    "Untitled".to_owned()
                } else {
                    op_item.overview.title.trim().to_owned()
                };
                let created_at = unix_or_now(op_item.created_at, now);
                let updated_at = unix_or_now(op_item.updated_at, created_at);
                let notes = op_item
                    .details
                    .notes_plain
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);

                let password_history = op_item
                    .details
                    .password_history
                    .into_iter()
                    .map(|h| PasswordHistoryEntry {
                        password: h.value,
                        changed_at: unix_or_now(h.time, created_at),
                    })
                    .collect();

                let mut custom_fields = Vec::new();
                let mut totp = None;
                let mut passkeys = Vec::new();

                let all_fields: Vec<&OnePasswordSectionField> = op_item
                    .details
                    .sections
                    .iter()
                    .flat_map(|s| s.fields.iter())
                    .collect();

                let kind = match op_item.category_uuid.as_str() {
                    // Login / Password
                    "001" | "005" => {
                        let mut username = None;
                        let mut password = op_item.details.password.filter(|s| !s.is_empty());
                        for lf in &op_item.details.login_fields {
                            let val = lf.value.as_deref().map(str::trim).filter(|s| !s.is_empty());
                            match lf.designation.as_deref() {
                                Some("username") => username = val.map(str::to_owned),
                                Some("password") => password = val.map(str::to_owned),
                                _ => {}
                            }
                        }

                        let mut urls: Vec<UrlEntry> = Vec::new();
                        if let Some(u) = op_item
                            .overview
                            .url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            urls.push(UrlEntry {
                                uri: u.to_owned(),
                                match_mode: UrlMatchMode::BaseDomain,
                            });
                        }
                        for extra in &op_item.overview.urls {
                            let trimmed = extra.url.trim();
                            if !trimmed.is_empty() && !urls.iter().any(|e| e.uri == trimmed) {
                                urls.push(UrlEntry {
                                    uri: trimmed.to_owned(),
                                    match_mode: UrlMatchMode::BaseDomain,
                                });
                            }
                        }

                        for field in all_fields {
                            if let Some(otp_str) = field
                                .value
                                .as_object()
                                .and_then(|o| o.get("totp"))
                                .and_then(Value::as_str)
                                && totp.is_none()
                            {
                                match parse_totp_input(otp_str) {
                                    Ok(cfg) => totp = Some(cfg),
                                    Err(e) => warnings.push(format!(
                                        "item '{title}': ignored invalid TOTP field: {e}"
                                    )),
                                }
                                continue;
                            }
                            if let Some(pk) = parse_passkey_value(&field.value, created_at) {
                                passkeys.push(pk);
                                continue;
                            }
                            if let Some(cf) = build_custom_field(field) {
                                custom_fields.push(cf);
                            }
                        }

                        ItemKind::Login(LoginData {
                            username,
                            email: None,
                            password,
                            urls,
                            totp,
                            passkeys,
                        })
                    }
                    // Credit Card
                    "002" => {
                        let mut card = CardData {
                            cardholder_name: None,
                            number: None,
                            exp_month: None,
                            exp_year: None,
                            cvv: None,
                            brand: None,
                            pin: None,
                        };
                        for field in all_fields {
                            let val = value_as_non_empty_str(&field.value);
                            match field.id.as_str() {
                                "cardholder" => card.cardholder_name = val,
                                "ccnum" => card.number = val,
                                "cvv" => card.cvv = val,
                                "type" => card.brand = val,
                                "pin" => card.pin = val,
                                "expiry" => {
                                    if let Some(s) = val {
                                        let (m, y) = parse_expiry_month_year(&s);
                                        card.exp_month = m;
                                        card.exp_year = y;
                                    }
                                }
                                _ => {
                                    if let Some(cf) = build_custom_field(field) {
                                        custom_fields.push(cf);
                                    }
                                }
                            }
                        }
                        ItemKind::Card(card)
                    }
                    // Secure Note
                    "003" => {
                        for field in all_fields {
                            if let Some(cf) = build_custom_field(field) {
                                custom_fields.push(cf);
                            }
                        }
                        ItemKind::SecureNote(SecureNoteData {
                            body_markdown: notes.clone().unwrap_or_default(),
                        })
                    }
                    // Identity
                    "004" => {
                        let mut identity = IdentityData {
                            full_name: None,
                            email: None,
                            phone: None,
                            company: None,
                            birth_date: None,
                            address_line1: None,
                            address_line2: None,
                            city: None,
                            state: None,
                            postal_code: None,
                            country: None,
                            passport_number: None,
                            license_number: None,
                        };
                        let mut first_name: Option<String> = None;
                        let mut last_name: Option<String> = None;
                        for field in all_fields {
                            if let Some(addr) = field
                                .value
                                .as_object()
                                .and_then(|o| o.get("address"))
                                .and_then(Value::as_object)
                            {
                                identity.address_line1 = addr
                                    .get("street")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                identity.city =
                                    addr.get("city").and_then(Value::as_str).map(str::to_owned);
                                identity.state =
                                    addr.get("state").and_then(Value::as_str).map(str::to_owned);
                                identity.postal_code =
                                    addr.get("zip").and_then(Value::as_str).map(str::to_owned);
                                identity.country = addr
                                    .get("country")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                continue;
                            }
                            let val = value_as_non_empty_str(&field.value);
                            match field.id.as_str() {
                                "firstname" => first_name = val,
                                "lastname" => last_name = val,
                                "email" => identity.email = val,
                                "defphone" | "cellphone" | "homephone" => {
                                    if identity.phone.is_none() {
                                        identity.phone = val;
                                    }
                                }
                                "company" => identity.company = val,
                                "birthdate" => identity.birth_date = val,
                                "passport" => identity.passport_number = val,
                                "license" => identity.license_number = val,
                                _ => {
                                    if let Some(cf) = build_custom_field(field) {
                                        custom_fields.push(cf);
                                    }
                                }
                            }
                        }
                        let combined_name = [first_name, last_name]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join(" ");
                        if !combined_name.is_empty() {
                            identity.full_name = Some(combined_name);
                        }
                        ItemKind::Identity(identity)
                    }
                    // API Credential
                    "112" => {
                        let mut service = None;
                        let mut key = String::new();
                        let mut secret = None;
                        let mut endpoint = None;
                        for field in all_fields {
                            let val = value_as_non_empty_str(&field.value);
                            match field.id.as_str() {
                                "username" | "key" => {
                                    if let Some(s) = val {
                                        key = s;
                                    }
                                }
                                "credential" | "secret" => secret = val,
                                "hostname" | "endpoint" => endpoint = val,
                                "type" | "service" => service = val,
                                _ => {
                                    if let Some(cf) = build_custom_field(field) {
                                        custom_fields.push(cf);
                                    }
                                }
                            }
                        }
                        ItemKind::ApiCredential(ApiCredentialData {
                            service,
                            key,
                            secret,
                            endpoint,
                        })
                    }
                    // SSH Key
                    "114" => {
                        let mut private_key_pem = String::new();
                        let mut public_key = String::new();
                        let mut fingerprint = None;
                        let mut passphrase = None;
                        for field in all_fields {
                            if let Some(ssh_obj) = field
                                .value
                                .as_object()
                                .and_then(|o| o.get("sshKey"))
                                .and_then(Value::as_object)
                            {
                                if let Some(pk) = ssh_obj.get("privateKey").and_then(Value::as_str)
                                {
                                    private_key_pem = pk.to_owned();
                                }
                                if let Some(meta) =
                                    ssh_obj.get("metadata").and_then(Value::as_object)
                                {
                                    if let Some(pubk) =
                                        meta.get("publicKey").and_then(Value::as_str)
                                    {
                                        public_key = pubk.to_owned();
                                    }
                                    if let Some(fp) =
                                        meta.get("fingerprint").and_then(Value::as_str)
                                    {
                                        fingerprint = Some(fp.to_owned());
                                    }
                                }
                                continue;
                            }
                            let val = value_as_non_empty_str(&field.value);
                            match field.id.as_str() {
                                "private_key" => {
                                    if let Some(s) = val {
                                        private_key_pem = s;
                                    }
                                }
                                "public_key" => {
                                    if let Some(s) = val {
                                        public_key = s;
                                    }
                                }
                                "fingerprint" => fingerprint = val,
                                "passphrase" => passphrase = val,
                                _ => {
                                    if let Some(cf) = build_custom_field(field) {
                                        custom_fields.push(cf);
                                    }
                                }
                            }
                        }
                        ItemKind::SshKey(SshKeyData {
                            private_key_pem,
                            public_key,
                            fingerprint,
                            passphrase,
                        })
                    }
                    other => {
                        warnings.push(format!(
                            "item '{title}': skipped unsupported 1Password category '{other}'"
                        ));
                        skipped += 1;
                        continue;
                    }
                };

                items.push(Item {
                    schema_version: SCHEMA_VERSION_V1,
                    id: Uuid::now_v7(),
                    vault_id,
                    title,
                    favorite: op_item.fave == 1,
                    tags: op_item.overview.tags,
                    notes,
                    custom_fields,
                    kind,
                    password_history,
                    attachments: vec![],
                    created_at,
                    updated_at,
                });
            }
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
    use crate::model::TotpAlgorithm;

    fn build_1pux(json_payload: &str) -> Vec<u8> {
        let buf = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(buf);
        zip.start_file("export.data", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(json_payload.as_bytes()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn imports_1pux_fixture_across_categories() {
        let fixture = r##"{
            "accounts": [{
                "vaults": [{
                    "attrs": { "uuid": "01940000-0000-7000-8000-000000000001", "name": "Work" },
                    "items": [
                        {
                            "categoryUuid": "001",
                            "fave": 1,
                            "createdAt": 1700000000,
                            "updatedAt": 1700001000,
                            "overview": {
                                "title": "GitLab",
                                "url": "https://gitlab.example.com",
                                "tags": ["dev"]
                            },
                            "details": {
                                "notesPlain": "Corp git",
                                "loginFields": [
                                    { "value": "alice", "designation": "username" },
                                    { "value": "secret-pw", "designation": "password" }
                                ],
                                "sections": [{
                                    "fields": [
                                        { "id": "otp", "title": "OTP", "value": { "totp": "otpauth://totp/GitLab:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30" } },
                                        { "id": "pk", "title": "Passkey", "value": { "passkey": { "credentialId": "cid", "relyingPartyId": "gitlab.example.com", "userHandle": "uh", "userName": "alice", "privateKey": "pk8", "algorithm": "ES256" } } },
                                        { "id": "pin", "title": "Support PIN", "value": { "concealed": "4321" } }
                                    ]
                                }]
                            }
                        },
                        {
                            "categoryUuid": "002",
                            "overview": { "title": "Visa" },
                            "details": {
                                "sections": [{
                                    "fields": [
                                        { "id": "cardholder", "title": "Name", "value": { "string": "Alice" } },
                                        { "id": "ccnum", "title": "Number", "value": { "creditCardNumber": "4111111111111111" } },
                                        { "id": "expiry", "title": "Expiry", "value": { "monthYear": 203005 } },
                                        { "id": "cvv", "title": "CVV", "value": { "concealed": "999" } }
                                    ]
                                }]
                            }
                        },
                        {
                            "categoryUuid": "003",
                            "overview": { "title": "Note" },
                            "details": { "notesPlain": "# Hello" }
                        },
                        {
                            "categoryUuid": "114",
                            "overview": { "title": "Deploy SSH" },
                            "details": {
                                "sections": [{
                                    "fields": [{
                                        "id": "ssh",
                                        "title": "SSH Key",
                                        "value": {
                                            "sshKey": {
                                                "privateKey": "PEMDATA",
                                                "metadata": {
                                                    "publicKey": "ssh-ed25519 AAAA",
                                                    "fingerprint": "SHA256:abc"
                                                }
                                            }
                                        }
                                    }]
                                }]
                            }
                        },
                        {
                            "categoryUuid": "999",
                            "overview": { "title": "Unknown" },
                            "details": {}
                        }
                    ]
                }]
            }]
        }"##;

        let zip_bytes = build_1pux(fixture);
        let result = import_onepassword_1pux(&zip_bytes).unwrap();
        assert_eq!(result.vaults.len(), 1);
        assert_eq!(result.vaults[0].name, "Work");
        assert_eq!(result.items.len(), 4);
        assert_eq!(result.skipped, 1);
        assert_eq!(result.warnings.len(), 1);

        match &result.items[0].kind {
            ItemKind::Login(login) => {
                assert_eq!(login.username.as_deref(), Some("alice"));
                assert_eq!(login.password.as_deref(), Some("secret-pw"));
                assert_eq!(login.totp.as_ref().unwrap().algorithm, TotpAlgorithm::Sha1);
                assert_eq!(login.passkeys.len(), 1);
                assert_eq!(login.passkeys[0].rp_id, "gitlab.example.com");
            }
            _ => panic!("expected login"),
        }
        assert!(result.items[0].favorite);
        assert_eq!(result.items[0].custom_fields.len(), 1);
        assert_eq!(
            result.items[0].custom_fields[0].kind,
            CustomFieldKind::Hidden
        );

        match &result.items[1].kind {
            ItemKind::Card(card) => {
                assert_eq!(card.exp_year, Some(2030));
                assert_eq!(card.exp_month, Some(5));
                assert_eq!(card.cvv.as_deref(), Some("999"));
            }
            _ => panic!("expected card"),
        }
        match &result.items[3].kind {
            ItemKind::SshKey(ssh) => {
                assert_eq!(ssh.private_key_pem, "PEMDATA");
                assert_eq!(ssh.fingerprint.as_deref(), Some("SHA256:abc"));
            }
            _ => panic!("expected ssh key"),
        }
    }
}
