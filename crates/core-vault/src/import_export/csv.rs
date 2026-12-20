use std::io::Cursor;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::VaultError;
use crate::import_export::ImportResult;
use crate::import_export::pwld::strip_utf8_bom;
use crate::model::{
    Item, ItemKind, LoginData, SCHEMA_VERSION_V1, UrlEntry, UrlMatchMode, VaultMetadata,
};
use crate::totp::parse_totp_input;

#[derive(Debug, Clone, Copy)]
enum CsvFlavor {
    ChromeOrEdge,
    Firefox,
    Safari,
}

fn detect_flavor(headers: &csv::StringRecord) -> Result<(CsvFlavor, ColumnMap), VaultError> {
    let lower: Vec<String> = headers
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let find = |names: &[&str]| lower.iter().position(|h| names.contains(&h.as_str()));

    if lower.iter().any(|h| h == "formactionorigin") || lower.iter().any(|h| h == "httprealm") {
        let map = ColumnMap {
            title: None,
            url: find(&["url"]),
            username: find(&["username"]),
            password: find(&["password"]),
            note: None,
            otpauth: None,
        };
        return Ok((CsvFlavor::Firefox, map));
    }

    if lower.iter().any(|h| h == "otpauth") {
        let map = ColumnMap {
            title: find(&["title", "name"]),
            url: find(&["url"]),
            username: find(&["username"]),
            password: find(&["password"]),
            note: find(&["notes", "note"]),
            otpauth: find(&["otpauth"]),
        };
        return Ok((CsvFlavor::Safari, map));
    }

    let url = find(&["url"]);
    let username = find(&["username"]);
    let password = find(&["password"]);
    if url.is_none() && username.is_none() && password.is_none() {
        return Err(VaultError::Csv(
            "unrecognized CSV header format (expected Chrome/Edge, Firefox, or Safari columns)"
                .to_owned(),
        ));
    }

    let map = ColumnMap {
        title: find(&["name", "title"]),
        url,
        username,
        password,
        note: find(&["note", "notes"]),
        otpauth: None,
    };
    Ok((CsvFlavor::ChromeOrEdge, map))
}

#[derive(Debug, Clone, Copy)]
struct ColumnMap {
    title: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    note: Option<usize>,
    otpauth: Option<usize>,
}

fn non_empty_field(record: &csv::StringRecord, idx: Option<usize>) -> Option<String> {
    let raw = record.get(idx?)?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn derive_title_from_url(url_str: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url_str)
        && let Some(host) = parsed.host_str()
    {
        return host.to_owned();
    }
    url_str.to_owned()
}

/// Imports logins from Chrome/Edge, Firefox, or Safari CSV exports.
pub fn import_browser_csv(data: &[u8]) -> Result<ImportResult, VaultError> {
    let content = strip_utf8_bom(data);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(Cursor::new(content));

    let headers = reader
        .headers()
        .map_err(|e| VaultError::Csv(format!("failed to read CSV headers: {e}")))?
        .clone();
    let (flavor, cols) = detect_flavor(&headers)?;

    let now = OffsetDateTime::now_utc();
    let vault_id = Uuid::now_v7();
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0usize;

    for (row_idx, result) in reader.records().enumerate() {
        let record = match result {
            Ok(r) => r,
            Err(e) => {
                warnings.push(format!(
                    "row {}: failed to parse CSV record: {e}",
                    row_idx + 2
                ));
                skipped += 1;
                continue;
            }
        };

        let url = non_empty_field(&record, cols.url);
        let username = non_empty_field(&record, cols.username);
        let password = non_empty_field(&record, cols.password);
        let notes = non_empty_field(&record, cols.note);

        // Skip internal Firefox sync entries.
        if matches!(flavor, CsvFlavor::Firefox)
            && url
                .as_deref()
                .is_some_and(|u| u.starts_with("chrome://FirefoxAccounts"))
        {
            skipped += 1;
            continue;
        }

        let raw_title = non_empty_field(&record, cols.title);
        let title = raw_title
            .or_else(|| url.as_deref().map(derive_title_from_url))
            .or_else(|| username.clone())
            .unwrap_or_else(|| "Imported Login".to_owned());

        let totp = if let Some(otp_raw) = non_empty_field(&record, cols.otpauth) {
            match parse_totp_input(&otp_raw) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    warnings.push(format!(
                        "row {} ('{title}'): ignored invalid OTPAuth value: {e}",
                        row_idx + 2
                    ));
                    None
                }
            }
        } else {
            None
        };

        let urls = url
            .into_iter()
            .map(|uri| UrlEntry {
                uri,
                match_mode: UrlMatchMode::BaseDomain,
            })
            .collect();

        items.push(Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id,
            title,
            favorite: false,
            tags: vec![],
            notes,
            custom_fields: vec![],
            kind: ItemKind::Login(LoginData {
                username,
                email: None,
                password,
                urls,
                totp,
                passkeys: vec![],
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        });
    }

    let vaults = if items.is_empty() {
        vec![]
    } else {
        vec![VaultMetadata {
            schema_version: SCHEMA_VERSION_V1,
            id: vault_id,
            name: "Imported".to_owned(),
            icon: None,
            color: None,
            created_at: now,
            updated_at: now,
        }]
    };

    Ok(ImportResult {
        vaults,
        items,
        warnings,
        skipped,
    })
}

/// Exports login items to Chrome/Edge-compatible CSV (`name,url,username,password,note`).
/// Non-login items are skipped.
pub fn export_browser_csv(items: &[Item]) -> Result<Vec<u8>, VaultError> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer
        .write_record(["name", "url", "username", "password", "note"])
        .map_err(|e| VaultError::Csv(format!("failed to write CSV header: {e}")))?;

    for item in items {
        let ItemKind::Login(login) = &item.kind else {
            continue;
        };
        let url = login
            .urls
            .first()
            .map(|u| u.uri.as_str())
            .unwrap_or_default();
        let username = login
            .username
            .as_deref()
            .or(login.email.as_deref())
            .unwrap_or_default();
        let password = login.password.as_deref().unwrap_or_default();
        let note = item.notes.as_deref().unwrap_or_default();

        writer
            .write_record([item.title.as_str(), url, username, password, note])
            .map_err(|e| VaultError::Csv(format!("failed to write CSV record: {e}")))?;
    }

    writer
        .into_inner()
        .map_err(|e| VaultError::Csv(format!("failed to finalize CSV output: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::model::{SecureNoteData, TotpAlgorithm};

    #[test]
    fn chrome_csv_import_and_export_roundtrip() {
        let input = "\u{feff}name,url,username,password,note\n\
GitHub,https://github.com/login,octocat,\"p@ss,word\",\"line1\nline2\"\n";
        let imported = import_browser_csv(input.as_bytes()).unwrap();
        assert_eq!(imported.vaults.len(), 1);
        assert_eq!(imported.items.len(), 1);

        let exported = export_browser_csv(&imported.items).unwrap();
        let reimported = import_browser_csv(&exported).unwrap();
        assert_eq!(reimported.items.len(), 1);
        assert_eq!(reimported.items[0].title, "GitHub");
        assert_eq!(reimported.items[0].notes.as_deref(), Some("line1\nline2"));
        match &reimported.items[0].kind {
            ItemKind::Login(l) => {
                assert_eq!(l.username.as_deref(), Some("octocat"));
                assert_eq!(l.password.as_deref(), Some("p@ss,word"));
                assert_eq!(l.urls[0].uri, "https://github.com/login");
            }
            _ => panic!("expected login"),
        }
    }

    #[test]
    fn firefox_csv_import_skips_sync_entry() {
        let input = "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n\
chrome://FirefoxAccounts,fxuser,fxpass,,,{1},0,0,0\n\
https://example.org/signin,alice,secret123,,https://example.org,{2},0,0,0\n";
        let imported = import_browser_csv(input.as_bytes()).unwrap();
        assert_eq!(imported.skipped, 1);
        assert_eq!(imported.items.len(), 1);
        assert_eq!(imported.items[0].title, "example.org");
    }

    #[test]
    fn safari_csv_import_parses_otpauth() {
        let input = "Title,URL,Username,Password,Notes,OTPAuth\n\
Example,https://example.com,bob,pw123,hi,\"otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=30\"\n";
        let imported = import_browser_csv(input.as_bytes()).unwrap();
        assert_eq!(imported.items.len(), 1);
        match &imported.items[0].kind {
            ItemKind::Login(l) => {
                let totp = l.totp.as_ref().unwrap();
                assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
                assert_eq!(totp.algorithm, TotpAlgorithm::Sha256);
                assert_eq!(totp.digits, 8);
            }
            _ => panic!("expected login"),
        }
    }

    #[test]
    fn export_skips_non_login_items() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let note = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: Uuid::now_v7(),
            title: "Secret Note".to_owned(),
            favorite: false,
            tags: vec![],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::SecureNote(SecureNoteData {
                body_markdown: "body".to_owned(),
            }),
            password_history: vec![],
            attachments: vec![],
            created_at: now,
            updated_at: now,
        };
        let exported = export_browser_csv(&[note]).unwrap();
        assert_eq!(
            String::from_utf8(exported).unwrap(),
            "name,url,username,password,note\n"
        );
    }
}
