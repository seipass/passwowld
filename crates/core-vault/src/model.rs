use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SCHEMA_VERSION_V1: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMetadata {
    pub schema_version: u32,
    pub id: Uuid,
    pub name: String,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub schema_version: u32,
    pub id: Uuid,
    pub vault_id: Uuid,
    pub title: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub notes: Option<String>,
    pub custom_fields: Vec<CustomField>,
    pub kind: ItemKind,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemKind {
    Login(LoginData),
    SecureNote(SecureNoteData),
    Card(CardData),
    Identity(IdentityData),
    SshKey(SshKeyData),
    ApiCredential(ApiCredentialData),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginData {
    pub username: Option<String>,
    pub email: Option<String>,
    pub password: Option<String>,
    pub urls: Vec<UrlEntry>,
    pub totp: Option<TotpConfig>,
    pub passkeys: Vec<PasskeyCredential>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlEntry {
    pub uri: String,
    pub match_mode: UrlMatchMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlMatchMode {
    BaseDomain,
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    pub secret: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: String,
    pub user_name: Option<String>,
    pub private_key_pkcs8: String,
    pub sign_count: u32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureNoteData {
    pub body_markdown: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardData {
    pub cardholder_name: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<u8>,
    pub exp_year: Option<u16>,
    pub cvv: Option<String>,
    pub brand: Option<String>,
    pub pin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityData {
    pub full_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub address_line1: Option<String>,
    pub address_line2: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyData {
    pub private_key_pem: String,
    pub public_key: String,
    pub fingerprint: Option<String>,
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiCredentialData {
    pub service: Option<String>,
    pub key: String,
    pub secret: Option<String>,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    pub id: Uuid,
    pub label: String,
    pub value: String,
    pub kind: CustomFieldKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKind {
    Text,
    Hidden,
    Url,
    Totp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    PasswowldJson,
    OnePassword1pux,
    BitwardenJson,
    ProtonPassJson,
    KeePassKdbx,
    BrowserCsv,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn login_item_serializes_and_roundtrips() {
        let now = Utc::now();
        let item = Item {
            schema_version: SCHEMA_VERSION_V1,
            id: Uuid::now_v7(),
            vault_id: Uuid::now_v7(),
            title: "Example Login".to_owned(),
            favorite: true,
            tags: vec!["personal".to_owned()],
            notes: None,
            custom_fields: vec![],
            kind: ItemKind::Login(LoginData {
                username: Some("alice".to_owned()),
                email: Some("alice@example.com".to_owned()),
                password: Some("s3cr3t!".to_owned()),
                urls: vec![UrlEntry {
                    uri: "example.com".to_owned(),
                    match_mode: UrlMatchMode::BaseDomain,
                }],
                totp: None,
                passkeys: vec![],
            }),
            password_history: vec![],
            created_at: now,
            updated_at: now,
        };

        let json = serde_json::to_string(&item).unwrap();
        let decoded: Item = serde_json::from_str(&json).unwrap();
        assert_eq!(item, decoded);
    }
}
