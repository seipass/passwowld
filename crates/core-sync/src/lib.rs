//! Passwowld custom sync protocol DTOs and client sync state machine.
//!
//! Strictly implements `SPEC/SYNC_PROTOCOL.md` (v1): OPAQUE auth rounds,
//! token refresh/logout, encrypted Vault/Item CRUD with optimistic locking,
//! `global_sync_seq` delta sync, and SSE `sync_available` notifications.
//!
//! Layout:
//! - [`dto`] — every wire type, plus [`error_codes`].
//! - [`state`] — the client-side [`SyncState`] replica/cursor machine.
//!
//! All public types are re-exported at the crate root; the module paths
//! remain available for callers that prefer them.

pub mod dto;
pub mod state;

pub use dto::{
    AccountPublicKeyResponse, AddVaultMemberRequest, ApiErrorResponse, Argon2ParamsDto,
    AttachmentDownloadResponse, AttachmentListResponse, AttachmentMetadataResponse,
    AttachmentUploadRequest, AuthenticatedLoginResponse, ConflictResponse, DevicePairClaimRequest,
    DevicePairClaimResponse, DevicePairCreateRequest, DevicePairCreateResponse,
    EncryptedItemEnvelope, EncryptedVaultEnvelope, InitialVaultRequest, ItemRevisionEnvelope,
    ItemRevisionsResponse, ItemUpsertRequest, Login2faRequest, LoginFinishRequest,
    LoginFinishResponse, LoginPrepareRequest, LoginPrepareResponse, LoginStartRequest,
    LoginStartResponse, LogoutRequest, PasswordChangeFinishRequest, PasswordChangeFinishResponse,
    PasswordChangePrepareResponse, PasswordChangeStartRequest, PasswordChangeStartResponse,
    RecoverFinishRequest, RecoverFinishResponse, RecoverPrepareRequest, RecoverPrepareResponse,
    RecoverStartRequest, RecoverStartResponse, RecoveryKeyStatusResponse, RefreshRequest,
    RefreshResponse, RegisterFinishRequest, RegisterFinishResponse, RegisterPrepareRequest,
    RegisterPrepareResponse, RegisterStartRequest, RegisterStartResponse, RevokeSessionsResponse,
    RotateVaultKeyMemberWrap, RotateVaultKeyRequest, ServerStatusResponse, SessionInfo,
    SessionsListResponse, SetRecoveryKeyRequest, SseSyncAvailableEvent, SyncPullResponse,
    TotpConfirmRequest, TotpConfirmResponse, TotpDisableRequest, TotpSetupResponse,
    TrashListResponse, TwoFactorStatusResponse, UpdateVaultMemberRoleRequest,
    VaultConflictResponse, VaultCreateRequest, VaultMemberInfo, VaultMembersResponse,
    VaultUpdateRequest, error_codes,
};
pub use state::{ApplyReport, ConflictStashEntry, SyncState};

/// Wire protocol version implemented by this crate (`/v1/...` endpoints).
pub const PROTOCOL_VERSION_V1: u32 = 1;
