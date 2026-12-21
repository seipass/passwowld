//! Client-side sync state machine.
//!
//! [`SyncState`] is the client's local, still-encrypted view of everything
//! it has pulled from `GET /v1/sync`: vault/item envelopes keyed by ID plus
//! the `last_sync_seq` cursor. It is deliberately transport- and
//! storage-agnostic — callers fetch [`SyncPullResponse`] pages, feed them to
//! [`SyncState::apply_sync_response`], persist the state (it is
//! `Serialize`/`Deserialize`), and decrypt envelopes elsewhere. No plaintext
//! ever enters this type.
//!
//! Application semantics (see `SPEC/SYNC_PROTOCOL.md`):
//!
//! - An envelope whose `deleted_at` is `Some(_)` is a tombstone: the local
//!   copy is removed and never stored.
//! - An envelope whose `sync_seq` is less than or equal to the stored
//!   envelope's `sync_seq` is stale and ignored entirely — including stale
//!   tombstones, which must not delete a newer local copy. Re-applying the
//!   same page is therefore a no-op.
//! - `last_sync_seq` only ever moves forward:
//!   `max(last_sync_seq, response.server_sync_seq)`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::dto::{
    EncryptedItemEnvelope, EncryptedVaultEnvelope, SseSyncAvailableEvent, SyncPullResponse,
};

/// A local item edit that lost an optimistic-lock race, kept alongside the
/// server's winning envelope so the user (or a merge step) can reconcile
/// them later. Neither copy is discarded automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictStashEntry {
    /// The client's unsynced version (as it was attempted to be written).
    pub local_item: EncryptedItemEnvelope,
    /// The server's current version from the `409 Conflict` response.
    pub current_item: EncryptedItemEnvelope,
    #[serde(with = "time::serde::rfc3339")]
    pub stashed_at: OffsetDateTime,
}

/// What one [`SyncState::apply_sync_response`] call actually changed.
/// Counts cover only envelopes that were applied: stale envelopes and
/// tombstones for IDs that were not present locally count as neither
/// upserts nor deletions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub vaults_upserted: usize,
    pub vaults_deleted: usize,
    pub items_upserted: usize,
    pub items_deleted: usize,
    /// The cursor after applying (never lower than before).
    pub last_sync_seq: i64,
}

/// The client's encrypted local replica + sync cursor.
///
/// Maps are `BTreeMap<Uuid, _>` (not `HashMap`) so iteration and serialized
/// form are deterministic. With `serde_json`, `Uuid` map keys serialize as
/// hyphenated strings — `Uuid`'s `Serialize` impl calls `serialize_str`
/// for human-readable formats, which is exactly what JSON object keys
/// require, and its `Deserialize` impl reads them back via
/// `deserialize_str` — so the derived impls round-trip through JSON, as
/// covered by the `sync_state_json_roundtrip` test.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    /// Cursor: pull with `since = last_sync_seq`. Starts at 0 (pull all).
    pub last_sync_seq: i64,
    pub vaults: BTreeMap<Uuid, EncryptedVaultEnvelope>,
    pub items: BTreeMap<Uuid, EncryptedItemEnvelope>,
    /// Losing local edits awaiting reconciliation, oldest first.
    pub conflict_stash: Vec<ConflictStashEntry>,
}

impl SyncState {
    /// An empty state with cursor 0; the first pull fetches everything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether an SSE `sync_available` event announces data this client has
    /// not pulled yet, i.e. it should `GET /v1/sync?since=last_sync_seq`.
    #[must_use]
    pub fn should_pull(&self, event: &SseSyncAvailableEvent) -> bool {
        event.sync_seq > self.last_sync_seq
    }

    /// Apply one `GET /v1/sync` page. Vaults are applied before items (an
    /// item's vault is then already present locally), each in page order.
    /// While the page's `has_more` is true the caller pulls the next page
    /// with `since = report.last_sync_seq` and applies it the same way.
    pub fn apply_sync_response(&mut self, response: &SyncPullResponse) -> ApplyReport {
        let mut report = ApplyReport {
            last_sync_seq: self.last_sync_seq,
            ..ApplyReport::default()
        };

        for envelope in &response.vaults {
            if is_stale(self.vaults.get(&envelope.id), envelope.sync_seq) {
                continue;
            }
            if envelope.deleted_at.is_some() {
                if self.vaults.remove(&envelope.id).is_some() {
                    report.vaults_deleted += 1;
                }
            } else {
                self.vaults.insert(envelope.id, envelope.clone());
                report.vaults_upserted += 1;
            }
        }

        for envelope in &response.items {
            if is_stale(self.items.get(&envelope.id), envelope.sync_seq) {
                continue;
            }
            if envelope.deleted_at.is_some() {
                if self.items.remove(&envelope.id).is_some() {
                    report.items_deleted += 1;
                }
            } else {
                self.items.insert(envelope.id, envelope.clone());
                report.items_upserted += 1;
            }
        }

        // The cursor is monotonic: a replayed or out-of-order page with a
        // lower server_sync_seq must never rewind it.
        self.last_sync_seq = self.last_sync_seq.max(response.server_sync_seq);
        report.last_sync_seq = self.last_sync_seq;
        report
    }

    /// Preserve a local edit that lost a revision race, together with the
    /// server's winning envelope. Entries accumulate oldest-first; resolving
    /// or discarding them is the caller's decision (the stash is a public
    /// field, so callers can drain/retain it directly).
    pub fn stash_conflict(
        &mut self,
        local_item: EncryptedItemEnvelope,
        current_item: EncryptedItemEnvelope,
        now: OffsetDateTime,
    ) {
        self.conflict_stash.push(ConflictStashEntry {
            local_item,
            current_item,
            stashed_at: now,
        });
    }
}

/// An incoming envelope is stale when a copy with an equal or newer
/// `sync_seq` is already stored. Equal means "same version re-delivered",
/// which must be a no-op rather than a redundant upsert.
fn is_stale<T>(existing: Option<&T>, incoming_sync_seq: i64) -> bool
where
    T: HasSyncSeq,
{
    existing.is_some_and(|stored| incoming_sync_seq <= stored.sync_seq())
}

/// Internal helper so vaults and items share the stale check.
trait HasSyncSeq {
    fn sync_seq(&self) -> i64;
}

impl HasSyncSeq for EncryptedVaultEnvelope {
    fn sync_seq(&self) -> i64 {
        self.sync_seq
    }
}

impl HasSyncSeq for EncryptedItemEnvelope {
    fn sync_seq(&self) -> i64 {
        self.sync_seq
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ts() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }

    fn vault(id: u128, sync_seq: i64, ciphertext: &str) -> EncryptedVaultEnvelope {
        EncryptedVaultEnvelope {
            id: Uuid::from_u128(id),
            key_version: 1,
            wrapped_vault_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: ciphertext.to_owned(),
            revision: 1,
            sync_seq,
            updated_at: ts(),
            deleted_at: None,
            wrap_kind: "account_key".to_owned(),
            granted_by_ed25519_pub_b64: None,
        }
    }

    fn vault_tombstone(id: u128, sync_seq: i64) -> EncryptedVaultEnvelope {
        EncryptedVaultEnvelope {
            deleted_at: Some(ts()),
            ..vault(id, sync_seq, "dG9tYg==")
        }
    }

    fn item(id: u128, sync_seq: i64, ciphertext: &str) -> EncryptedItemEnvelope {
        EncryptedItemEnvelope {
            id: Uuid::from_u128(id),
            vault_id: Uuid::from_u128(0xA),
            key_version: 1,
            wrapped_item_key_b64: "d3JhcHBlZA==".to_owned(),
            ciphertext_b64: ciphertext.to_owned(),
            revision: 1,
            sync_seq,
            updated_at: ts(),
            deleted_at: None,
        }
    }

    fn item_tombstone(id: u128, sync_seq: i64) -> EncryptedItemEnvelope {
        EncryptedItemEnvelope {
            deleted_at: Some(ts()),
            ..item(id, sync_seq, "dG9tYg==")
        }
    }

    fn page(
        server_sync_seq: i64,
        has_more: bool,
        vaults: Vec<EncryptedVaultEnvelope>,
        items: Vec<EncryptedItemEnvelope>,
    ) -> SyncPullResponse {
        SyncPullResponse {
            server_sync_seq,
            has_more,
            vaults,
            items,
        }
    }

    #[test]
    fn new_state_is_empty_with_zero_cursor() {
        let state = SyncState::new();
        assert_eq!(state.last_sync_seq, 0);
        assert!(state.vaults.is_empty());
        assert!(state.items.is_empty());
        assert!(state.conflict_stash.is_empty());
        assert_eq!(state, SyncState::default());
    }

    #[test]
    fn apply_upserts_vaults_and_items_and_advances_cursor() {
        let mut state = SyncState::new();
        let report = state.apply_sync_response(&page(
            12,
            false,
            vec![vault(0xA, 10, "djE=")],
            vec![item(0xB, 11, "aTE="), item(0xC, 12, "aTI=")],
        ));
        assert_eq!(
            report,
            ApplyReport {
                vaults_upserted: 1,
                vaults_deleted: 0,
                items_upserted: 2,
                items_deleted: 0,
                last_sync_seq: 12,
            }
        );
        assert_eq!(state.last_sync_seq, 12);
        assert_eq!(
            state
                .vaults
                .get(&Uuid::from_u128(0xA))
                .unwrap()
                .ciphertext_b64,
            "djE="
        );
        assert_eq!(state.items.len(), 2);
    }

    #[test]
    fn apply_newer_version_replaces_older() {
        let mut state = SyncState::new();
        state.apply_sync_response(&page(10, false, vec![], vec![item(0xB, 10, "b2xk")]));
        let report =
            state.apply_sync_response(&page(20, false, vec![], vec![item(0xB, 20, "bmV3")]));
        assert_eq!(report.items_upserted, 1);
        let stored = state.items.get(&Uuid::from_u128(0xB)).unwrap();
        assert_eq!(stored.ciphertext_b64, "bmV3");
        assert_eq!(stored.sync_seq, 20);
    }

    #[test]
    fn stale_envelopes_are_ignored() {
        let mut state = SyncState::new();
        state.apply_sync_response(&page(
            20,
            false,
            vec![vault(0xA, 20, "bmV3")],
            vec![item(0xB, 20, "bmV3")],
        ));

        // Older sync_seq: ignored, stored copy untouched.
        let report = state.apply_sync_response(&page(
            20,
            false,
            vec![vault(0xA, 10, "b2xk")],
            vec![item(0xB, 19, "b2xk")],
        ));
        assert_eq!(report.vaults_upserted, 0);
        assert_eq!(report.items_upserted, 0);
        assert_eq!(
            state
                .vaults
                .get(&Uuid::from_u128(0xA))
                .unwrap()
                .ciphertext_b64,
            "bmV3"
        );
        assert_eq!(
            state
                .items
                .get(&Uuid::from_u128(0xB))
                .unwrap()
                .ciphertext_b64,
            "bmV3"
        );

        // Equal sync_seq (same page re-delivered): also a no-op.
        let report = state.apply_sync_response(&page(
            20,
            false,
            vec![vault(0xA, 20, "c2FtZQ==")],
            vec![item(0xB, 20, "c2FtZQ==")],
        ));
        assert_eq!(report.vaults_upserted, 0);
        assert_eq!(report.items_upserted, 0);
        assert_eq!(
            state
                .items
                .get(&Uuid::from_u128(0xB))
                .unwrap()
                .ciphertext_b64,
            "bmV3"
        );
    }

    #[test]
    fn tombstones_remove_local_copies() {
        let mut state = SyncState::new();
        state.apply_sync_response(&page(
            10,
            false,
            vec![vault(0xA, 10, "djE=")],
            vec![item(0xB, 10, "aTE=")],
        ));

        let report = state.apply_sync_response(&page(
            12,
            false,
            vec![vault_tombstone(0xA, 11)],
            vec![item_tombstone(0xB, 12)],
        ));
        assert_eq!(report.vaults_deleted, 1);
        assert_eq!(report.items_deleted, 1);
        assert_eq!(report.vaults_upserted, 0);
        assert_eq!(report.items_upserted, 0);
        assert!(state.vaults.is_empty());
        assert!(state.items.is_empty());
        assert_eq!(state.last_sync_seq, 12);
    }

    #[test]
    fn tombstone_for_absent_id_counts_nothing_and_stores_nothing() {
        let mut state = SyncState::new();
        let report = state.apply_sync_response(&page(
            5,
            false,
            vec![vault_tombstone(0xA, 5)],
            vec![item_tombstone(0xB, 5)],
        ));
        assert_eq!(report.vaults_deleted, 0);
        assert_eq!(report.items_deleted, 0);
        assert!(state.vaults.is_empty());
        assert!(state.items.is_empty());
        // The cursor still advances past the tombstones.
        assert_eq!(state.last_sync_seq, 5);
    }

    #[test]
    fn stale_tombstone_does_not_delete_newer_copy() {
        let mut state = SyncState::new();
        state.apply_sync_response(&page(
            20,
            false,
            vec![vault(0xA, 20, "djE=")],
            vec![item(0xB, 20, "aTE=")],
        ));

        let report = state.apply_sync_response(&page(
            20,
            false,
            vec![vault_tombstone(0xA, 10)],
            vec![item_tombstone(0xB, 20)],
        ));
        assert_eq!(report.vaults_deleted, 0);
        assert_eq!(report.items_deleted, 0);
        assert!(state.vaults.contains_key(&Uuid::from_u128(0xA)));
        assert!(state.items.contains_key(&Uuid::from_u128(0xB)));
    }

    #[test]
    fn cursor_never_moves_backwards() {
        let mut state = SyncState::new();
        state.apply_sync_response(&page(50, false, vec![], vec![item(0xB, 50, "aTE=")]));

        // A replayed/older page reports a lower server_sync_seq.
        let report = state.apply_sync_response(&page(30, false, vec![], vec![]));
        assert_eq!(report.last_sync_seq, 50);
        assert_eq!(state.last_sync_seq, 50);

        // An empty page at the same cursor is a no-op.
        let report = state.apply_sync_response(&page(50, false, vec![], vec![]));
        assert_eq!(
            report,
            ApplyReport {
                last_sync_seq: 50,
                ..ApplyReport::default()
            }
        );
    }

    #[test]
    fn has_more_paging_simulation() {
        // Server holds vault@1, items@2..=4; page size 2.
        let pages = [
            page(
                2,
                true,
                vec![vault(0xA, 1, "djE=")],
                vec![item(0xB, 2, "aTE=")],
            ),
            page(
                4,
                true,
                vec![],
                vec![item(0xC, 3, "aTI="), item(0xD, 4, "aTM=")],
            ),
            page(5, false, vec![], vec![item_tombstone(0xB, 5)]),
        ];

        let mut state = SyncState::new();
        let mut since = state.last_sync_seq;
        for response in &pages {
            // Each page starts strictly after the previous cursor.
            assert!(response.server_sync_seq > since);
            let report = state.apply_sync_response(response);
            since = report.last_sync_seq;
            assert_eq!(since, response.server_sync_seq);
        }

        assert_eq!(state.last_sync_seq, 5);
        assert_eq!(state.vaults.len(), 1);
        // 0xB was created on page 1 and tombstoned on page 3.
        assert_eq!(state.items.len(), 2);
        assert!(!state.items.contains_key(&Uuid::from_u128(0xB)));
        assert!(state.items.contains_key(&Uuid::from_u128(0xC)));
        assert!(state.items.contains_key(&Uuid::from_u128(0xD)));

        // Re-applying the whole sequence (e.g. after a crash before the
        // cursor was persisted) converges to the same state. Note 0xB is
        // re-created by page 1 and re-deleted by page 3.
        let before = state.clone();
        for response in &pages {
            state.apply_sync_response(response);
        }
        assert_eq!(state, before);
    }

    #[test]
    fn should_pull_only_for_newer_seq() {
        let mut state = SyncState::new();
        assert!(!state.should_pull(&SseSyncAvailableEvent { sync_seq: 0 }));
        assert!(state.should_pull(&SseSyncAvailableEvent { sync_seq: 1 }));

        state.apply_sync_response(&page(10, false, vec![], vec![]));
        assert!(!state.should_pull(&SseSyncAvailableEvent { sync_seq: 9 }));
        assert!(!state.should_pull(&SseSyncAvailableEvent { sync_seq: 10 }));
        assert!(state.should_pull(&SseSyncAvailableEvent { sync_seq: 11 }));
    }

    #[test]
    fn stash_conflict_keeps_both_copies() {
        let mut state = SyncState::new();
        let local = item(0xB, 10, "bG9jYWw=");
        let current = item(0xB, 11, "c2VydmVy");
        state.stash_conflict(local.clone(), current.clone(), ts());

        assert_eq!(state.conflict_stash.len(), 1);
        let entry = &state.conflict_stash[0];
        assert_eq!(entry.local_item, local);
        assert_eq!(entry.current_item, current);
        assert_eq!(entry.stashed_at, ts());

        // Further conflicts accumulate; nothing is overwritten.
        state.stash_conflict(item(0xC, 10, "bG9jYWw="), item(0xC, 12, "c2VydmVy"), ts());
        assert_eq!(state.conflict_stash.len(), 2);
        assert_eq!(state.conflict_stash[0].local_item.id, Uuid::from_u128(0xB));
        assert_eq!(state.conflict_stash[1].local_item.id, Uuid::from_u128(0xC));

        // Stashing does not touch the synced replica or the cursor.
        assert!(state.items.is_empty());
        assert_eq!(state.last_sync_seq, 0);
    }

    #[test]
    fn sync_state_json_roundtrip() {
        let mut state = SyncState::new();
        state.apply_sync_response(&page(
            12,
            false,
            vec![vault(0xA, 10, "djE=")],
            vec![item(0xB, 11, "aTE="), item(0xC, 12, "aTI=")],
        ));
        state.stash_conflict(item(0xB, 11, "bG9jYWw="), item(0xB, 12, "c2VydmVy"), ts());

        let json = serde_json::to_string(&state).unwrap();
        // BTreeMap<Uuid, _> keys are hyphenated UUID strings in JSON.
        assert!(
            json.contains(r#""00000000-0000-0000-0000-00000000000a""#),
            "{json}"
        );
        assert!(json.contains(r#""last_sync_seq":12"#), "{json}");
        // Conflict stash timestamp is RFC 3339.
        assert!(json.contains("2023-11-14T22:13:20Z"), "{json}");

        let back: SyncState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, state);
    }
}
