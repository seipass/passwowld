package dev.passwowld

import dev.passwowld.core.EncryptedItemEnvelope
import dev.passwowld.core.EncryptedVaultEnvelope
import dev.passwowld.core.PasswowldJson
import dev.passwowld.core.SyncStateDto
import dev.passwowld.data.InMemoryEncryptedCacheRepository
import kotlinx.serialization.encodeToString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EncryptedCacheStoreTest {

    private fun vault(id: String, syncSeq: Long, deletedAt: String? = null) =
        EncryptedVaultEnvelope(
            id = id,
            keyVersion = 1,
            wrappedVaultKeyB64 = "d3JhcHBlZF92YXVsdF9rZXk=",
            ciphertextB64 = "ZW5jcnlwdGVkX3ZhdWx0X2Jsb2I=",
            revision = 1,
            syncSeq = syncSeq,
            updatedAt = "2026-12-20T00:00:00Z",
            deletedAt = deletedAt,
        )

    private fun item(id: String, vaultId: String, syncSeq: Long, deletedAt: String? = null) =
        EncryptedItemEnvelope(
            id = id,
            vaultId = vaultId,
            keyVersion = 1,
            wrappedItemKeyB64 = "d3JhcHBlZF9pdGVtX2tleQ==",
            ciphertextB64 = "ZW5jcnlwdGVkX2l0ZW1fYmxvYg==",
            revision = 1,
            syncSeq = syncSeq,
            updatedAt = "2026-12-20T00:00:00Z",
            deletedAt = deletedAt,
        )

    @Test
    fun persistsOnlyCiphertextEnvelopesAndNoPlaintextFields() {
        val store = InMemoryEncryptedCacheRepository()
        val v1 = vault("v1", syncSeq = 10)
        val i1 = item("i1", "v1", syncSeq = 11)
        store.saveSyncState(
            SyncStateDto(
                lastSyncSeq = 11,
                vaults = mapOf("v1" to v1),
                items = mapOf("i1" to i1),
            ),
        )

        val serialized = PasswowldJson.encodeToString(store.loadSyncState())
        assertTrue(serialized.contains("ciphertext_b64"))
        assertTrue(serialized.contains("wrapped_item_key_b64"))
        assertFalse(serialized.contains("\"password\""))
        assertFalse(serialized.contains("\"username\""))
        assertFalse(serialized.contains("\"title\""))
        assertEquals(11L, store.getLastSyncSeq())
        assertEquals(1, store.listVaultEnvelopes().size)
        assertEquals(1, store.listItemEnvelopes().size)
    }

    @Test
    fun cursorIsMonotonicAndNeverRewinds() {
        val store = InMemoryEncryptedCacheRepository()
        store.saveSyncState(SyncStateDto(lastSyncSeq = 50))
        assertEquals(50L, store.getLastSyncSeq())

        store.saveSyncState(SyncStateDto(lastSyncSeq = 12))
        assertEquals(50L, store.getLastSyncSeq())
    }

    @Test
    fun tombstonesAreRemovedFromActiveRows() {
        val store = InMemoryEncryptedCacheRepository()
        val v1 = vault("v1", syncSeq = 1)
        val tombstone = item("i-dead", "v1", syncSeq = 2, deletedAt = "2026-12-20T01:00:00Z")
        val alive = item("i-live", "v1", syncSeq = 3, deletedAt = null)

        store.saveSyncState(
            SyncStateDto(
                lastSyncSeq = 3,
                vaults = mapOf("v1" to v1),
                items = mapOf("i-dead" to tombstone, "i-live" to alive),
            ),
        )

        val activeIds = store.listItemEnvelopes().map { it.id }
        assertEquals(listOf("i-live"), activeIds)
    }

    @Test
    fun wipeAllClearsAllEnvelopesAndResetsCursorOnLogout() {
        val store = InMemoryEncryptedCacheRepository()
        store.saveSyncState(
            SyncStateDto(
                lastSyncSeq = 99,
                vaults = mapOf("v1" to vault("v1", 98)),
                items = mapOf("i1" to item("i1", "v1", 99)),
            ),
        )

        store.wipeAll()
        assertEquals(0L, store.getLastSyncSeq())
        assertTrue(store.listVaultEnvelopes().isEmpty())
        assertTrue(store.listItemEnvelopes().isEmpty())
    }
}
