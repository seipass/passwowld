package dev.passwowld

import dev.passwowld.core.EncryptedItemEnvelope
import dev.passwowld.core.EncryptedVaultEnvelope
import dev.passwowld.core.SyncPullResponse
import dev.passwowld.data.InMemoryEncryptedCacheRepository
import dev.passwowld.data.SyncApiTransport
import dev.passwowld.data.SyncRepository
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncRepositoryTest {

    private class FakeSyncTransport(
        private val pagesBySince: Map<Long, SyncPullResponse>,
    ) : SyncApiTransport {
        val requestedSince = mutableListOf<Long>()

        override suspend fun syncPull(since: Long, limit: Int): SyncPullResponse {
            requestedSince.add(since)
            return pagesBySince[since] ?: SyncPullResponse(
                serverSyncSeq = since,
                hasMore = false,
            )
        }
    }

    private fun vaultEnv(id: String, syncSeq: Long) = EncryptedVaultEnvelope(
        id = id,
        keyVersion = 1,
        wrappedVaultKeyB64 = "dmF1bHQ=",
        ciphertextB64 = "Y2lwaGVy",
        revision = 1,
        syncSeq = syncSeq,
        updatedAt = "2026-12-20T00:00:00Z",
    )

    private fun itemEnv(id: String, vaultId: String, syncSeq: Long, deletedAt: String? = null) =
        EncryptedItemEnvelope(
            id = id,
            vaultId = vaultId,
            keyVersion = 1,
            wrappedItemKeyB64 = "aXRlbQ==",
            ciphertextB64 = "Y2lwaGVy",
            revision = 1,
            syncSeq = syncSeq,
            updatedAt = "2026-12-20T00:00:00Z",
            deletedAt = deletedAt,
        )

    @Test
    fun pullsMultipleHasMorePagesAndDelegatesEveryTransitionToCoreBridge() = runTest {
        val bridge = FakePasswowldCoreBridge()
        val cache = InMemoryEncryptedCacheRepository()
        val transport = FakeSyncTransport(
            mapOf(
                0L to SyncPullResponse(
                    serverSyncSeq = 2,
                    hasMore = true,
                    vaults = listOf(vaultEnv("v1", 1)),
                    items = listOf(itemEnv("i1", "v1", 2)),
                ),
                2L to SyncPullResponse(
                    serverSyncSeq = 5,
                    hasMore = true,
                    items = listOf(itemEnv("i2", "v1", 4), itemEnv("i1", "v1", 5, deletedAt = "2026-12-20T01:00:00Z")),
                ),
                5L to SyncPullResponse(
                    serverSyncSeq = 6,
                    hasMore = false,
                    items = listOf(itemEnv("i3", "v1", 6)),
                ),
            ),
        )

        val repo = SyncRepository(transport, cache, bridge)
        val summary = repo.pullAllPages()

        assertEquals(3, summary.pagesFetched)
        assertEquals(listOf(0L, 2L, 5L), transport.requestedSince)
        assertEquals(3, bridge.applySyncPageCallCount)
        assertEquals(listOf(0L, 2L, 5L), bridge.appliedSinceCursors)
        assertEquals(6L, summary.lastSyncSeq)
        assertEquals(6L, cache.getLastSyncSeq())
        assertEquals(1, summary.vaultsUpserted)
        assertEquals(3, summary.itemsUpserted)
        assertEquals(1, summary.itemsDeleted)
        assertEquals(listOf("i2", "i3"), cache.listItemEnvelopes().map { it.id })
    }

    @Test
    fun stopsWhenServerReturnsHasMoreTrueWithoutAdvancingCursor() = runTest {
        val bridge = FakePasswowldCoreBridge()
        val cache = InMemoryEncryptedCacheRepository()
        val stuckTransport = FakeSyncTransport(
            mapOf(
                0L to SyncPullResponse(
                    serverSyncSeq = 0,
                    hasMore = true,
                ),
            ),
        )

        val repo = SyncRepository(stuckTransport, cache, bridge, maxPagesPerRun = 10)
        val summary = repo.pullAllPages()

        assertEquals(1, summary.pagesFetched)
        assertEquals(1, bridge.applySyncPageCallCount)
        assertTrue(cache.listItemEnvelopes().isEmpty())
    }
}
