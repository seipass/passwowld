package dev.passwowld.data

import dev.passwowld.core.ApplyReport
import dev.passwowld.core.ApplySyncPageResult
import dev.passwowld.core.PasswowldCoreBridge
import dev.passwowld.core.PasswowldJson
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString

/** Summary returned by [SyncRepository.pullAllPages]. */
data class SyncRunSummary(
    val pagesFetched: Int,
    val vaultsUpserted: Int,
    val vaultsDeleted: Int,
    val itemsUpserted: Int,
    val itemsDeleted: Int,
    val lastSyncSeq: Long,
)

/**
 * Coordinates delta sync pulls (`GET /v1/sync?since=...`) and persists the
 * resulting encrypted envelope state into [EncryptedCacheRepository].
 *
 * All sync state transitions (cursor monotonicity, stale-envelope filtering,
 * tombstone removal) are delegated to Rust Core via
 * [PasswowldCoreBridge.applySyncPage] — zero sync state logic is duplicated
 * in Kotlin.
 */
class SyncRepository(
    private val api: SyncApiTransport,
    private val cache: EncryptedCacheRepository,
    private val coreBridge: PasswowldCoreBridge,
    private val pageLimit: Int = DEFAULT_PAGE_LIMIT,
    private val maxPagesPerRun: Int = DEFAULT_MAX_PAGES_PER_RUN,
) {
    suspend fun pullAllPages(): SyncRunSummary {
        var state = cache.loadSyncState()
        var pagesFetched = 0
        var vaultsUpserted = 0
        var vaultsDeleted = 0
        var itemsUpserted = 0
        var itemsDeleted = 0

        while (pagesFetched < maxPagesPerRun) {
            val previousCursor = state.lastSyncSeq
            val pullResponse = api.syncPull(since = previousCursor, limit = pageLimit)
            val stateJson = PasswowldJson.encodeToString(state)
            val pullJson = PasswowldJson.encodeToString(pullResponse)

            val appliedJson = coreBridge.applySyncPage(stateJson, pullJson)
            val applied = PasswowldJson.decodeFromString<ApplySyncPageResult>(appliedJson)

            state = applied.state
            val report: ApplyReport = applied.report
            pagesFetched += 1
            vaultsUpserted += report.vaultsUpserted
            vaultsDeleted += report.vaultsDeleted
            itemsUpserted += report.itemsUpserted
            itemsDeleted += report.itemsDeleted

            // Guard against non-advancing cursor from a misbehaving server.
            if (!pullResponse.hasMore || state.lastSyncSeq <= previousCursor) {
                break
            }
        }

        cache.saveSyncState(state)
        return SyncRunSummary(
            pagesFetched = pagesFetched,
            vaultsUpserted = vaultsUpserted,
            vaultsDeleted = vaultsDeleted,
            itemsUpserted = itemsUpserted,
            itemsDeleted = itemsDeleted,
            lastSyncSeq = state.lastSyncSeq,
        )
    }

    companion object {
        const val DEFAULT_PAGE_LIMIT = 500
        const val DEFAULT_MAX_PAGES_PER_RUN = 100
    }
}
