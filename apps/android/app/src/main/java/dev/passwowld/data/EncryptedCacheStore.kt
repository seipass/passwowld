package dev.passwowld.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import dev.passwowld.core.ConflictStashEntry
import dev.passwowld.core.EncryptedItemEnvelope
import dev.passwowld.core.EncryptedVaultEnvelope
import dev.passwowld.core.PasswowldJson
import dev.passwowld.core.SyncStateDto
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString

/**
 * Local offline cache storing ONLY server-encrypted envelopes, conflict stash
 * envelopes, and the monotonic `last_sync_seq` cursor.
 *
 * ZERO plaintext columns (titles, usernames, passwords, URLs, notes) exist anywhere
 * in this layer.
 */
interface EncryptedCacheRepository {
    fun loadSyncState(): SyncStateDto
    fun saveSyncState(state: SyncStateDto)
    fun getLastSyncSeq(): Long
    fun listVaultEnvelopes(): List<EncryptedVaultEnvelope>
    fun listItemEnvelopes(): List<EncryptedItemEnvelope>
    fun wipeAll()
}

/** In-memory [EncryptedCacheRepository] for pure JVM unit tests. */
class InMemoryEncryptedCacheRepository : EncryptedCacheRepository {
    private var lastSyncSeq: Long = 0L
    private val vaults = LinkedHashMap<String, EncryptedVaultEnvelope>()
    private val items = LinkedHashMap<String, EncryptedItemEnvelope>()
    private var conflictStash: List<ConflictStashEntry> = emptyList()

    @Synchronized
    override fun loadSyncState(): SyncStateDto = SyncStateDto(
        lastSyncSeq = lastSyncSeq,
        vaults = vaults.toMap(),
        items = items.toMap(),
        conflictStash = conflictStash.toList(),
    )

    @Synchronized
    override fun saveSyncState(state: SyncStateDto) {
        // Cursor must be monotonically non-decreasing except on explicit wipeAll().
        lastSyncSeq = maxOf(lastSyncSeq, state.lastSyncSeq)
        vaults.clear()
        state.vaults.forEach { (id, env) ->
            if (env.deletedAt == null) vaults[id] = env
        }
        items.clear()
        state.items.forEach { (id, env) ->
            if (env.deletedAt == null) items[id] = env
        }
        conflictStash = state.conflictStash.toList()
    }

    @Synchronized
    override fun getLastSyncSeq(): Long = lastSyncSeq

    @Synchronized
    override fun listVaultEnvelopes(): List<EncryptedVaultEnvelope> = vaults.values.toList()

    @Synchronized
    override fun listItemEnvelopes(): List<EncryptedItemEnvelope> = items.values.toList()

    @Synchronized
    override fun wipeAll() {
        lastSyncSeq = 0L
        vaults.clear()
        items.clear()
        conflictStash = emptyList()
    }
}

/**
 * Persistent SQLite cache holding strictly encrypted envelopes (`vault_envelopes`,
 * `item_envelopes`, `sync_meta`). All mutations run atomically in a transaction.
 */
class SqliteEncryptedCacheStore(context: Context) :
    SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION),
    EncryptedCacheRepository {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE vault_envelopes (
                id TEXT PRIMARY KEY NOT NULL,
                key_version INTEGER NOT NULL,
                wrapped_vault_key_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                revision INTEGER NOT NULL,
                sync_seq INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT,
                wrap_kind TEXT NOT NULL DEFAULT 'account_key',
                granted_by_ed25519_pub_b64 TEXT
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE item_envelopes (
                id TEXT PRIMARY KEY NOT NULL,
                vault_id TEXT NOT NULL,
                key_version INTEGER NOT NULL,
                wrapped_item_key_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                revision INTEGER NOT NULL,
                sync_seq INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            )
            """.trimIndent(),
        )
        db.execSQL(
            "CREATE INDEX idx_item_envelopes_vault_id ON item_envelopes (vault_id)",
        )
        db.execSQL(
            """
            CREATE TABLE sync_meta (
                key TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL
            )
            """.trimIndent(),
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Pure encrypted cache of server envelopes: safe to rebuild and re-sync.
        db.execSQL("DROP TABLE IF EXISTS item_envelopes")
        db.execSQL("DROP TABLE IF EXISTS vault_envelopes")
        db.execSQL("DROP TABLE IF EXISTS sync_meta")
        onCreate(db)
    }

    @Synchronized
    override fun loadSyncState(): SyncStateDto {
        val db = readableDatabase
        val lastSeq = readMeta(db, META_LAST_SYNC_SEQ)?.toLongOrNull() ?: 0L
        val stashJson = readMeta(db, META_CONFLICT_STASH)
        val stash = if (stashJson.isNullOrBlank()) {
            emptyList()
        } else {
            runCatching {
                PasswowldJson.decodeFromString<List<ConflictStashEntry>>(stashJson)
            }.getOrDefault(emptyList())
        }
        val vaults = readVaultEnvelopes(db).associateBy { it.id }
        val items = readItemEnvelopes(db).associateBy { it.id }
        return SyncStateDto(
            lastSyncSeq = lastSeq,
            vaults = vaults,
            items = items,
            conflictStash = stash,
        )
    }

    @Synchronized
    override fun saveSyncState(state: SyncStateDto) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            val currentSeq = readMeta(db, META_LAST_SYNC_SEQ)?.toLongOrNull() ?: 0L
            val nextSeq = maxOf(currentSeq, state.lastSyncSeq)

            db.delete(TABLE_VAULTS, null, null)
            for (env in state.vaults.values) {
                if (env.deletedAt != null) continue
                val cv = ContentValues().apply {
                    put("id", env.id)
                    put("key_version", env.keyVersion)
                    put("wrapped_vault_key_b64", env.wrappedVaultKeyB64)
                    put("ciphertext_b64", env.ciphertextB64)
                    put("revision", env.revision)
                    put("sync_seq", env.syncSeq)
                    put("updated_at", env.updatedAt)
                    putNull("deleted_at")
                    put("wrap_kind", env.wrapKind)
                    if (env.grantedByEd25519PubB64 != null) {
                        put("granted_by_ed25519_pub_b64", env.grantedByEd25519PubB64)
                    } else {
                        putNull("granted_by_ed25519_pub_b64")
                    }
                }
                db.insertWithOnConflict(TABLE_VAULTS, null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            }

            db.delete(TABLE_ITEMS, null, null)
            for (env in state.items.values) {
                if (env.deletedAt != null) continue
                val cv = ContentValues().apply {
                    put("id", env.id)
                    put("vault_id", env.vaultId)
                    put("key_version", env.keyVersion)
                    put("wrapped_item_key_b64", env.wrappedItemKeyB64)
                    put("ciphertext_b64", env.ciphertextB64)
                    put("revision", env.revision)
                    put("sync_seq", env.syncSeq)
                    put("updated_at", env.updatedAt)
                    putNull("deleted_at")
                }
                db.insertWithOnConflict(TABLE_ITEMS, null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            }

            writeMeta(db, META_LAST_SYNC_SEQ, nextSeq.toString())
            writeMeta(
                db,
                META_CONFLICT_STASH,
                PasswowldJson.encodeToString(state.conflictStash),
            )
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    @Synchronized
    override fun getLastSyncSeq(): Long =
        readMeta(readableDatabase, META_LAST_SYNC_SEQ)?.toLongOrNull() ?: 0L

    @Synchronized
    override fun listVaultEnvelopes(): List<EncryptedVaultEnvelope> =
        readVaultEnvelopes(readableDatabase)

    @Synchronized
    override fun listItemEnvelopes(): List<EncryptedItemEnvelope> =
        readItemEnvelopes(readableDatabase)

    @Synchronized
    override fun wipeAll() {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete(TABLE_ITEMS, null, null)
            db.delete(TABLE_VAULTS, null, null)
            db.delete(TABLE_META, null, null)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    private fun readVaultEnvelopes(db: SQLiteDatabase): List<EncryptedVaultEnvelope> {
        val result = mutableListOf<EncryptedVaultEnvelope>()
        db.query(TABLE_VAULTS, null, null, null, null, null, "sync_seq ASC").use { cursor ->
            while (cursor.moveToNext()) {
                val deletedIdx = cursor.getColumnIndexOrThrow("deleted_at")
                val grantedByIdx = cursor.getColumnIndexOrThrow("granted_by_ed25519_pub_b64")
                result.add(
                    EncryptedVaultEnvelope(
                        id = cursor.getString(cursor.getColumnIndexOrThrow("id")),
                        keyVersion = cursor.getInt(cursor.getColumnIndexOrThrow("key_version")),
                        wrappedVaultKeyB64 = cursor.getString(cursor.getColumnIndexOrThrow("wrapped_vault_key_b64")),
                        ciphertextB64 = cursor.getString(cursor.getColumnIndexOrThrow("ciphertext_b64")),
                        revision = cursor.getLong(cursor.getColumnIndexOrThrow("revision")),
                        syncSeq = cursor.getLong(cursor.getColumnIndexOrThrow("sync_seq")),
                        updatedAt = cursor.getString(cursor.getColumnIndexOrThrow("updated_at")),
                        deletedAt = if (cursor.isNull(deletedIdx)) null else cursor.getString(deletedIdx),
                        wrapKind = cursor.getString(cursor.getColumnIndexOrThrow("wrap_kind")),
                        grantedByEd25519PubB64 = if (cursor.isNull(grantedByIdx)) null else cursor.getString(grantedByIdx),
                    ),
                )
            }
        }
        return result
    }

    private fun readItemEnvelopes(db: SQLiteDatabase): List<EncryptedItemEnvelope> {
        val result = mutableListOf<EncryptedItemEnvelope>()
        db.query(TABLE_ITEMS, null, null, null, null, null, "sync_seq ASC").use { cursor ->
            while (cursor.moveToNext()) {
                val deletedIdx = cursor.getColumnIndexOrThrow("deleted_at")
                result.add(
                    EncryptedItemEnvelope(
                        id = cursor.getString(cursor.getColumnIndexOrThrow("id")),
                        vaultId = cursor.getString(cursor.getColumnIndexOrThrow("vault_id")),
                        keyVersion = cursor.getInt(cursor.getColumnIndexOrThrow("key_version")),
                        wrappedItemKeyB64 = cursor.getString(cursor.getColumnIndexOrThrow("wrapped_item_key_b64")),
                        ciphertextB64 = cursor.getString(cursor.getColumnIndexOrThrow("ciphertext_b64")),
                        revision = cursor.getLong(cursor.getColumnIndexOrThrow("revision")),
                        syncSeq = cursor.getLong(cursor.getColumnIndexOrThrow("sync_seq")),
                        updatedAt = cursor.getString(cursor.getColumnIndexOrThrow("updated_at")),
                        deletedAt = if (cursor.isNull(deletedIdx)) null else cursor.getString(deletedIdx),
                    ),
                )
            }
        }
        return result
    }

    private fun readMeta(db: SQLiteDatabase, key: String): String? {
        db.query(
            TABLE_META,
            arrayOf("value"),
            "key = ?",
            arrayOf(key),
            null,
            null,
            null,
        ).use { cursor ->
            return if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    }

    private fun writeMeta(db: SQLiteDatabase, key: String, value: String) {
        val cv = ContentValues().apply {
            put("key", key)
            put("value", value)
        }
        db.insertWithOnConflict(TABLE_META, null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    companion object {
        const val DB_NAME = "passwowld_encrypted_cache.db"
        const val DB_VERSION = 2
        const val TABLE_VAULTS = "vault_envelopes"
        const val TABLE_ITEMS = "item_envelopes"
        const val TABLE_META = "sync_meta"
        private const val META_LAST_SYNC_SEQ = "last_sync_seq"
        private const val META_CONFLICT_STASH = "conflict_stash_json"
    }
}
