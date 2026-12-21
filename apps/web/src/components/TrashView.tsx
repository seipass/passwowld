import { useCallback, useEffect, useState } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import type { ApiClient } from "../api";
import type { EncryptedItemEnvelope, ItemData, VaultEntry } from "../types";
import {
  cardClass,
  errorMessage,
  ghostButtonClass,
  ghostDangerButtonClass,
  itemKindLabel,
} from "../utils";
import { decryptItem } from "../wasm";
import { ErrorBanner, NoticeBanner } from "./ui";

interface TrashItemRow {
  envelope: EncryptedItemEnvelope;
  data: ItemData | null;
  decryptError: string | null;
}

export function TrashView(props: {
  api: ApiClient;
  client: PasswowldClient;
  vaults: VaultEntry[];
  onRestored: () => void;
}) {
  const [rows, setRows] = useState<TrashItemRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadTrash = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await props.api.listTrash();
      const vaultMap = new Map(props.vaults.map((v) => [v.envelope.id, v]));
      const decrypted: TrashItemRow[] = res.items.map((env) => {
        const vault = vaultMap.get(env.vault_id);
        if (!vault) {
          return {
            envelope: env,
            data: null,
            decryptError: "Parent vault unavailable",
          };
        }
        try {
          return {
            envelope: env,
            data: decryptItem(
              props.client,
              env,
              vault.envelope.wrapped_vault_key_b64,
            ),
            decryptError: null,
          };
        } catch (err) {
          return {
            envelope: env,
            data: null,
            decryptError: errorMessage(err),
          };
        }
      });
      setRows(decrypted);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [props.api, props.client, props.vaults]);

  useEffect(() => {
    void loadTrash();
  }, [loadTrash]);

  const handleRestore = async (row: TrashItemRow) => {
    setBusyId(row.envelope.id);
    setError(null);
    setNotice(null);
    try {
      await props.api.restoreItem(row.envelope.vault_id, row.envelope.id);
      setRows((prev) => prev.filter((r) => r.envelope.id !== row.envelope.id));
      setNotice(`Restored "${row.data?.title ?? "item"}".`);
      props.onRestored();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handlePermanentDelete = async (row: TrashItemRow) => {
    const title = row.data?.title ?? "this item";
    if (
      !window.confirm(
        `Permanently delete "${title}" and all its revision history? This cannot be undone.`,
      )
    ) {
      return;
    }
    setBusyId(row.envelope.id);
    setError(null);
    setNotice(null);
    try {
      await props.api.deleteItemPermanently(
        row.envelope.vault_id,
        row.envelope.id,
      );
      setRows((prev) => prev.filter((r) => r.envelope.id !== row.envelope.id));
      setNotice(`Permanently deleted "${title}".`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section aria-label="Trash" className="space-y-5">
      <div className="flex items-center justify-between gap-2">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">Trash</h2>
          <p className="mt-0.5 text-[13px] text-muted">
            Deleted items can be restored or permanently removed.
          </p>
        </div>
        <button
          type="button"
          className={ghostButtonClass}
          onClick={() => void loadTrash()}
          disabled={loading}
        >
          Refresh
        </button>
      </div>

      {error ? <ErrorBanner message={error} /> : null}
      {notice ? <NoticeBanner message={notice} /> : null}

      <div className={`${cardClass} overflow-hidden`}>
        {loading ? (
          <p className="px-5 py-6 text-sm text-muted">Loading trash…</p>
        ) : rows.length === 0 ? (
          <p className="px-5 py-12 text-center text-sm text-subtle">
            Trash is empty.
          </p>
        ) : (
          <ul className="divide-y divide-hairline-subtle">
            {rows.map((row) => (
              <li
                key={row.envelope.id}
                className="flex flex-wrap items-center justify-between gap-2 px-5 py-3.5"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-medium text-ink">
                      {row.data?.title ?? "(undecryptable item)"}
                    </span>
                    {row.data ? (
                      <span className="text-xs text-subtle">
                        {itemKindLabel(row.data.kind.type)}
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-0.5 text-xs text-muted">
                    {row.decryptError
                      ? `Decrypt failed: ${row.decryptError}`
                      : `Deleted ${
                          row.envelope.deleted_at
                            ? new Date(row.envelope.deleted_at).toLocaleString()
                            : "recently"
                        }`}
                  </p>
                </div>
                <div className="flex shrink-0 gap-1">
                  <button
                    type="button"
                    className={ghostButtonClass}
                    disabled={busyId === row.envelope.id}
                    onClick={() => void handleRestore(row)}
                  >
                    Restore
                  </button>
                  <button
                    type="button"
                    className={ghostDangerButtonClass}
                    disabled={busyId === row.envelope.id}
                    onClick={() => void handlePermanentDelete(row)}
                  >
                    Delete forever
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
