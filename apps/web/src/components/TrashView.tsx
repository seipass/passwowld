import { useCallback, useEffect, useState } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import type { ApiClient } from "../api";
import type { EncryptedItemEnvelope, ItemData, VaultEntry } from "../types";
import {
  dangerButtonClass,
  errorMessage,
  itemKindLabel,
  secondaryButtonClass,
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
    <section
      aria-label="Trash"
      className="rounded-lg border border-neutral-200 bg-white p-5 shadow-sm"
    >
      <div className="mb-4 flex items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-neutral-900">Trash</h2>
          <p className="text-xs text-neutral-500">
            Deleted items can be restored or permanently removed.
          </p>
        </div>
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => void loadTrash()}
          disabled={loading}
        >
          Refresh
        </button>
      </div>

      {error ? (
        <div className="mb-3">
          <ErrorBanner message={error} />
        </div>
      ) : null}
      {notice ? (
        <div className="mb-3">
          <NoticeBanner message={notice} />
        </div>
      ) : null}

      {loading ? (
        <p className="text-sm text-neutral-500">Loading trash…</p>
      ) : rows.length === 0 ? (
        <p className="py-8 text-center text-sm text-neutral-500">
          Trash is empty.
        </p>
      ) : (
        <ul className="divide-y divide-neutral-100">
          {rows.map((row) => (
            <li
              key={row.envelope.id}
              className="flex flex-wrap items-center justify-between gap-2 py-3"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="truncate text-sm font-medium text-neutral-900">
                    {row.data?.title ?? "(undecryptable item)"}
                  </span>
                  {row.data ? (
                    <span className="rounded bg-neutral-100 px-1.5 py-0.5 text-[10px] text-neutral-600">
                      {itemKindLabel(row.data.kind.type)}
                    </span>
                  ) : null}
                </div>
                <p className="text-xs text-neutral-500">
                  {row.decryptError
                    ? `Decrypt failed: ${row.decryptError}`
                    : `Deleted ${
                        row.envelope.deleted_at
                          ? new Date(row.envelope.deleted_at).toLocaleString()
                          : "recently"
                      } · rev ${row.envelope.revision}`}
                </p>
              </div>
              <div className="flex shrink-0 gap-1.5">
                <button
                  type="button"
                  className={secondaryButtonClass}
                  disabled={busyId === row.envelope.id}
                  onClick={() => void handleRestore(row)}
                >
                  Restore
                </button>
                <button
                  type="button"
                  className={dangerButtonClass}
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
    </section>
  );
}
