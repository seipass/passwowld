import { useEffect, useState } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import type { ApiClient } from "../api";
import type { ItemData, ItemEntry, ItemRevisionEnvelope } from "../types";
import {
  errorMessage,
  itemSummary,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
import { decryptItemRevision } from "../wasm";
import { ErrorBanner, Modal } from "./ui";

interface RevisionRow {
  envelope: ItemRevisionEnvelope;
  data: ItemData | null;
  decryptError: string | null;
}

export function RevisionHistoryModal(props: {
  api: ApiClient;
  client: PasswowldClient;
  item: ItemEntry;
  wrappedVaultKeyB64: string;
  onRollback: (restoredData: ItemData) => Promise<void>;
  onClose: () => void;
}) {
  const [rows, setRows] = useState<RevisionRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyRev, setBusyRev] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [previewId, setPreviewId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void props.api
      .listItemRevisions(props.item.envelope.vault_id, props.item.envelope.id)
      .then((res) => {
        if (cancelled) return;
        const decrypted: RevisionRow[] = res.revisions.map((env) => {
          try {
            const data = decryptItemRevision(
              props.client,
              props.item.envelope.vault_id,
              env,
              props.wrappedVaultKeyB64,
            );
            return { envelope: env, data, decryptError: null };
          } catch (err) {
            return {
              envelope: env,
              data: null,
              decryptError: errorMessage(err),
            };
          }
        });
        setRows(decrypted);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(errorMessage(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [props.api, props.client, props.item, props.wrappedVaultKeyB64]);

  const handleRollback = async (row: RevisionRow) => {
    if (!row.data) return;
    setBusyRev(row.envelope.revision);
    setError(null);
    try {
      await props.onRollback(row.data);
      props.onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyRev(null);
    }
  };

  return (
    <Modal
      title={`History: ${props.item.data?.title ?? "Item"}`}
      onClose={props.onClose}
      maxWidthClass="max-w-2xl"
    >
      <p className="mb-3 rounded-xl border border-hairline bg-ice px-3 py-2 text-xs text-muted">
        Current revision:{" "}
        <span className="font-mono font-semibold text-ink">
          {props.item.envelope.revision}
        </span>
        . Rolling back saves the selected historical snapshot as a new revision.
      </p>

      {error ? (
        <div className="mb-3">
          <ErrorBanner message={error} />
        </div>
      ) : null}

      {loading ? (
        <p className="text-sm text-muted">Loading revision history…</p>
      ) : rows.length === 0 ? (
        <p className="rounded-xl border border-dashed border-hairline bg-ice/60 py-8 text-center text-sm text-muted">
          No archived revisions yet.
        </p>
      ) : (
        <ul className="max-h-96 divide-y divide-hairline overflow-y-auto">
          {rows.map((row) => {
            const expanded = previewId === row.envelope.id;
            return (
              <li key={row.envelope.id} className="py-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-ink">
                      Revision {row.envelope.revision}
                      {row.data ? ` · ${row.data.title}` : ""}
                    </div>
                    <p className="text-xs text-muted">
                      Archived{" "}
                      {new Date(row.envelope.archived_at).toLocaleString()}
                      {row.decryptError
                        ? ` · decrypt failed: ${row.decryptError}`
                        : ""}
                    </p>
                  </div>
                  <div className="flex shrink-0 gap-1.5">
                    {row.data ? (
                      <>
                        <button
                          type="button"
                          className={secondaryButtonClass}
                          onClick={() =>
                            setPreviewId(expanded ? null : row.envelope.id)
                          }
                        >
                          {expanded ? "Hide" : "Inspect"}
                        </button>
                        <button
                          type="button"
                          className={primaryButtonClass}
                          disabled={busyRev !== null}
                          onClick={() => void handleRollback(row)}
                        >
                          {busyRev === row.envelope.revision
                            ? "Restoring…"
                            : "Rollback"}
                        </button>
                      </>
                    ) : null}
                  </div>
                </div>
                {expanded && row.data ? (
                  <div className="mt-2.5 space-y-1 rounded-xl border border-blue-border bg-ice p-3.5 text-xs text-ink">
                    <div>
                      <span className="font-semibold text-muted">Summary:</span>{" "}
                      {itemSummary(row.data)}
                    </div>
                    {row.data.notes ? (
                      <div className="whitespace-pre-wrap">
                        <span className="font-semibold text-muted">Notes:</span>{" "}
                        {row.data.notes}
                      </div>
                    ) : null}
                    {row.data.kind.type === "login" && row.data.kind.password ? (
                      <div className="font-mono">
                        <span className="font-sans font-semibold text-muted">
                          Password:
                        </span>{" "}
                        {row.data.kind.password}
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
    </Modal>
  );
}
