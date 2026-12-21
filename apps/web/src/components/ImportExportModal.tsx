import { useState, type ChangeEvent } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import type { ApiClient } from "../api";
import type {
  ExportFormatId,
  ImportFormatId,
  ImportResult,
  ItemEntry,
  VaultEntry,
} from "../types";
import {
  downloadBytes,
  errorMessage,
  inputClass,
  primaryButtonClass,
} from "../utils";
import {
  exportVaultData,
  importVaultData,
  nowRfc3339,
  parseWasmJson,
} from "../wasm";
import { ErrorBanner, Field, Modal, NoticeBanner } from "./ui";

const IMPORT_FORMATS: { value: ImportFormatId; label: string; accept: string }[] = [
  { value: "passwowld_encrypted", label: "Passwowld encrypted backup (.pwld)", accept: ".pwld,.json" },
  { value: "keepass_kdbx", label: "KeePass (.kdbx v3/v4)", accept: ".kdbx" },
  { value: "passwowld_json", label: "Passwowld JSON (.json)", accept: ".json" },
  { value: "browser_csv", label: "Browser CSV (Chrome / Firefox / Edge / Safari)", accept: ".csv" },
  { value: "onepassword_1pux", label: "1Password (.1pux)", accept: ".1pux,.zip" },
  { value: "bitwarden_json", label: "Bitwarden / Vaultwarden JSON (.json)", accept: ".json" },
  { value: "proton_pass_json", label: "Proton Pass (.zip / .json)", accept: ".zip,.json" },
];

const EXPORT_FORMATS: { value: ExportFormatId; label: string; ext: string; mime: string }[] = [
  { value: "passwowld_encrypted", label: "Passwowld encrypted backup (.pwld)", ext: "pwld", mime: "application/octet-stream" },
  { value: "keepass_kdbx", label: "KeePass (.kdbx v4 encrypted)", ext: "kdbx", mime: "application/octet-stream" },
  { value: "passwowld_json", label: "Passwowld plaintext JSON (.json)", ext: "json", mime: "application/json" },
  { value: "browser_csv", label: "Browser CSV (.csv, logins only)", ext: "csv", mime: "text/csv" },
];

function requiresPassword(format: ImportFormatId | ExportFormatId): boolean {
  return format === "passwowld_encrypted" || format === "keepass_kdbx";
}

export function ImportExportModal(props: {
  api: ApiClient;
  client: PasswowldClient;
  vaults: VaultEntry[];
  items: ItemEntry[];
  onImported: () => void;
  onClose: () => void;
}) {
  const [tab, setTab] = useState<"import" | "export">("import");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Import state
  const [importFormat, setImportFormat] = useState<ImportFormatId>("bitwarden_json");
  const [importPassword, setImportPassword] = useState("");
  const [fileBytes, setFileBytes] = useState<Uint8Array | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [preview, setPreview] = useState<ImportResult | null>(null);

  // Export state
  const [exportFormat, setExportFormat] = useState<ExportFormatId>("passwowld_encrypted");
  const [exportPassword, setExportPassword] = useState("");

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setPreview(null);
    setError(null);
    setNotice(null);
    setFileName(file.name);
    if (file.name.endsWith(".pwld")) setImportFormat("passwowld_encrypted");
    else if (file.name.endsWith(".kdbx")) setImportFormat("keepass_kdbx");
    else if (file.name.endsWith(".1pux")) setImportFormat("onepassword_1pux");
    else if (file.name.endsWith(".csv")) setImportFormat("browser_csv");
    void file.arrayBuffer().then((buf) => {
      setFileBytes(new Uint8Array(buf));
    });
  };

  const handlePreviewImport = async () => {
    if (!fileBytes) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await importVaultData(
        importFormat,
        fileBytes,
        requiresPassword(importFormat) ? importPassword : undefined,
      );
      setPreview(result);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCommitImport = async () => {
    if (!preview) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const vaultKeyByOldId = new Map<
        string,
        { newId: string; wrappedVaultKeyB64: string }
      >();

      // Create each imported vault (re-encrypted under the current account key).
      for (const v of preview.vaults) {
        const req = parseWasmJson<Record<string, unknown>>(
          props.client.create_vault(v.name || "Imported", nowRfc3339()),
        );
        const created = await props.api.createVault(req);
        vaultKeyByOldId.set(v.id, {
          newId: created.id,
          wrappedVaultKeyB64: created.wrapped_vault_key_b64,
        });
      }

      // Fallback vault if an item references a missing vault id.
      let fallbackVault =
        props.vaults[0]
          ? {
              newId: props.vaults[0].envelope.id,
              wrappedVaultKeyB64: props.vaults[0].envelope.wrapped_vault_key_b64,
            }
          : null;

      let uploaded = 0;
      for (const item of preview.items) {
        let target = vaultKeyByOldId.get(item.vault_id);
        if (!target) {
          if (!fallbackVault) {
            const req = parseWasmJson<Record<string, unknown>>(
              props.client.create_vault("Imported", nowRfc3339()),
            );
            const created = await props.api.createVault(req);
            fallbackVault = {
              newId: created.id,
              wrappedVaultKeyB64: created.wrapped_vault_key_b64,
            };
          }
          target = fallbackVault;
        }
        const payload = {
          ...item,
          id: "00000000-0000-0000-0000-000000000000",
          vault_id: target.newId,
        };
        const req = parseWasmJson<Record<string, unknown>>(
          props.client.create_item(
            JSON.stringify(payload),
            target.wrappedVaultKeyB64,
            nowRfc3339(),
          ),
        );
        await props.api.createItem(target.newId, req);
        uploaded += 1;
      }

      setNotice(
        `Imported ${preview.vaults.length} vault(s) and ${uploaded} item(s).`,
      );
      setPreview(null);
      setFileBytes(null);
      setFileName(null);
      props.onImported();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      if (requiresPassword(exportFormat) && exportPassword.length < 8) {
        throw new Error(
          `Use a password of at least 8 characters for encrypted .${exportFormat === "keepass_kdbx" ? "kdbx" : "pwld"} export.`,
        );
      }
      const vaults = props.vaults
        .map((v) => v.metadata)
        .filter((v): v is NonNullable<typeof v> => v !== null);
      const items = props.items
        .map((i) => i.data)
        .filter((i): i is NonNullable<typeof i> => i !== null);

      const bytes = await exportVaultData(
        exportFormat,
        vaults,
        items,
        requiresPassword(exportFormat) ? exportPassword : undefined,
      );
      const fmt = EXPORT_FORMATS.find((f) => f.value === exportFormat)!;
      const stamp = new Date().toISOString().slice(0, 10);
      downloadBytes(`passwowld-export-${stamp}.${fmt.ext}`, bytes, fmt.mime);
      setNotice(`Exported ${items.length} item(s) as .${fmt.ext}.`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Import & Export"
      onClose={props.onClose}
      maxWidthClass="max-w-xl"
    >
      <div className="mb-4 grid grid-cols-2 rounded-lg bg-surface p-0.5">
        {(["import", "export"] as const).map((t) => (
          <button
            key={t}
            type="button"
            className={
              tab === t
                ? "rounded-md bg-canvas px-3 py-1.5 text-[13px] font-medium text-ink shadow-[0_1px_2px_rgba(15,23,42,0.06)] transition-colors duration-150"
                : "rounded-md px-3 py-1.5 text-[13px] font-medium text-muted transition-colors duration-150 hover:text-ink"
            }
            onClick={() => {
              setTab(t);
              setError(null);
              setNotice(null);
            }}
          >
            {t === "import" ? "Import" : "Export"}
          </button>
        ))}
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

      {tab === "import" ? (
        <div className="space-y-4">
          <Field id="import-format" label="Source format">
            <select
              id="import-format"
              className={inputClass}
              value={importFormat}
              onChange={(e) => {
                setImportFormat(e.target.value as ImportFormatId);
                setPreview(null);
              }}
            >
              {IMPORT_FORMATS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
          </Field>

          <Field id="import-file" label="Select export file">
            <input
              id="import-file"
              type="file"
              accept={
                IMPORT_FORMATS.find((f) => f.value === importFormat)?.accept
              }
              onChange={handleFileChange}
              className="block w-full text-sm text-muted file:mr-3 file:rounded-lg file:border file:border-hairline file:bg-canvas file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-ink hover:file:bg-badge"
            />
            {fileName ? (
              <p className="mt-1.5 text-xs text-muted">
                Loaded: <span className="font-medium text-ink">{fileName}</span> ({fileBytes?.byteLength ?? 0} bytes)
              </p>
            ) : null}
          </Field>

          {requiresPassword(importFormat) ? (
            <Field
              id="import-password"
              label={
                importFormat === "keepass_kdbx"
                  ? "KeePass master password"
                  : "Backup password"
              }
            >
              <input
                id="import-password"
                type="password"
                className={inputClass}
                value={importPassword}
                onChange={(e) => setImportPassword(e.target.value)}
              />
            </Field>
          ) : null}

          <p className="rounded-lg bg-page px-3 py-2 text-xs text-muted">
            Parsing runs entirely inside WASM on this device. Your file never
            leaves the browser in plaintext.
          </p>

          {!preview ? (
            <button
              type="button"
              className={primaryButtonClass}
              disabled={!fileBytes || busy}
              onClick={() => void handlePreviewImport()}
            >
              {busy ? "Parsing…" : "Preview import"}
            </button>
          ) : (
            <div className="space-y-3 rounded-lg border border-hairline bg-page p-4 text-sm text-ink">
              <div>
                Ready to import{" "}
                <strong>{preview.vaults.length} vault(s)</strong> and{" "}
                <strong>{preview.items.length} item(s)</strong>
                {preview.skipped > 0 ? ` (${preview.skipped} skipped)` : ""}.
              </div>
              {preview.warnings.length > 0 ? (
                <ul className="list-disc space-y-0.5 pl-5 text-xs text-warn">
                  {preview.warnings.slice(0, 8).map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                  {preview.warnings.length > 8 ? (
                    <li>…and {preview.warnings.length - 8} more warnings</li>
                  ) : null}
                </ul>
              ) : null}
              <button
                type="button"
                className={primaryButtonClass}
                disabled={busy || preview.items.length === 0}
                onClick={() => void handleCommitImport()}
              >
                {busy ? "Encrypting & uploading…" : "Encrypt & import all"}
              </button>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <Field id="export-format" label="Export format">
            <select
              id="export-format"
              className={inputClass}
              value={exportFormat}
              onChange={(e) =>
                setExportFormat(e.target.value as ExportFormatId)
              }
            >
              {EXPORT_FORMATS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
          </Field>

          {requiresPassword(exportFormat) ? (
            <Field
              id="export-password"
              label={
                exportFormat === "keepass_kdbx"
                  ? "KeePass master password"
                  : "Backup password"
              }
              hint={
                exportFormat === "keepass_kdbx"
                  ? "Used to encrypt the KeePass KDBX v4 database with Argon2id + ChaCha20."
                  : "Used to encrypt the .pwld backup with Argon2id + XChaCha20-Poly1305."
              }
            >
              <input
                id="export-password"
                type="password"
                className={inputClass}
                value={exportPassword}
                onChange={(e) => setExportPassword(e.target.value)}
                autoComplete="new-password"
              />
            </Field>
          ) : (
            <div className="rounded-xl border border-warn-border bg-warn-bg px-3.5 py-2.5 text-xs text-warn">
              Warning: plaintext exports are NOT encrypted. Delete the file
              after moving it or prefer encrypted <code>.pwld</code> backups.
            </div>
          )}

          <button
            type="button"
            className={primaryButtonClass}
            disabled={busy}
            onClick={() => void handleExport()}
          >
            {busy ? "Generating export…" : "Download export"}
          </button>
        </div>
      )}
    </Modal>
  );
}
