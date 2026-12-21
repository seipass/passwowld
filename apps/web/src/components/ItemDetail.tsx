import { useCallback, useEffect, useState, type ChangeEvent } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import type { ApiClient } from "../api";
import type {
  AttachmentMetadataResponse,
  AttachmentRef,
  CustomField,
  ItemData,
  ItemEntry,
} from "../types";
import {
  dangerButtonClass,
  downloadBytes,
  errorMessage,
  itemKindLabel,
  maskSecret,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
import { CopyButton, EntropyMeter, ErrorBanner, TotpWidget } from "./ui";
import { decryptAttachment, encryptAttachment, parseTotpInput } from "../wasm";

function SecretRow({
  label,
  value,
  mono = true,
  visibleTail = 0,
}: {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
  visibleTail?: number;
}) {
  const [revealed, setRevealed] = useState(false);
  if (!value) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-100 py-2">
      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium text-neutral-500">{label}</div>
        <div
          className={`mt-0.5 break-all text-sm text-neutral-900 ${
            mono ? "font-mono" : ""
          }`}
        >
          {revealed ? value : maskSecret(value, visibleTail)}
        </div>
      </div>
      <div className="flex shrink-0 gap-1">
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => setRevealed((v) => !v)}
        >
          {revealed ? "Hide" : "Reveal"}
        </button>
        <CopyButton value={value} label={label} sensitive />
      </div>
    </div>
  );
}

function TextRow({
  label,
  value,
  mono = false,
  isUrl = false,
}: {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
  isUrl?: boolean;
}) {
  if (!value) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-100 py-2">
      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium text-neutral-500">{label}</div>
        {isUrl && /^https?:\/\//i.test(value) ? (
          <a
            href={value}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-0.5 block break-all text-sm text-blue-700 hover:underline"
          >
            {value}
          </a>
        ) : (
          <div
            className={`mt-0.5 break-all text-sm text-neutral-900 ${
              mono ? "font-mono" : ""
            }`}
          >
            {value}
          </div>
        )}
      </div>
      <CopyButton value={value} label={label} />
    </div>
  );
}

function CustomFieldRow({ field }: { field: CustomField }) {
  const [totpCfg, setTotpCfg] = useState<
    import("../types").TotpConfig | null
  >(null);
  const [totpError, setTotpError] = useState<string | null>(null);

  if (field.kind === "hidden") {
    return <SecretRow label={field.label} value={field.value} />;
  }
  if (field.kind === "totp") {
    if (!totpCfg && !totpError) {
      void parseTotpInput(field.value)
        .then(setTotpCfg)
        .catch((err: unknown) =>
          setTotpError(err instanceof Error ? err.message : String(err)),
        );
    }
    return (
      <div className="border-b border-neutral-100 py-2">
        <div className="mb-1 text-xs font-medium text-neutral-500">
          {field.label}
        </div>
        {totpCfg ? (
          <TotpWidget config={totpCfg} />
        ) : totpError ? (
          <span className="text-xs text-red-700">{totpError}</span>
        ) : (
          <span className="text-xs text-neutral-500">Loading…</span>
        )}
      </div>
    );
  }
  return (
    <TextRow
      label={field.label}
      value={field.value}
      isUrl={field.kind === "url"}
    />
  );
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function AttachmentsSection(props: {
  api: ApiClient;
  client: PasswowldClient;
  item: ItemEntry;
  data: ItemData;
  onUpdateItem: (updated: ItemData) => Promise<void>;
}) {
  const [attachments, setAttachments] = useState<AttachmentMetadataResponse[]>(
    [],
  );
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const vaultId = props.item.envelope.vault_id;
  const itemId = props.item.envelope.id;
  const wrappedItemKeyB64 = props.item.envelope.wrapped_item_key_b64;

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const res = await props.api.listAttachments(vaultId, itemId);
      setAttachments(res.attachments);
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [props.api, vaultId, itemId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const refById = new Map(props.data.attachments.map((r) => [r.id, r]));

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const plaintext = new Uint8Array(await file.arrayBuffer());
      const attachmentId = crypto.randomUUID();
      const keyVersion = props.item.envelope.key_version;
      const uploadReq = encryptAttachment(
        props.client,
        vaultId,
        itemId,
        wrappedItemKeyB64,
        attachmentId,
        keyVersion,
        plaintext,
      );
      await props.api.uploadAttachment(vaultId, itemId, uploadReq);

      const newRef: AttachmentRef = {
        id: attachmentId,
        filename: file.name,
        content_type: file.type || "application/octet-stream",
        size_bytes: uploadReq.size_bytes,
        sha256_b64: uploadReq.sha256_b64,
      };
      await props.onUpdateItem({
        ...props.data,
        attachments: [...props.data.attachments, newRef],
      });
      await refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDownload = async (meta: AttachmentMetadataResponse) => {
    setBusy(true);
    setError(null);
    try {
      const downloaded = await props.api.downloadAttachment(
        vaultId,
        itemId,
        meta.id,
      );
      const plaintext = decryptAttachment(
        props.client,
        vaultId,
        itemId,
        wrappedItemKeyB64,
        meta.id,
        downloaded.key_version,
        downloaded.ciphertext_b64,
        downloaded.sha256_b64,
      );
      const ref = refById.get(meta.id);
      downloadBytes(
        ref?.filename ?? `attachment-${meta.id.slice(0, 8)}.bin`,
        plaintext,
        ref?.content_type ?? "application/octet-stream",
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (meta: AttachmentMetadataResponse) => {
    const ref = refById.get(meta.id);
    const label = ref?.filename ?? `attachment-${meta.id.slice(0, 8)}`;
    if (!window.confirm(`Delete attachment "${label}"?`)) return;
    setBusy(true);
    setError(null);
    try {
      await props.api.deleteAttachment(vaultId, itemId, meta.id);
      if (ref) {
        await props.onUpdateItem({
          ...props.data,
          attachments: props.data.attachments.filter((r) => r.id !== meta.id),
        });
      }
      await refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mt-4 border-t border-neutral-100 pt-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-neutral-500">
          Attachments ({attachments.length})
        </h3>
        <label
          className={`${secondaryButtonClass} cursor-pointer ${busy ? "pointer-events-none opacity-60" : ""}`}
        >
          <span>{busy ? "Working…" : "Upload encrypted file"}</span>
          <input
            type="file"
            className="hidden"
            disabled={busy}
            onChange={(e) => void handleUpload(e)}
          />
        </label>
      </div>

      {error ? (
        <div className="mb-2">
          <ErrorBanner message={error} />
        </div>
      ) : null}

      {loading && attachments.length === 0 ? (
        <p className="text-xs text-neutral-500">Loading attachments…</p>
      ) : attachments.length === 0 ? (
        <p className="text-xs text-neutral-500">
          No encrypted attachments yet. Filenames and contents are encrypted
          end-to-end with this item&apos;s key.
        </p>
      ) : (
        <ul className="divide-y divide-neutral-100 rounded-md border border-neutral-200">
          {attachments.map((att) => {
            const ref = refById.get(att.id);
            return (
              <li
                key={att.id}
                className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium text-neutral-900">
                    {ref?.filename ?? `attachment-${att.id.slice(0, 8)}`}
                  </div>
                  <div className="text-xs text-neutral-500">
                    {formatBytes(att.size_bytes)} · kv {att.key_version}
                  </div>
                </div>
                <div className="flex shrink-0 gap-1">
                  <button
                    type="button"
                    className={secondaryButtonClass}
                    disabled={busy}
                    onClick={() => void handleDownload(att)}
                  >
                    Download
                  </button>
                  <button
                    type="button"
                    className={dangerButtonClass}
                    disabled={busy}
                    onClick={() => void handleDelete(att)}
                  >
                    Delete
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

export function ItemDetail(props: {
  api: ApiClient;
  client: PasswowldClient;
  item: ItemEntry;
  vaultName: string;
  busy: boolean;
  onEdit: () => void;
  onToggleFavorite: (data: ItemData) => void;
  onUpdateItem: (updated: ItemData) => Promise<void>;
  onOpenHistory: () => void;
  onDelete: () => void;
}) {
  const data = props.item.data;
  if (!data) {
    return (
      <section className="rounded-lg border border-neutral-200 bg-white p-5 shadow-sm">
        <p className="text-sm text-red-700">
          Cannot decrypt item: {props.item.decryptError ?? "unknown error"}
        </p>
      </section>
    );
  }

  return (
    <section
      aria-label="Item details"
      className="rounded-lg border border-neutral-200 bg-white p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-neutral-200 pb-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="truncate text-lg font-semibold text-neutral-900">
              {data.title}
            </h2>
            <span className="rounded bg-neutral-100 px-2 py-0.5 text-xs font-medium text-neutral-600">
              {itemKindLabel(data.kind.type)}
            </span>
          </div>
          <p className="mt-1 text-xs text-neutral-500">
            {props.vaultName} · rev {props.item.envelope.revision} · updated{" "}
            {new Date(data.updated_at).toLocaleString()}
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5">
          <button
            type="button"
            className={secondaryButtonClass}
            disabled={props.busy}
            aria-pressed={data.favorite}
            onClick={() => props.onToggleFavorite(data)}
          >
            {data.favorite ? "★ Starred" : "☆ Star"}
          </button>
          <button
            type="button"
            className={secondaryButtonClass}
            onClick={props.onOpenHistory}
          >
            History
          </button>
          <button
            type="button"
            className={primaryButtonClass}
            disabled={props.busy}
            onClick={props.onEdit}
          >
            Edit
          </button>
          <button
            type="button"
            className={dangerButtonClass}
            disabled={props.busy}
            onClick={props.onDelete}
          >
            Trash
          </button>
        </div>
      </div>

      {data.tags.length > 0 ? (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {data.tags.map((tag) => (
            <span
              key={tag}
              className="rounded-full bg-neutral-100 px-2.5 py-0.5 text-xs text-neutral-700"
            >
              #{tag}
            </span>
          ))}
        </div>
      ) : null}

      <div className="mt-4">
        {data.kind.type === "login" ? (
          <div>
            <TextRow label="Username" value={data.kind.username} />
            <TextRow label="Email" value={data.kind.email} />
            {data.kind.password ? (
              <div>
                <SecretRow label="Password" value={data.kind.password} />
                <div className="pb-2">
                  <EntropyMeter password={data.kind.password} />
                </div>
              </div>
            ) : null}
            {data.kind.totp ? (
              <div className="border-b border-neutral-100 py-3">
                <div className="mb-1 text-xs font-medium text-neutral-500">
                  One-time password (TOTP)
                </div>
                <TotpWidget config={data.kind.totp} />
              </div>
            ) : null}
            {data.kind.urls.map((u, idx) => (
              <TextRow
                key={`${u.uri}-${idx}`}
                label={`Website (${u.match_mode})`}
                value={u.uri}
                isUrl
              />
            ))}
            {data.kind.passkeys.length > 0 ? (
              <div className="border-b border-neutral-100 py-2">
                <div className="text-xs font-medium text-neutral-500">
                  Passkeys ({data.kind.passkeys.length})
                </div>
                <ul className="mt-1 space-y-1">
                  {data.kind.passkeys.map((pk) => (
                    <li
                      key={pk.credential_id}
                      className="rounded bg-neutral-50 px-2.5 py-1.5 text-xs text-neutral-700"
                    >
                      <span className="font-medium">{pk.rp_id}</span>
                      {pk.user_name ? ` · ${pk.user_name}` : ""} ·{" "}
                      <span className="font-mono">{pk.algorithm}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : null}

        {data.kind.type === "secure_note" ? (
          <div className="rounded-md bg-neutral-50 p-3">
            <div className="mb-1 flex items-center justify-between">
              <span className="text-xs font-medium text-neutral-500">
                Secure note
              </span>
              <CopyButton
                value={data.kind.body_markdown}
                label="note body"
                sensitive
              />
            </div>
            <pre className="whitespace-pre-wrap break-words font-sans text-sm text-neutral-900">
              {data.kind.body_markdown}
            </pre>
          </div>
        ) : null}

        {data.kind.type === "card" ? (
          <div>
            <TextRow label="Cardholder name" value={data.kind.cardholder_name} />
            <TextRow label="Brand" value={data.kind.brand} />
            <SecretRow
              label="Card number"
              value={data.kind.number}
              visibleTail={4}
            />
            {data.kind.exp_month || data.kind.exp_year ? (
              <TextRow
                label="Expiration"
                value={`${String(data.kind.exp_month ?? "").padStart(2, "0")}/${data.kind.exp_year ?? ""}`}
                mono
              />
            ) : null}
            <SecretRow label="CVV" value={data.kind.cvv} />
            <SecretRow label="PIN" value={data.kind.pin} />
          </div>
        ) : null}

        {data.kind.type === "identity" ? (
          <div>
            <TextRow label="Full name" value={data.kind.full_name} />
            <TextRow label="Email" value={data.kind.email} />
            <TextRow label="Phone" value={data.kind.phone} />
            <TextRow label="Company" value={data.kind.company} />
            <TextRow label="Birth date" value={data.kind.birth_date} />
            <TextRow label="Address line 1" value={data.kind.address_line1} />
            <TextRow label="Address line 2" value={data.kind.address_line2} />
            <TextRow label="City" value={data.kind.city} />
            <TextRow label="State / Province" value={data.kind.state} />
            <TextRow label="Postal code" value={data.kind.postal_code} />
            <TextRow label="Country" value={data.kind.country} />
            <SecretRow label="Passport number" value={data.kind.passport_number} />
            <SecretRow label="License number" value={data.kind.license_number} />
          </div>
        ) : null}

        {data.kind.type === "ssh_key" ? (
          <div>
            <TextRow label="Fingerprint" value={data.kind.fingerprint} mono />
            <TextRow label="Public key" value={data.kind.public_key} mono />
            <SecretRow
              label="Private key (PEM)"
              value={data.kind.private_key_pem}
            />
            <SecretRow label="Passphrase" value={data.kind.passphrase} />
          </div>
        ) : null}

        {data.kind.type === "api_credential" ? (
          <div>
            <TextRow label="Service" value={data.kind.service} />
            <TextRow label="Endpoint" value={data.kind.endpoint} isUrl />
            <TextRow label="API key" value={data.kind.key} mono />
            <SecretRow label="API secret" value={data.kind.secret} />
          </div>
        ) : null}

        {data.custom_fields.length > 0 ? (
          <div className="mt-4">
            <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-neutral-500">
              Custom fields
            </h3>
            {data.custom_fields.map((cf) => (
              <CustomFieldRow key={cf.id} field={cf} />
            ))}
          </div>
        ) : null}

        {data.notes ? (
          <div className="mt-4">
            <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-neutral-500">
              Notes
            </h3>
            <p className="whitespace-pre-wrap break-words rounded-md bg-neutral-50 p-3 text-sm text-neutral-800">
              {data.notes}
            </p>
          </div>
        ) : null}

        <AttachmentsSection
          api={props.api}
          client={props.client}
          item={props.item}
          data={data}
          onUpdateItem={props.onUpdateItem}
        />
      </div>
    </section>
  );
}
