import {
  useCallback,
  useEffect,
  useState,
  type ChangeEvent,
  type ReactNode,
} from "react";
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
import {
  IconArrowLeft,
  IconEdit,
  IconHistory,
  IconTrash,
  ItemBadge,
} from "./ItemBadge";
import { CopyButton, EntropyMeter, ErrorBanner, TotpWidget } from "./ui";
import { decryptAttachment, encryptAttachment, parseTotpInput } from "../wasm";

function FieldCard({
  title,
  children,
}: {
  title?: string;
  children: ReactNode;
}) {
  return (
    <div className="overflow-hidden rounded-2xl border border-hairline bg-canvas shadow-[0_1px_2px_rgba(26,27,36,0.04),0_6px_20px_rgba(35,69,230,0.04)]">
      {title ? (
        <div className="border-b border-hairline bg-page/60 px-4 py-2">
          <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
            {title}
          </h3>
        </div>
      ) : null}
      <div className="divide-y divide-hairline">{children}</div>
    </div>
  );
}

function SecretRow({
  label,
  value,
  mono = true,
  visibleTail = 0,
  children,
}: {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
  visibleTail?: number;
  children?: ReactNode;
}) {
  const [revealed, setRevealed] = useState(false);
  if (!value) return null;
  return (
    <div className="px-4 py-3 transition-colors hover:bg-page/40">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="text-[11.5px] font-medium text-muted">{label}</div>
          <div
            className={`mt-0.5 break-all text-sm text-ink ${
              mono ? "font-mono" : ""
            }`}
          >
            {revealed ? value : maskSecret(value, visibleTail)}
          </div>
        </div>
        <div className="flex shrink-0 gap-1.5">
          <button
            type="button"
            className={`${secondaryButtonClass} px-3 py-1 text-xs`}
            onClick={() => setRevealed((v) => !v)}
          >
            {revealed ? "Hide" : "Reveal"}
          </button>
          <CopyButton
            value={value}
            label={label}
            sensitive
            className={`${secondaryButtonClass} px-3 py-1 text-xs`}
          />
        </div>
      </div>
      {children}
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
    <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 transition-colors hover:bg-page/40">
      <div className="min-w-0 flex-1">
        <div className="text-[11.5px] font-medium text-muted">{label}</div>
        {isUrl && /^https?:\/\//i.test(value) ? (
          <a
            href={value}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-0.5 block break-all text-sm font-medium text-brand hover:underline"
          >
            {value}
          </a>
        ) : (
          <div
            className={`mt-0.5 break-all text-sm text-ink ${
              mono ? "font-mono" : ""
            }`}
          >
            {value}
          </div>
        )}
      </div>
      <CopyButton
        value={value}
        label={label}
        className={`${secondaryButtonClass} px-3 py-1 text-xs`}
      />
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
      <div className="bg-ice/60 px-4 py-3">
        <div className="mb-1.5 text-[11.5px] font-medium text-muted">
          {field.label}
        </div>
        {totpCfg ? (
          <TotpWidget config={totpCfg} />
        ) : totpError ? (
          <span className="text-xs text-danger">{totpError}</span>
        ) : (
          <span className="text-xs text-muted">Loading…</span>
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

function AttachmentsCard(props: {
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
    <div className="overflow-hidden rounded-2xl border border-hairline bg-canvas shadow-[0_1px_2px_rgba(26,27,36,0.04),0_6px_20px_rgba(35,69,230,0.04)]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline bg-page/60 px-4 py-2.5">
        <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
          Attachments ({attachments.length})
        </h3>
        <label
          className={`${secondaryButtonClass} cursor-pointer px-3 py-1 text-xs ${
            busy ? "pointer-events-none opacity-60" : ""
          }`}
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

      <div className="p-4">
        {error ? (
          <div className="mb-3">
            <ErrorBanner message={error} />
          </div>
        ) : null}

        {loading && attachments.length === 0 ? (
          <p className="text-xs text-muted">Loading attachments…</p>
        ) : attachments.length === 0 ? (
          <p className="rounded-xl border border-dashed border-hairline bg-ice/60 px-3.5 py-3 text-xs text-muted">
            No encrypted attachments yet. Filenames and contents are encrypted
            end-to-end with this item&apos;s key.
          </p>
        ) : (
          <ul className="divide-y divide-hairline overflow-hidden rounded-xl border border-hairline bg-page">
            {attachments.map((att) => {
              const ref = refById.get(att.id);
              return (
                <li
                  key={att.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium text-ink">
                      {ref?.filename ?? `attachment-${att.id.slice(0, 8)}`}
                    </div>
                    <div className="text-xs text-muted">
                      {formatBytes(att.size_bytes)} · kv {att.key_version}
                    </div>
                  </div>
                  <div className="flex shrink-0 gap-1.5">
                    <button
                      type="button"
                      className={`${secondaryButtonClass} px-3 py-1 text-xs`}
                      disabled={busy}
                      onClick={() => void handleDownload(att)}
                    >
                      Download
                    </button>
                    <button
                      type="button"
                      className={`${dangerButtonClass} px-3 py-1 text-xs`}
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
    </div>
  );
}

export function ItemDetail(props: {
  api: ApiClient;
  client: PasswowldClient;
  item: ItemEntry;
  vaultName: string;
  busy: boolean;
  onBack?: () => void;
  onEdit: () => void;
  onToggleFavorite: (data: ItemData) => void;
  onUpdateItem: (updated: ItemData) => Promise<void>;
  onOpenHistory: () => void;
  onDelete: () => void;
}) {
  const data = props.item.data;
  if (!data) {
    return (
      <section className="p-6">
        <div className="rounded-2xl border border-danger-border bg-danger-bg p-5 text-sm text-danger">
          Cannot decrypt item: {props.item.decryptError ?? "unknown error"}
        </div>
      </section>
    );
  }

  const hasLoginPrimary =
    data.kind.type === "login" &&
    Boolean(
      data.kind.username ||
        data.kind.email ||
        data.kind.password ||
        data.kind.totp,
    );
  const hasLoginWeb =
    data.kind.type === "login" &&
    (data.kind.urls.length > 0 || data.kind.passkeys.length > 0);

  const hasIdentityPersonal =
    data.kind.type === "identity" &&
    Boolean(
      data.kind.full_name ||
        data.kind.email ||
        data.kind.phone ||
        data.kind.company ||
        data.kind.birth_date,
    );
  const hasIdentityAddress =
    data.kind.type === "identity" &&
    Boolean(
      data.kind.address_line1 ||
        data.kind.address_line2 ||
        data.kind.city ||
        data.kind.state ||
        data.kind.postal_code ||
        data.kind.country,
    );
  const hasIdentityDocs =
    data.kind.type === "identity" &&
    Boolean(data.kind.passport_number || data.kind.license_number);

  return (
    <section aria-label="Item details" className="min-h-full bg-page">
      {/* Sticky Proton Pass-style detail header */}
      <div className="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-3 border-b border-hairline bg-canvas/95 px-5 py-3.5 backdrop-blur sm:px-6">
        <div className="flex min-w-0 items-center gap-3">
          {props.onBack ? (
            <button
              type="button"
              aria-label="Back to items"
              className="rounded-lg p-1.5 text-muted hover:bg-sky hover:text-ink md:hidden"
              onClick={props.onBack}
            >
              <IconArrowLeft />
            </button>
          ) : null}
          <ItemBadge kind={data.kind.type} title={data.title} size="lg" />
          <div className="min-w-0">
            <h2 className="truncate text-lg font-bold tracking-tight text-ink sm:text-xl">
              {data.title}
            </h2>
            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-muted">
              <span className="rounded-full border border-blue-border bg-brand-soft px-2 py-0.5 text-[11px] font-semibold text-brand">
                {props.vaultName}
              </span>
              <span className="rounded-full bg-ice px-2 py-0.5 text-[11px] font-medium text-muted">
                {itemKindLabel(data.kind.type)}
              </span>
              <span className="hidden sm:inline">
                · rev {props.item.envelope.revision} ·{" "}
                {new Date(data.updated_at).toLocaleString()}
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            className={`${secondaryButtonClass} px-3 py-1.5 text-xs`}
            disabled={props.busy}
            aria-pressed={data.favorite}
            onClick={() => props.onToggleFavorite(data)}
          >
            {data.favorite ? (
              <span className="mr-1 text-warn">★</span>
            ) : (
              <span className="mr-1">☆</span>
            )}
            {data.favorite ? "Starred" : "Star"}
          </button>
          <button
            type="button"
            className={`${secondaryButtonClass} gap-1.5 px-3 py-1.5 text-xs`}
            onClick={props.onOpenHistory}
          >
            <IconHistory />
            History
          </button>
          <button
            type="button"
            className={`${primaryButtonClass} gap-1.5 px-4 py-1.5 text-xs`}
            disabled={props.busy}
            onClick={props.onEdit}
          >
            <IconEdit />
            Edit
          </button>
          <button
            type="button"
            className={`${dangerButtonClass} gap-1.5 px-3 py-1.5 text-xs`}
            disabled={props.busy}
            onClick={props.onDelete}
          >
            <IconTrash className="h-3.5 w-3.5" />
            Trash
          </button>
        </div>
      </div>

      {/* Grouped field cards body */}
      <div className="mx-auto max-w-3xl space-y-4 p-5 sm:p-6">
        {data.tags.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {data.tags.map((tag) => (
              <span
                key={tag}
                className="rounded-full border border-hairline bg-canvas px-2.5 py-0.5 text-xs font-medium text-muted"
              >
                #{tag}
              </span>
            ))}
          </div>
        ) : null}

        {/* Login cards */}
        {data.kind.type === "login" ? (
          <>
            {hasLoginPrimary ? (
              <FieldCard>
                <TextRow label="Username" value={data.kind.username} />
                <TextRow label="Email" value={data.kind.email} />
                {data.kind.password ? (
                  <SecretRow label="Password" value={data.kind.password}>
                    <EntropyMeter password={data.kind.password} />
                  </SecretRow>
                ) : null}
                {data.kind.totp ? (
                  <div className="bg-ice/60 px-4 py-3">
                    <div className="mb-1.5 text-[11.5px] font-medium text-muted">
                      One-time password (TOTP)
                    </div>
                    <TotpWidget config={data.kind.totp} />
                  </div>
                ) : null}
              </FieldCard>
            ) : null}

            {hasLoginWeb ? (
              <FieldCard title="Websites & Passkeys">
                {data.kind.urls.map((u, idx) => (
                  <TextRow
                    key={`${u.uri}-${idx}`}
                    label={`Website (${u.match_mode})`}
                    value={u.uri}
                    isUrl
                  />
                ))}
                {data.kind.passkeys.length > 0 ? (
                  <div className="px-4 py-3">
                    <div className="text-[11.5px] font-medium text-muted">
                      Passkeys ({data.kind.passkeys.length})
                    </div>
                    <ul className="mt-2 space-y-1.5">
                      {data.kind.passkeys.map((pk) => (
                        <li
                          key={pk.credential_id}
                          className="flex flex-wrap items-center gap-2 rounded-xl border border-blue-border bg-ice px-3 py-2 text-xs text-ink"
                        >
                          <span className="inline-flex h-2 w-2 rounded-full bg-safe" />
                          <span className="font-semibold">{pk.rp_id}</span>
                          {pk.user_name ? (
                            <span className="text-muted">· {pk.user_name}</span>
                          ) : null}
                          <span className="rounded-full bg-canvas px-2 py-0.5 font-mono text-[11px] text-brand">
                            {pk.algorithm}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </FieldCard>
            ) : null}
          </>
        ) : null}

        {/* Secure note card */}
        {data.kind.type === "secure_note" ? (
          <div className="overflow-hidden rounded-2xl border border-hairline bg-canvas shadow-[0_1px_2px_rgba(26,27,36,0.04),0_6px_20px_rgba(35,69,230,0.04)]">
            <div className="flex items-center justify-between border-b border-hairline bg-page/60 px-4 py-2.5">
              <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                Secure note
              </h3>
              <CopyButton
                value={data.kind.body_markdown}
                label="note body"
                sensitive
                className={`${secondaryButtonClass} px-3 py-1 text-xs`}
              />
            </div>
            <pre className="whitespace-pre-wrap break-words p-5 font-sans text-sm leading-relaxed text-ink">
              {data.kind.body_markdown}
            </pre>
          </div>
        ) : null}

        {/* Card details */}
        {data.kind.type === "card" ? (
          <FieldCard title="Card details">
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
          </FieldCard>
        ) : null}

        {/* Identity cards */}
        {data.kind.type === "identity" ? (
          <>
            {hasIdentityPersonal ? (
              <FieldCard title="Personal information">
                <TextRow label="Full name" value={data.kind.full_name} />
                <TextRow label="Email" value={data.kind.email} />
                <TextRow label="Phone" value={data.kind.phone} />
                <TextRow label="Company" value={data.kind.company} />
                <TextRow label="Birth date" value={data.kind.birth_date} />
              </FieldCard>
            ) : null}
            {hasIdentityAddress ? (
              <FieldCard title="Address">
                <TextRow
                  label="Address line 1"
                  value={data.kind.address_line1}
                />
                <TextRow
                  label="Address line 2"
                  value={data.kind.address_line2}
                />
                <TextRow label="City" value={data.kind.city} />
                <TextRow label="State / Province" value={data.kind.state} />
                <TextRow label="Postal code" value={data.kind.postal_code} />
                <TextRow label="Country" value={data.kind.country} />
              </FieldCard>
            ) : null}
            {hasIdentityDocs ? (
              <FieldCard title="Identification">
                <SecretRow
                  label="Passport number"
                  value={data.kind.passport_number}
                />
                <SecretRow
                  label="License number"
                  value={data.kind.license_number}
                />
              </FieldCard>
            ) : null}
          </>
        ) : null}

        {/* SSH Key card */}
        {data.kind.type === "ssh_key" ? (
          <FieldCard title="SSH key">
            <TextRow label="Fingerprint" value={data.kind.fingerprint} mono />
            <TextRow label="Public key" value={data.kind.public_key} mono />
            <SecretRow
              label="Private key (PEM)"
              value={data.kind.private_key_pem}
            />
            <SecretRow label="Passphrase" value={data.kind.passphrase} />
          </FieldCard>
        ) : null}

        {/* API Credential card */}
        {data.kind.type === "api_credential" ? (
          <FieldCard title="API credential">
            <TextRow label="Service" value={data.kind.service} />
            <TextRow label="Endpoint" value={data.kind.endpoint} isUrl />
            <TextRow label="API key" value={data.kind.key} mono />
            <SecretRow label="API secret" value={data.kind.secret} />
          </FieldCard>
        ) : null}

        {/* Custom fields card */}
        {data.custom_fields.length > 0 ? (
          <FieldCard title="Custom fields">
            {data.custom_fields.map((cf) => (
              <CustomFieldRow key={cf.id} field={cf} />
            ))}
          </FieldCard>
        ) : null}

        {/* Notes card */}
        {data.notes ? (
          <div className="overflow-hidden rounded-2xl border border-hairline bg-canvas shadow-[0_1px_2px_rgba(26,27,36,0.04),0_6px_20px_rgba(35,69,230,0.04)]">
            <div className="border-b border-hairline bg-page/60 px-4 py-2">
              <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">
                Notes
              </h3>
            </div>
            <p className="whitespace-pre-wrap break-words px-4 py-3.5 text-sm leading-relaxed text-ink">
              {data.notes}
            </p>
          </div>
        ) : null}

        {/* Encrypted attachments card */}
        <AttachmentsCard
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
