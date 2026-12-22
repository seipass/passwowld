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
  TotpConfig,
} from "../types";
import {
  cardClass,
  copyToClipboard,
  downloadBytes,
  errorMessage,
  ghostButtonClass,
  ghostDangerButtonClass,
  itemKindLabel,
  maskSecret,
  sectionKickerClass,
} from "../utils";
import {
  IconArrowLeft,
  IconEdit,
  IconHistory,
  IconStar,
  IconTrash,
  ItemBadge,
} from "./ItemBadge";
import { CopyButton, EntropyMeter, ErrorBanner, TotpWidget } from "./ui";
import { decryptAttachment, encryptAttachment, parseTotpInput } from "../wasm";

function FieldSection({
  title,
  children,
}: {
  title?: string;
  children: ReactNode;
}) {
  return (
    <div>
      {title ? (
        <h3 className={`mb-2 px-1 ${sectionKickerClass}`}>{title}</h3>
      ) : null}
      <div className={`${cardClass} divide-y divide-hairline-subtle overflow-hidden`}>
        {children}
      </div>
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
  const [copied, setCopied] = useState(false);
  if (!value) return null;

  const handleRowCopy = () => {
    void copyToClipboard(value, true, label).then((ok) => {
      if (ok) {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }
    });
  };

  return (
    <div
      role="button"
      tabIndex={0}
      title={`Click to copy ${label}`}
      onClick={handleRowCopy}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          handleRowCopy();
        }
      }}
      className="group cursor-pointer px-4 py-3.5 transition-colors hover:bg-page/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-owl/25"
    >
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0 flex-1">
          <div className="text-xs text-muted">{label}</div>
          <div
            className={`mt-1 break-all text-sm ${
              copied ? "text-safe" : "text-ink"
            } ${mono ? "font-mono" : ""}`}
          >
            {revealed ? value : maskSecret(value, visibleTail)}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-0.5 pt-1">
          <button
            type="button"
            className={ghostButtonClass}
            onClick={(e) => {
              e.stopPropagation();
              setRevealed((v) => !v);
            }}
          >
            {revealed ? "Hide" : "Reveal"}
          </button>
          <span
            className={`${ghostButtonClass} ${
              copied ? "text-safe" : "text-muted group-hover:text-ink"
            }`}
          >
            {copied ? "Copied" : "Copy"}
          </span>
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
  const [copied, setCopied] = useState(false);
  if (!value) return null;

  const isExternalLink = isUrl && /^https?:\/\//i.test(value);
  const handleRowCopy = () => {
    void copyToClipboard(value, false, label).then((ok) => {
      if (ok) {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }
    });
  };

  return (
    <div
      role="button"
      tabIndex={0}
      title={`Click to copy ${label}`}
      onClick={handleRowCopy}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          handleRowCopy();
        }
      }}
      className="group flex cursor-pointer items-start justify-between gap-4 px-4 py-3.5 transition-colors hover:bg-page/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-owl/25"
    >
      <div className="min-w-0 flex-1">
        <div className="text-xs text-muted">{label}</div>
        {isExternalLink ? (
          <a
            href={value}
            target="_blank"
            rel="noopener noreferrer"
            onClick={(e) => e.stopPropagation()}
            className="mt-1 inline-block break-all text-sm text-brand hover:underline"
          >
            {value}
          </a>
        ) : (
          <div
            className={`mt-1 break-all text-sm ${
              copied ? "text-safe" : "text-ink"
            } ${mono ? "font-mono" : ""}`}
          >
            {value}
          </div>
        )}
      </div>
      <div className="shrink-0 pt-1">
        <span
          className={`${ghostButtonClass} ${
            copied ? "text-safe" : "text-muted group-hover:text-ink"
          }`}
        >
          {copied ? "Copied" : "Copy"}
        </span>
      </div>
    </div>
  );
}

function CustomFieldRow({ field }: { field: CustomField }) {
  const [totpCfg, setTotpCfg] = useState<TotpConfig | null>(null);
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
      <div className="px-4 py-3.5">
        <div className="mb-1.5 text-xs text-muted">{field.label}</div>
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
    <div>
      <div className="mb-2 flex items-center justify-between gap-2 px-1">
        <h3 className={sectionKickerClass}>
          Attachments
          {attachments.length > 0 ? (
            <span className="ml-1.5 tabular-nums">{attachments.length}</span>
          ) : null}
        </h3>
        <label
          className={`${ghostButtonClass} cursor-pointer ${
            busy ? "pointer-events-none opacity-40" : ""
          }`}
        >
          <span>{busy ? "Uploading…" : "Attach file"}</span>
          <input
            type="file"
            className="hidden"
            disabled={busy}
            onChange={(e) => void handleUpload(e)}
          />
        </label>
      </div>

      {error ? (
        <div className="mb-3">
          <ErrorBanner message={error} />
        </div>
      ) : null}

      <div className={`${cardClass} overflow-hidden`}>
        {loading && attachments.length === 0 ? (
          <p className="px-4 py-3.5 text-xs text-muted">Loading…</p>
        ) : attachments.length === 0 ? (
          <p className="px-4 py-3.5 text-xs text-subtle">No attachments.</p>
        ) : (
          <ul className="divide-y divide-hairline-subtle">
            {attachments.map((att) => {
              const ref = refById.get(att.id);
              return (
                <li
                  key={att.id}
                  className="flex items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="min-w-0">
                    <div className="truncate text-sm text-ink">
                      {ref?.filename ?? `attachment-${att.id.slice(0, 8)}`}
                    </div>
                    <div className="text-xs tabular-nums text-subtle">
                      {formatBytes(att.size_bytes)}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-0.5">
                    <button
                      type="button"
                      className={ghostButtonClass}
                      disabled={busy}
                      onClick={() => void handleDownload(att)}
                    >
                      Download
                    </button>
                    <button
                      type="button"
                      className={ghostDangerButtonClass}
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
      <section className="px-6 py-8 sm:px-8">
        <div className="max-w-2xl rounded-lg border border-danger-border bg-danger-bg p-4 text-sm text-danger">
          Cannot decrypt item: {props.item.decryptError ?? "unknown error"}
        </div>
      </section>
    );
  }

  const hasLoginCredentials =
    data.kind.type === "login" &&
    Boolean(data.kind.username || data.kind.email || data.kind.password);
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
      {/* Crisp pure-white sticky top header */}
      <header className="sticky top-0 z-10 border-b border-hairline bg-canvas px-6 py-4 sm:px-8">
        <div className="mx-auto flex max-w-2xl flex-wrap items-center justify-between gap-4">
          <div className="flex min-w-0 items-center gap-3.5">
            {props.onBack ? (
              <button
                type="button"
                aria-label="Back to items"
                className="btn-tactile rounded-md p-1.5 text-muted hover:bg-badge hover:text-ink md:hidden"
                onClick={props.onBack}
              >
                <IconArrowLeft />
              </button>
            ) : null}
            <ItemBadge kind={data.kind.type} title={data.title} size="lg" />
            <div className="min-w-0">
              <h2 className="truncate text-[20px] font-semibold leading-snug tracking-tight text-ink">
                {data.title}
              </h2>
              <p className="mt-0.5 text-[13px] text-muted">
                {props.vaultName} · {itemKindLabel(data.kind.type)}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            <button
              type="button"
              className={`btn-tactile inline-flex h-8 w-8 items-center justify-center rounded-md ${
                data.favorite
                  ? "text-ink hover:bg-badge"
                  : "text-muted hover:bg-badge hover:text-ink"
              } disabled:opacity-40`}
              disabled={props.busy}
              aria-pressed={data.favorite}
              aria-label={data.favorite ? "Remove from favorites" : "Add to favorites"}
              title={data.favorite ? "Starred" : "Star"}
              onClick={() => props.onToggleFavorite(data)}
            >
              <IconStar className="h-4 w-4" filled={data.favorite} />
            </button>
            <button
              type="button"
              className="btn-tactile inline-flex h-8 w-8 items-center justify-center rounded-md text-muted hover:bg-badge hover:text-ink"
              aria-label="Revision history"
              title="History"
              onClick={props.onOpenHistory}
            >
              <IconHistory className="h-4 w-4" />
            </button>
            <button
              type="button"
              className="btn-tactile inline-flex h-8 w-8 items-center justify-center rounded-md text-muted hover:bg-danger-bg hover:text-danger disabled:opacity-40"
              disabled={props.busy}
              aria-label="Move to trash"
              title="Trash"
              onClick={props.onDelete}
            >
              <IconTrash className="h-4 w-4" />
            </button>
            <button
              type="button"
              className="btn-tactile ml-1.5 inline-flex h-8 items-center gap-1.5 rounded-lg bg-badge px-3 text-[13px] font-medium text-ink hover:bg-surface-hover disabled:opacity-40"
              disabled={props.busy}
              onClick={props.onEdit}
            >
              <IconEdit className="h-3.5 w-3.5" />
              Edit
            </button>
          </div>
        </div>
      </header>

      {/* Calm #F6F8FB backdrop with elevated white section cards */}
      <div className="mx-auto max-w-2xl space-y-5 px-6 py-6 sm:px-8">
        {/* Tags — plain subtle muted text */}
        {data.tags.length > 0 ? (
          <div className="flex flex-wrap gap-x-3 gap-y-1 px-1 text-xs text-subtle">
            {data.tags.map((tag) => (
              <span key={tag}>#{tag}</span>
            ))}
          </div>
        ) : null}

        {/* Login */}
        {data.kind.type === "login" ? (
          <>
            {hasLoginCredentials ? (
              <FieldSection title="Credentials">
                <TextRow label="Username" value={data.kind.username} />
                <TextRow label="Email" value={data.kind.email} />
                {data.kind.password ? (
                  <SecretRow label="Password" value={data.kind.password}>
                    <EntropyMeter password={data.kind.password} />
                  </SecretRow>
                ) : null}
              </FieldSection>
            ) : null}

            {/* Dedicated standalone ice-blue spotlight card for TOTP */}
            {data.kind.totp ? (
              <div className="rounded-xl border border-blue-border bg-ice px-4 py-3.5 shadow-[0_1px_2px_rgba(35,69,230,0.04)]">
                <div className="mb-1.5 text-xs font-medium text-brand/80">
                  One-time password (TOTP)
                </div>
                <TotpWidget config={data.kind.totp} />
              </div>
            ) : null}

            {hasLoginWeb ? (
              <FieldSection title="Websites & passkeys">
                {data.kind.urls.map((u, idx) => (
                  <TextRow
                    key={`${u.uri}-${idx}`}
                    label="Website"
                    value={u.uri}
                    isUrl
                  />
                ))}
                {data.kind.passkeys.length > 0 ? (
                  <div className="px-4 py-3.5">
                    <div className="mb-1.5 text-xs text-muted">Passkeys</div>
                    <ul className="space-y-1.5">
                      {data.kind.passkeys.map((pk) => (
                        <li
                          key={pk.credential_id}
                          className="flex items-center justify-between gap-3 text-sm text-ink"
                        >
                          <span className="truncate">
                            <span className="font-medium">{pk.rp_id}</span>
                            {pk.user_name ? (
                              <span className="text-muted">
                                {" "}
                                · {pk.user_name}
                              </span>
                            ) : null}
                          </span>
                          <span className="shrink-0 font-mono text-xs text-subtle">
                            {pk.algorithm}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </FieldSection>
            ) : null}
          </>
        ) : null}

        {/* Secure note */}
        {data.kind.type === "secure_note" ? (
          <div>
            <div className="mb-1.5 flex items-center justify-between px-1">
              <h3 className={sectionKickerClass}>Secure note</h3>
              <CopyButton
                value={data.kind.body_markdown}
                label="note body"
                sensitive
              />
            </div>
            <div className={`${cardClass} px-4 py-4`}>
              <pre className="whitespace-pre-wrap break-words font-sans text-sm leading-relaxed text-body">
                {data.kind.body_markdown}
              </pre>
            </div>
          </div>
        ) : null}

        {/* Card */}
        {data.kind.type === "card" ? (
          <FieldSection title="Card details">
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
          </FieldSection>
        ) : null}

        {/* Identity */}
        {data.kind.type === "identity" ? (
          <>
            {hasIdentityPersonal ? (
              <FieldSection title="Personal information">
                <TextRow label="Full name" value={data.kind.full_name} />
                <TextRow label="Email" value={data.kind.email} />
                <TextRow label="Phone" value={data.kind.phone} />
                <TextRow label="Company" value={data.kind.company} />
                <TextRow label="Birth date" value={data.kind.birth_date} />
              </FieldSection>
            ) : null}
            {hasIdentityAddress ? (
              <FieldSection title="Address">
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
              </FieldSection>
            ) : null}
            {hasIdentityDocs ? (
              <FieldSection title="Identification">
                <SecretRow
                  label="Passport number"
                  value={data.kind.passport_number}
                />
                <SecretRow
                  label="License number"
                  value={data.kind.license_number}
                />
              </FieldSection>
            ) : null}
          </>
        ) : null}

        {/* SSH Key */}
        {data.kind.type === "ssh_key" ? (
          <FieldSection title="SSH key">
            <TextRow label="Fingerprint" value={data.kind.fingerprint} mono />
            <TextRow label="Public key" value={data.kind.public_key} mono />
            <SecretRow
              label="Private key (PEM)"
              value={data.kind.private_key_pem}
            />
            <SecretRow label="Passphrase" value={data.kind.passphrase} />
          </FieldSection>
        ) : null}

        {/* API Credential */}
        {data.kind.type === "api_credential" ? (
          <FieldSection title="API credential">
            <TextRow label="Service" value={data.kind.service} />
            <TextRow label="Endpoint" value={data.kind.endpoint} isUrl />
            <TextRow label="API key" value={data.kind.key} mono />
            <SecretRow label="API secret" value={data.kind.secret} />
          </FieldSection>
        ) : null}

        {/* Custom fields */}
        {data.custom_fields.length > 0 ? (
          <FieldSection title="Custom fields">
            {data.custom_fields.map((cf) => (
              <CustomFieldRow key={cf.id} field={cf} />
            ))}
          </FieldSection>
        ) : null}

        {/* Notes */}
        {data.notes ? (
          <div>
            <h3 className={`mb-2 px-1 ${sectionKickerClass}`}>Notes</h3>
            <div className={`${cardClass} px-4 py-3.5`}>
              <p className="whitespace-pre-wrap break-words text-sm leading-relaxed text-body">
                {data.notes}
              </p>
            </div>
          </div>
        ) : null}

        {/* Attachments */}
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
