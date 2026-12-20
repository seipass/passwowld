import { useState, type FormEvent } from "react";
import type {
  CustomField,
  CustomFieldKind,
  ItemData,
  ItemKind,
  ItemKindType,
  LoginUrlEntry,
  UrlMatchMode,
} from "../types";
import {
  dangerButtonClass,
  defaultKindData,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
import { parseTotpInput } from "../wasm";
import { GeneratorModal } from "./GeneratorModal";
import { EntropyMeter, ErrorBanner, Field } from "./ui";

const MATCH_MODES: { value: UrlMatchMode; label: string }[] = [
  { value: "base_domain", label: "Base domain (PSL)" },
  { value: "host", label: "Host" },
  { value: "starts_with", label: "Starts with" },
  { value: "exact", label: "Exact" },
  { value: "regex", label: "Regex" },
  { value: "never", label: "Never" },
];

function optStr(s: string): string | null {
  return s.trim() === "" ? null : s;
}

function optNum(s: string): number | null {
  const trimmed = s.trim();
  if (!trimmed) return null;
  const n = Number(trimmed);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

export function ItemEditor(props: {
  mode: "new" | "edit";
  initialItem: ItemData;
  busy: boolean;
  error: string | null;
  conflict: string | null;
  onSave: (item: ItemData) => Promise<void>;
  onCancel: () => void;
  onDelete?: () => Promise<void>;
}) {
  const [item, setItem] = useState<ItemData>(() =>
    structuredClone(props.initialItem),
  );
  const [tagsText, setTagsText] = useState(() =>
    props.initialItem.tags.join(", "),
  );
  const [showSecrets, setShowSecrets] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);
  const [totpInput, setTotpInput] = useState(() =>
    props.initialItem.kind.type === "login" && props.initialItem.kind.totp
      ? props.initialItem.kind.totp.secret
      : "",
  );
  const [totpError, setTotpError] = useState<string | null>(null);

  const updateKind = <T extends ItemKind>(nextKind: T) => {
    setItem((prev) => ({ ...prev, kind: nextKind }));
  };

  const handleKindTypeChange = (nextType: ItemKindType) => {
    if (nextType === item.kind.type) return;
    setTotpInput("");
    setTotpError(null);
    updateKind(defaultKindData(nextType));
  };

  const applyTotpInput = async () => {
    if (item.kind.type !== "login") return;
    const trimmed = totpInput.trim();
    if (!trimmed) {
      setTotpError(null);
      updateKind({ ...item.kind, totp: null });
      return;
    }
    try {
      const cfg = await parseTotpInput(trimmed);
      setTotpError(null);
      setTotpInput(cfg.secret);
      updateKind({ ...item.kind, totp: cfg });
    } catch (err) {
      setTotpError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    let finalItem: ItemData = {
      ...item,
      title: item.title.trim(),
      notes: optStr(item.notes ?? ""),
      tags: tagsText
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean),
    };

    if (finalItem.kind.type === "login") {
      let loginKind = finalItem.kind;
      const trimmedTotp = totpInput.trim();
      if (trimmedTotp) {
        try {
          const cfg = await parseTotpInput(trimmedTotp);
          setTotpError(null);
          loginKind = { ...loginKind, totp: cfg };
        } catch (err) {
          setTotpError(err instanceof Error ? err.message : String(err));
          return;
        }
      } else {
        loginKind = { ...loginKind, totp: null };
      }
      finalItem = {
        ...finalItem,
        kind: {
          ...loginKind,
          urls: loginKind.urls.filter((u) => u.uri.trim().length > 0),
        },
      };
    }

    await props.onSave(finalItem);
  };

  const addCustomField = () => {
    const newField: CustomField = {
      id: crypto.randomUUID(),
      label: "",
      value: "",
      kind: "text",
    };
    setItem((prev) => ({
      ...prev,
      custom_fields: [...prev.custom_fields, newField],
    }));
  };

  const updateCustomField = (idx: number, patch: Partial<CustomField>) => {
    setItem((prev) => ({
      ...prev,
      custom_fields: prev.custom_fields.map((cf, i) =>
        i === idx ? { ...cf, ...patch } : cf,
      ),
    }));
  };

  const removeCustomField = (idx: number) => {
    setItem((prev) => ({
      ...prev,
      custom_fields: prev.custom_fields.filter((_, i) => i !== idx),
    }));
  };

  return (
    <section
      aria-label={props.mode === "new" ? "New item" : "Edit item"}
      className="rounded-lg border border-neutral-200 bg-white p-5 shadow-sm"
    >
      <div className="mb-4 flex items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-neutral-900">
          {props.mode === "new" ? "New item" : `Edit: ${props.initialItem.title}`}
        </h2>
        <label className="flex items-center gap-1.5 text-sm text-neutral-700">
          <input
            type="checkbox"
            checked={item.favorite}
            onChange={(e) => setItem({ ...item, favorite: e.target.checked })}
          />
          Favorite
        </label>
      </div>

      {props.conflict ? (
        <div className="mb-3">
          <ErrorBanner message={props.conflict} />
        </div>
      ) : null}
      {props.error ? (
        <div className="mb-3">
          <ErrorBanner message={props.error} />
        </div>
      ) : null}

      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-[1fr_11rem]">
          <Field id="item-title" label="Title">
            <input
              id="item-title"
              required
              className={inputClass}
              value={item.title}
              onChange={(e) => setItem({ ...item, title: e.target.value })}
            />
          </Field>
          <Field id="item-kind" label="Type">
            <select
              id="item-kind"
              className={inputClass}
              value={item.kind.type}
              disabled={props.mode === "edit"}
              onChange={(e) =>
                handleKindTypeChange(e.target.value as ItemKindType)
              }
            >
              <option value="login">Login</option>
              <option value="secure_note">Secure note</option>
              <option value="card">Card</option>
              <option value="identity">Identity</option>
              <option value="ssh_key">SSH key</option>
              <option value="api_credential">API credential</option>
            </select>
          </Field>
        </div>

        {/* --- Login --- */}
        {item.kind.type === "login" ? (
          <div className="space-y-3 border-t border-neutral-100 pt-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field id="login-username" label="Username">
                <input
                  id="login-username"
                  className={inputClass}
                  value={item.kind.username ?? ""}
                  onChange={(e) =>
                    item.kind.type === "login" &&
                    updateKind({
                      ...item.kind,
                      username: optStr(e.target.value),
                    })
                  }
                  autoComplete="off"
                />
              </Field>
              <Field id="login-email" label="Email">
                <input
                  id="login-email"
                  type="email"
                  className={inputClass}
                  value={item.kind.email ?? ""}
                  onChange={(e) =>
                    item.kind.type === "login" &&
                    updateKind({ ...item.kind, email: optStr(e.target.value) })
                  }
                  autoComplete="off"
                />
              </Field>
            </div>

            <Field id="login-password" label="Password">
              <div className="flex gap-1.5">
                <input
                  id="login-password"
                  type={showSecrets ? "text" : "password"}
                  className={`${inputClass} font-mono`}
                  value={item.kind.password ?? ""}
                  onChange={(e) =>
                    item.kind.type === "login" &&
                    updateKind({
                      ...item.kind,
                      password: e.target.value || null,
                    })
                  }
                  autoComplete="off"
                />
                <button
                  type="button"
                  className={secondaryButtonClass}
                  onClick={() => setShowSecrets((v) => !v)}
                >
                  {showSecrets ? "Hide" : "Show"}
                </button>
                <button
                  type="button"
                  className={secondaryButtonClass}
                  onClick={() => setShowGenerator(true)}
                >
                  Generate
                </button>
              </div>
              <EntropyMeter password={item.kind.password ?? ""} />
            </Field>

            <Field
              id="login-totp"
              label="TOTP secret or otpauth:// URI"
              hint="Paste an otpauth://totp/... URI or Base32 secret."
            >
              <div className="flex gap-1.5">
                <input
                  id="login-totp"
                  className={`${inputClass} font-mono`}
                  value={totpInput}
                  onChange={(e) => setTotpInput(e.target.value)}
                  onBlur={() => void applyTotpInput()}
                  placeholder="otpauth://totp/... or JBSWY3DPEHPK3PXP"
                  autoComplete="off"
                />
                <button
                  type="button"
                  className={secondaryButtonClass}
                  onClick={() => void applyTotpInput()}
                >
                  Parse
                </button>
              </div>
              {totpError ? (
                <p className="mt-1 text-xs text-red-700">{totpError}</p>
              ) : null}
            </Field>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-neutral-700">
                  Websites / URIs
                </span>
                <button
                  type="button"
                  className={secondaryButtonClass}
                  onClick={() => {
                    if (item.kind.type !== "login") return;
                    const entry: LoginUrlEntry = {
                      uri: "",
                      match_mode: "base_domain",
                    };
                    updateKind({
                      ...item.kind,
                      urls: [...item.kind.urls, entry],
                    });
                  }}
                >
                  + Add URL
                </button>
              </div>
              {item.kind.urls.map((u, idx) => (
                <div key={idx} className="flex flex-wrap gap-1.5 sm:flex-nowrap">
                  <input
                    aria-label={`URL ${idx + 1}`}
                    className={inputClass}
                    value={u.uri}
                    placeholder="https://example.com or androidapp://pkg"
                    onChange={(e) => {
                      if (item.kind.type !== "login") return;
                      updateKind({
                        ...item.kind,
                        urls: item.kind.urls.map((row, i) =>
                          i === idx ? { ...row, uri: e.target.value } : row,
                        ),
                      });
                    }}
                  />
                  <select
                    aria-label={`Match mode ${idx + 1}`}
                    className="rounded-md border border-neutral-300 bg-white px-2 py-2 text-xs"
                    value={u.match_mode}
                    onChange={(e) => {
                      if (item.kind.type !== "login") return;
                      updateKind({
                        ...item.kind,
                        urls: item.kind.urls.map((row, i) =>
                          i === idx
                            ? {
                                ...row,
                                match_mode: e.target.value as UrlMatchMode,
                              }
                            : row,
                        ),
                      });
                    }}
                  >
                    {MATCH_MODES.map((m) => (
                      <option key={m.value} value={m.value}>
                        {m.label}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className={dangerButtonClass}
                    onClick={() => {
                      if (item.kind.type !== "login") return;
                      updateKind({
                        ...item.kind,
                        urls: item.kind.urls.filter((_, i) => i !== idx),
                      });
                    }}
                  >
                    ×
                  </button>
                </div>
              ))}
            </div>
          </div>
        ) : null}

        {/* --- Secure note --- */}
        {item.kind.type === "secure_note" ? (
          <Field id="note-body" label="Body (Markdown)">
            <textarea
              id="note-body"
              rows={8}
              className={`${inputClass} font-mono`}
              value={item.kind.body_markdown}
              onChange={(e) =>
                item.kind.type === "secure_note" &&
                updateKind({ ...item.kind, body_markdown: e.target.value })
              }
            />
          </Field>
        ) : null}

        {/* --- Card --- */}
        {item.kind.type === "card" ? (
          <div className="grid gap-3 border-t border-neutral-100 pt-3 sm:grid-cols-2">
            <Field id="card-holder" label="Cardholder name">
              <input
                id="card-holder"
                className={inputClass}
                value={item.kind.cardholder_name ?? ""}
                onChange={(e) =>
                  item.kind.type === "card" &&
                  updateKind({
                    ...item.kind,
                    cardholder_name: optStr(e.target.value),
                  })
                }
              />
            </Field>
            <Field id="card-brand" label="Brand">
              <input
                id="card-brand"
                className={inputClass}
                placeholder="Visa / Mastercard / Amex"
                value={item.kind.brand ?? ""}
                onChange={(e) =>
                  item.kind.type === "card" &&
                  updateKind({ ...item.kind, brand: optStr(e.target.value) })
                }
              />
            </Field>
            <div className="sm:col-span-2">
              <Field id="card-number" label="Card number">
                <input
                  id="card-number"
                  className={`${inputClass} font-mono`}
                  value={item.kind.number ?? ""}
                  onChange={(e) =>
                    item.kind.type === "card" &&
                    updateKind({
                      ...item.kind,
                      number: optStr(e.target.value),
                    })
                  }
                  autoComplete="off"
                />
              </Field>
            </div>
            <Field id="card-exp-month" label="Exp month (1–12)">
              <input
                id="card-exp-month"
                type="number"
                min={1}
                max={12}
                className={inputClass}
                value={item.kind.exp_month ?? ""}
                onChange={(e) =>
                  item.kind.type === "card" &&
                  updateKind({
                    ...item.kind,
                    exp_month: optNum(e.target.value),
                  })
                }
              />
            </Field>
            <Field id="card-exp-year" label="Exp year">
              <input
                id="card-exp-year"
                type="number"
                min={2020}
                max={2100}
                className={inputClass}
                value={item.kind.exp_year ?? ""}
                onChange={(e) =>
                  item.kind.type === "card" &&
                  updateKind({
                    ...item.kind,
                    exp_year: optNum(e.target.value),
                  })
                }
              />
            </Field>
            <Field id="card-cvv" label="CVV">
              <input
                id="card-cvv"
                type="password"
                className={`${inputClass} font-mono`}
                value={item.kind.cvv ?? ""}
                onChange={(e) =>
                  item.kind.type === "card" &&
                  updateKind({ ...item.kind, cvv: optStr(e.target.value) })
                }
                autoComplete="off"
              />
            </Field>
            <Field id="card-pin" label="PIN">
              <input
                id="card-pin"
                type="password"
                className={`${inputClass} font-mono`}
                value={item.kind.pin ?? ""}
                onChange={(e) =>
                  item.kind.type === "card" &&
                  updateKind({ ...item.kind, pin: optStr(e.target.value) })
                }
                autoComplete="off"
              />
            </Field>
          </div>
        ) : null}

        {/* --- Identity --- */}
        {item.kind.type === "identity" ? (
          <div className="grid gap-3 border-t border-neutral-100 pt-3 sm:grid-cols-2">
            {(
              [
                ["full_name", "Full name"],
                ["email", "Email"],
                ["phone", "Phone"],
                ["company", "Company"],
                ["birth_date", "Birth date"],
                ["address_line1", "Address line 1"],
                ["address_line2", "Address line 2"],
                ["city", "City"],
                ["state", "State / Province"],
                ["postal_code", "Postal code"],
                ["country", "Country"],
                ["passport_number", "Passport number"],
                ["license_number", "License number"],
              ] as const
            ).map(([fieldKey, label]) => (
              <Field key={fieldKey} id={`id-${fieldKey}`} label={label}>
                <input
                  id={`id-${fieldKey}`}
                  className={inputClass}
                  value={
                    item.kind.type === "identity"
                      ? (item.kind[fieldKey] ?? "")
                      : ""
                  }
                  onChange={(e) =>
                    item.kind.type === "identity" &&
                    updateKind({
                      ...item.kind,
                      [fieldKey]: optStr(e.target.value),
                    })
                  }
                />
              </Field>
            ))}
          </div>
        ) : null}

        {/* --- SSH key --- */}
        {item.kind.type === "ssh_key" ? (
          <div className="space-y-3 border-t border-neutral-100 pt-3">
            <Field id="ssh-pub" label="Public key">
              <textarea
                id="ssh-pub"
                rows={3}
                className={`${inputClass} font-mono text-xs`}
                value={item.kind.public_key}
                onChange={(e) =>
                  item.kind.type === "ssh_key" &&
                  updateKind({ ...item.kind, public_key: e.target.value })
                }
              />
            </Field>
            <Field id="ssh-priv" label="Private key (PEM)">
              <textarea
                id="ssh-priv"
                rows={6}
                className={`${inputClass} font-mono text-xs`}
                value={item.kind.private_key_pem}
                onChange={(e) =>
                  item.kind.type === "ssh_key" &&
                  updateKind({ ...item.kind, private_key_pem: e.target.value })
                }
              />
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field id="ssh-fp" label="Fingerprint">
                <input
                  id="ssh-fp"
                  className={`${inputClass} font-mono`}
                  value={item.kind.fingerprint ?? ""}
                  onChange={(e) =>
                    item.kind.type === "ssh_key" &&
                    updateKind({
                      ...item.kind,
                      fingerprint: optStr(e.target.value),
                    })
                  }
                />
              </Field>
              <Field id="ssh-pass" label="Passphrase">
                <input
                  id="ssh-pass"
                  type="password"
                  className={`${inputClass} font-mono`}
                  value={item.kind.passphrase ?? ""}
                  onChange={(e) =>
                    item.kind.type === "ssh_key" &&
                    updateKind({
                      ...item.kind,
                      passphrase: optStr(e.target.value),
                    })
                  }
                />
              </Field>
            </div>
          </div>
        ) : null}

        {/* --- API credential --- */}
        {item.kind.type === "api_credential" ? (
          <div className="grid gap-3 border-t border-neutral-100 pt-3 sm:grid-cols-2">
            <Field id="api-service" label="Service">
              <input
                id="api-service"
                className={inputClass}
                value={item.kind.service ?? ""}
                onChange={(e) =>
                  item.kind.type === "api_credential" &&
                  updateKind({ ...item.kind, service: optStr(e.target.value) })
                }
              />
            </Field>
            <Field id="api-endpoint" label="Endpoint URL">
              <input
                id="api-endpoint"
                className={inputClass}
                value={item.kind.endpoint ?? ""}
                onChange={(e) =>
                  item.kind.type === "api_credential" &&
                  updateKind({ ...item.kind, endpoint: optStr(e.target.value) })
                }
              />
            </Field>
            <Field id="api-key" label="API key">
              <input
                id="api-key"
                required
                className={`${inputClass} font-mono`}
                value={item.kind.key}
                onChange={(e) =>
                  item.kind.type === "api_credential" &&
                  updateKind({ ...item.kind, key: e.target.value })
                }
              />
            </Field>
            <Field id="api-secret" label="API secret">
              <input
                id="api-secret"
                type="password"
                className={`${inputClass} font-mono`}
                value={item.kind.secret ?? ""}
                onChange={(e) =>
                  item.kind.type === "api_credential" &&
                  updateKind({ ...item.kind, secret: optStr(e.target.value) })
                }
                autoComplete="off"
              />
            </Field>
          </div>
        ) : null}

        {/* --- Common fields: tags, custom fields, notes --- */}
        <div className="space-y-3 border-t border-neutral-100 pt-3">
          <Field id="item-tags" label="Tags (comma-separated)">
            <input
              id="item-tags"
              className={inputClass}
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              placeholder="work, finance, dev"
            />
          </Field>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium text-neutral-700">
                Custom fields
              </span>
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={addCustomField}
              >
                + Add field
              </button>
            </div>
            {item.custom_fields.map((cf, idx) => (
              <div
                key={cf.id}
                className="flex flex-wrap gap-1.5 sm:flex-nowrap"
              >
                <input
                  aria-label="Field label"
                  className={`${inputClass} sm:w-40`}
                  placeholder="Label"
                  value={cf.label}
                  onChange={(e) =>
                    updateCustomField(idx, { label: e.target.value })
                  }
                />
                <input
                  aria-label="Field value"
                  type={cf.kind === "hidden" ? "password" : "text"}
                  className={inputClass}
                  placeholder="Value"
                  value={cf.value}
                  onChange={(e) =>
                    updateCustomField(idx, { value: e.target.value })
                  }
                />
                <select
                  aria-label="Field kind"
                  className="rounded-md border border-neutral-300 bg-white px-2 py-2 text-xs"
                  value={cf.kind}
                  onChange={(e) =>
                    updateCustomField(idx, {
                      kind: e.target.value as CustomFieldKind,
                    })
                  }
                >
                  <option value="text">Text</option>
                  <option value="hidden">Hidden</option>
                  <option value="url">URL</option>
                  <option value="totp">TOTP</option>
                </select>
                <button
                  type="button"
                  className={dangerButtonClass}
                  onClick={() => removeCustomField(idx)}
                >
                  ×
                </button>
              </div>
            ))}
          </div>

          <Field id="item-notes" label="Notes">
            <textarea
              id="item-notes"
              rows={3}
              className={inputClass}
              value={item.notes ?? ""}
              onChange={(e) =>
                setItem({ ...item, notes: e.target.value || null })
              }
            />
          </Field>
        </div>

        <div className="flex flex-wrap gap-2 pt-2">
          <button
            type="submit"
            className={primaryButtonClass}
            disabled={props.busy || !item.title.trim()}
          >
            {props.busy ? "Saving…" : "Save"}
          </button>
          <button
            type="button"
            className={secondaryButtonClass}
            disabled={props.busy}
            onClick={props.onCancel}
          >
            Cancel
          </button>
          {props.mode === "edit" && props.onDelete ? (
            <button
              type="button"
              className={`${dangerButtonClass} ml-auto`}
              disabled={props.busy}
              onClick={() => void props.onDelete?.()}
            >
              Move to trash
            </button>
          ) : null}
        </div>
      </form>

      {showGenerator && item.kind.type === "login" ? (
        <GeneratorModal
          onClose={() => setShowGenerator(false)}
          onUse={(secret) => {
            if (item.kind.type === "login") {
              updateKind({ ...item.kind, password: secret });
            }
          }}
        />
      ) : null}
    </section>
  );
}
