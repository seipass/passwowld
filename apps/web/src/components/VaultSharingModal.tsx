import { useCallback, useEffect, useState, type FormEvent } from "react";
import type { PasswowldClient } from "@passwowld/wasm";
import { ApiError, type ApiClient } from "../api";
import type {
  RotationRecipientInput,
  VaultEntry,
  VaultMemberInfo,
  VaultMemberRole,
} from "../types";
import {
  dangerButtonClass,
  errorMessage,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from "../utils";
import {
  confirmVaultKeyRotation,
  prepareVaultKeyRotation,
  sealVaultKeyForRecipient,
} from "../wasm";
import { ErrorBanner, Field, Modal, NoticeBanner } from "./ui";

const ROLES: VaultMemberRole[] = ["owner", "editor", "viewer"];

export function VaultSharingModal(props: {
  api: ApiClient;
  client: PasswowldClient;
  vault: VaultEntry;
  currentAccountId: string;
  onChanged: () => void;
  onClose: () => void;
}) {
  const [members, setMembers] = useState<VaultMemberInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [shareEmail, setShareEmail] = useState("");
  const [shareRole, setShareRole] = useState<VaultMemberRole>("viewer");

  const vaultId = props.vault.envelope.id;
  const vaultName = props.vault.metadata?.name ?? "Vault";

  const loadMembers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await props.api.listVaultMembers(vaultId);
      setMembers(res.members);
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [props.api, vaultId]);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  const myMember = members.find((m) => m.account_id === props.currentAccountId);
  const isOwner = myMember?.role === "owner";

  const handleShare = async (e: FormEvent) => {
    e.preventDefault();
    const email = shareEmail.trim();
    if (!email) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const pub = await props.api.lookupAccountPublicKey(email);
      const sealedKeyB64 = sealVaultKeyForRecipient(
        props.client,
        vaultId,
        pub.identity_x25519_pub_b64,
        props.vault.envelope.key_version,
      );
      await props.api.addVaultMember(vaultId, {
        account_id: pub.account_id,
        role: shareRole,
        key_version: props.vault.envelope.key_version,
        wrapped_vault_key_b64: sealedKeyB64,
        wrap_kind: "x25519_share",
      });
      setShareEmail("");
      setNotice(`Shared "${vaultName}" with ${pub.email_normalized} (${shareRole}).`);
      await loadMembers();
      props.onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRoleChange = async (
    member: VaultMemberInfo,
    role: VaultMemberRole,
  ) => {
    if (member.role === role) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await props.api.updateVaultMemberRole(vaultId, member.account_id, { role });
      setNotice(`Updated ${member.email_normalized} to ${role}.`);
      await loadMembers();
      props.onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async (member: VaultMemberInfo) => {
    const isSelf = member.account_id === props.currentAccountId;
    const prompt = isSelf
      ? `Leave shared vault "${vaultName}"?`
      : `Remove ${member.email_normalized} from "${vaultName}"? Consider rotating the vault key afterwards.`;
    if (!window.confirm(prompt)) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await props.api.removeVaultMember(vaultId, member.account_id);
      if (isSelf) {
        props.onChanged();
        props.onClose();
        return;
      }
      setNotice(`Removed ${member.email_normalized}.`);
      await loadMembers();
      props.onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRotateKey = async () => {
    if (!props.vault.metadata) {
      setError("Vault metadata must be decrypted before rotating the key.");
      return;
    }
    if (
      !window.confirm(
        `Rotate vault key for "${vaultName}" to version ${props.vault.envelope.key_version + 1}? ` +
          `All current members will receive a fresh X25519-sealed key envelope.`,
      )
    ) {
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const recipients: RotationRecipientInput[] = [];
      for (const m of members) {
        if (m.account_id === props.currentAccountId) continue;
        const pub = await props.api.lookupAccountPublicKey(m.email_normalized);
        recipients.push({
          account_id: pub.account_id,
          identity_x25519_pub_b64: pub.identity_x25519_pub_b64,
        });
      }
      const newKeyVersion = props.vault.envelope.key_version + 1;
      const req = prepareVaultKeyRotation(
        props.client,
        vaultId,
        props.vault.metadata,
        newKeyVersion,
        props.vault.envelope.revision,
        recipients,
      );
      await props.api.rotateVaultKey(vaultId, req);
      confirmVaultKeyRotation(props.client, vaultId, newKeyVersion);
      setNotice(`Vault key rotated to version ${newKeyVersion}.`);
      await loadMembers();
      props.onChanged();
    } catch (err) {
      if (err instanceof ApiError && err.isConflict) {
        setError(
          "This vault was modified on another device. Synced latest state; please retry key rotation.",
        );
        props.onChanged();
      } else {
        setError(errorMessage(err));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={`Share Vault: ${vaultName}`}
      onClose={props.onClose}
      maxWidthClass="max-w-xl"
    >
      <p className="mb-3 text-xs text-neutral-500">
        Key version <span className="font-mono">{props.vault.envelope.key_version}</span> ·{" "}
        revision <span className="font-mono">{props.vault.envelope.revision}</span>. Vault
        keys are sealed with ephemeral X25519 ECDH and signed with your Ed25519 identity key.
      </p>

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

      <div className="mb-4">
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-neutral-500">
          Members ({members.length})
        </h3>
        {loading ? (
          <p className="text-sm text-neutral-500">Loading members…</p>
        ) : (
          <ul className="divide-y divide-neutral-100 rounded-md border border-neutral-200">
            {members.map((m) => {
              const isSelf = m.account_id === props.currentAccountId;
              return (
                <li
                  key={m.account_id}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium text-neutral-900">
                      {m.email_normalized}
                      {isSelf ? (
                        <span className="ml-1.5 text-xs font-normal text-neutral-500">
                          (you)
                        </span>
                      ) : null}
                    </div>
                    <div className="text-xs text-neutral-500">
                      {m.wrap_kind} · kv {m.key_version}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {isOwner ? (
                      <select
                        aria-label={`Role for ${m.email_normalized}`}
                        className="rounded-md border border-neutral-300 bg-white px-2 py-1 text-xs"
                        value={m.role}
                        disabled={busy}
                        onChange={(e) =>
                          void handleRoleChange(
                            m,
                            e.target.value as VaultMemberRole,
                          )
                        }
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <span className="rounded bg-neutral-100 px-2 py-0.5 text-xs font-medium text-neutral-700">
                        {m.role}
                      </span>
                    )}
                    {isOwner || isSelf ? (
                      <button
                        type="button"
                        className={dangerButtonClass}
                        disabled={busy}
                        onClick={() => void handleRemove(m)}
                      >
                        {isSelf ? "Leave" : "Remove"}
                      </button>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {isOwner ? (
        <div className="space-y-4 border-t border-neutral-100 pt-4">
          <form onSubmit={(e) => void handleShare(e)} className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-neutral-500">
              Add member by email
            </h3>
            <div className="grid gap-2 sm:grid-cols-[1fr_7rem]">
              <Field id="share-email" label="Account email">
                <input
                  id="share-email"
                  type="email"
                  className={inputClass}
                  value={shareEmail}
                  onChange={(e) => setShareEmail(e.target.value)}
                  placeholder="teammate@example.com"
                  required
                />
              </Field>
              <Field id="share-role" label="Role">
                <select
                  id="share-role"
                  className={inputClass}
                  value={shareRole}
                  onChange={(e) =>
                    setShareRole(e.target.value as VaultMemberRole)
                  }
                >
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <button
              type="submit"
              className={primaryButtonClass}
              disabled={busy || !shareEmail.trim()}
            >
              {busy ? "Sharing…" : "Share vault"}
            </button>
          </form>

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-neutral-200 bg-neutral-50 p-3">
            <div>
              <div className="text-sm font-medium text-neutral-900">
                Rotate Vault Key
              </div>
              <div className="text-xs text-neutral-500">
                Generate a fresh VaultKey and re-seal for all current members.
              </div>
            </div>
            <button
              type="button"
              className={secondaryButtonClass}
              disabled={busy}
              onClick={() => void handleRotateKey()}
            >
              Rotate Vault Key
            </button>
          </div>
        </div>
      ) : null}
    </Modal>
  );
}
