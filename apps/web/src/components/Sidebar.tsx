import { useState, type FormEvent } from "react";
import type { ItemEntry, VaultEntry } from "../types";
import { cardClass, inputClass, secondaryButtonClass } from "../utils";
import { Field } from "./ui";

export type NavSection =
  | { type: "all" }
  | { type: "favorites" }
  | { type: "vault"; vaultId: string }
  | { type: "watchtower" }
  | { type: "trash" }
  | { type: "settings" };

export function Sidebar(props: {
  vaults: VaultEntry[];
  items: ItemEntry[];
  nav: NavSection;
  onSelectNav: (nav: NavSection) => void;
  busy: boolean;
  onCreateVault: (name: string) => Promise<void>;
  onRenameVault: (vault: VaultEntry, newName: string) => Promise<void>;
  onShareVault: (vault: VaultEntry) => void;
  onDeleteVault: (vault: VaultEntry) => Promise<void>;
  onOpenGenerator: () => void;
  onOpenCommandPalette: () => void;
  onOpenImportExport: () => void;
}) {
  const [newVaultName, setNewVaultName] = useState("");
  const [renamingVaultId, setRenamingVaultId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");

  const favoriteCount = props.items.filter((i) => i.data?.favorite).length;

  const submitNewVault = (e: FormEvent) => {
    e.preventDefault();
    const name = newVaultName.trim();
    if (!name) return;
    void props.onCreateVault(name).then(() => setNewVaultName(""));
  };

  const navButtonClass = (active: boolean) =>
    `flex w-full items-center justify-between rounded-xl px-3 py-2 text-left text-sm transition-colors ${
      active
        ? "bg-brand-soft font-semibold text-brand"
        : "text-ink hover:bg-sky"
    }`;

  return (
    <aside
      aria-label="Navigation"
      className={`${cardClass} space-y-4 p-4`}
    >
      <button
        type="button"
        className="flex w-full items-center justify-between rounded-xl border border-hairline bg-ice px-3 py-2 text-sm text-muted transition-colors hover:border-blue-border hover:bg-sky"
        onClick={props.onOpenCommandPalette}
      >
        <span>Quick search…</span>
        <kbd className="rounded-lg border border-blue-border bg-canvas px-1.5 py-0.5 font-mono text-[10px] font-semibold text-brand">
          ⌘K
        </kbd>
      </button>

      <nav className="space-y-1">
        <button
          type="button"
          className={navButtonClass(props.nav.type === "all")}
          onClick={() => props.onSelectNav({ type: "all" })}
        >
          <span>All items</span>
          <span
            className={`rounded-full px-2 py-0.5 text-xs font-medium ${
              props.nav.type === "all"
                ? "bg-canvas/80 text-brand"
                : "bg-ice text-muted"
            }`}
          >
            {props.items.length}
          </span>
        </button>
        <button
          type="button"
          className={navButtonClass(props.nav.type === "favorites")}
          onClick={() => props.onSelectNav({ type: "favorites" })}
        >
          <span>Favorites</span>
          <span
            className={`rounded-full px-2 py-0.5 text-xs font-medium ${
              props.nav.type === "favorites"
                ? "bg-canvas/80 text-brand"
                : "bg-ice text-muted"
            }`}
          >
            {favoriteCount}
          </span>
        </button>
        <button
          type="button"
          className={navButtonClass(props.nav.type === "watchtower")}
          onClick={() => props.onSelectNav({ type: "watchtower" })}
        >
          <span>Watchtower</span>
        </button>
        <button
          type="button"
          className={navButtonClass(props.nav.type === "trash")}
          onClick={() => props.onSelectNav({ type: "trash" })}
        >
          <span>Trash</span>
        </button>
      </nav>

      <div className="border-t border-hairline pt-3.5">
        <h2 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-muted">
          Vaults
        </h2>
        {props.vaults.length === 0 ? (
          <p className="text-xs text-muted">
            No vaults yet. Create one below.
          </p>
        ) : (
          <ul className="space-y-1">
            {props.vaults.map((vault) => {
              const isSelected =
                props.nav.type === "vault" &&
                props.nav.vaultId === vault.envelope.id;
              const itemCount = props.items.filter(
                (i) => i.envelope.vault_id === vault.envelope.id,
              ).length;
              return (
                <li key={vault.envelope.id}>
                  {renamingVaultId === vault.envelope.id ? (
                    <form
                      className="space-y-1.5 rounded-xl border border-blue-border bg-ice p-2"
                      onSubmit={(e) => {
                        e.preventDefault();
                        const trimmed = renameValue.trim();
                        if (!trimmed) return;
                        void props
                          .onRenameVault(vault, trimmed)
                          .then(() => setRenamingVaultId(null));
                      }}
                    >
                      <input
                        aria-label="Vault name"
                        className={inputClass}
                        value={renameValue}
                        onChange={(e) => setRenameValue(e.target.value)}
                        autoFocus
                      />
                      <div className="flex gap-1">
                        <button
                          type="submit"
                          className={secondaryButtonClass}
                          disabled={props.busy}
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          className={secondaryButtonClass}
                          onClick={() => setRenamingVaultId(null)}
                        >
                          Cancel
                        </button>
                      </div>
                    </form>
                  ) : (
                    <div
                      className={
                        isSelected
                          ? "rounded-xl border border-blue-border bg-brand-soft px-3 py-2 text-brand"
                          : "rounded-xl px-3 py-2 text-ink transition-colors hover:bg-sky"
                      }
                    >
                      <button
                        type="button"
                        className="w-full text-left"
                        aria-current={isSelected ? "true" : undefined}
                        onClick={() =>
                          props.onSelectNav({
                            type: "vault",
                            vaultId: vault.envelope.id,
                          })
                        }
                      >
                        <span className="flex items-center justify-between gap-2 text-sm font-medium">
                          <span
                            className={`truncate ${
                              isSelected ? "font-semibold text-brand" : ""
                            }`}
                          >
                            {vault.metadata?.name ?? "(undecryptable vault)"}
                          </span>
                          <span
                            className={`shrink-0 rounded-full px-2 py-0.5 text-xs ${
                              isSelected
                                ? "bg-canvas/80 font-medium text-brand"
                                : "bg-ice text-muted"
                            }`}
                          >
                            {itemCount}
                          </span>
                        </span>
                        {vault.decryptError ? (
                          <span className="block truncate text-xs text-danger">
                            Decrypt failed
                          </span>
                        ) : null}
                      </button>
                      {isSelected && vault.metadata ? (
                        <div className="mt-2 flex flex-wrap gap-1">
                          <button
                            type="button"
                            className="rounded-full border border-blue-border bg-canvas px-2.5 py-0.5 text-xs font-medium text-brand transition-colors hover:bg-brand hover:text-white"
                            onClick={() => props.onShareVault(vault)}
                          >
                            Share
                          </button>
                          <button
                            type="button"
                            className="rounded-full border border-blue-border bg-canvas px-2.5 py-0.5 text-xs font-medium text-ink transition-colors hover:bg-sky"
                            onClick={() => {
                              setRenamingVaultId(vault.envelope.id);
                              setRenameValue(vault.metadata?.name ?? "");
                            }}
                          >
                            Rename
                          </button>
                          <button
                            type="button"
                            className="rounded-full border border-danger-border bg-canvas px-2.5 py-0.5 text-xs font-medium text-danger transition-colors hover:bg-danger-bg disabled:opacity-50"
                            disabled={props.busy}
                            onClick={() => void props.onDeleteVault(vault)}
                          >
                            Delete
                          </button>
                        </div>
                      ) : null}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}

        <form onSubmit={submitNewVault} className="mt-3">
          <Field id="new-vault-name" label="New vault">
            <div className="flex gap-1.5">
              <input
                id="new-vault-name"
                className={inputClass}
                value={newVaultName}
                onChange={(e) => setNewVaultName(e.target.value)}
                placeholder="Vault name"
              />
              <button
                type="submit"
                className={secondaryButtonClass}
                disabled={props.busy || !newVaultName.trim()}
              >
                Add
              </button>
            </div>
          </Field>
        </form>
      </div>

      <div className="space-y-1 border-t border-hairline pt-3.5">
        <button
          type="button"
          className={navButtonClass(false)}
          onClick={props.onOpenGenerator}
        >
          <span>Password generator</span>
        </button>
        <button
          type="button"
          className={navButtonClass(false)}
          onClick={props.onOpenImportExport}
        >
          <span>Import / Export</span>
        </button>
        <button
          type="button"
          className={navButtonClass(props.nav.type === "settings")}
          onClick={() => props.onSelectNav({ type: "settings" })}
        >
          <span>Settings</span>
        </button>
      </div>
    </aside>
  );
}
