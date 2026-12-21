import { useState, type FormEvent } from "react";
import type { ItemEntry, VaultEntry } from "../types";
import { inputClass, secondaryButtonClass } from "../utils";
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
    `flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-sm ${
      active
        ? "bg-neutral-900 font-medium text-white"
        : "text-neutral-700 hover:bg-neutral-100"
    }`;

  return (
    <aside
      aria-label="Navigation"
      className="space-y-4 rounded-lg border border-neutral-200 bg-white p-4 shadow-sm"
    >
      <button
        type="button"
        className="flex w-full items-center justify-between rounded-md border border-neutral-300 bg-neutral-50 px-3 py-2 text-sm text-neutral-600 hover:bg-neutral-100"
        onClick={props.onOpenCommandPalette}
      >
        <span>Quick search…</span>
        <kbd className="rounded border border-neutral-300 bg-white px-1.5 py-0.5 font-mono text-[10px] text-neutral-500">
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
          <span className="text-xs opacity-75">{props.items.length}</span>
        </button>
        <button
          type="button"
          className={navButtonClass(props.nav.type === "favorites")}
          onClick={() => props.onSelectNav({ type: "favorites" })}
        >
          <span>Favorites</span>
          <span className="text-xs opacity-75">{favoriteCount}</span>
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

      <div className="border-t border-neutral-100 pt-3">
        <h2 className="mb-2 text-xs font-semibold uppercase tracking-wide text-neutral-500">
          Vaults
        </h2>
        {props.vaults.length === 0 ? (
          <p className="text-xs text-neutral-500">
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
                      className="space-y-1"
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
                          ? "rounded-md bg-neutral-900 px-3 py-2 text-white"
                          : "rounded-md px-3 py-2 hover:bg-neutral-100"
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
                          <span className="truncate">
                            {vault.metadata?.name ?? "(undecryptable vault)"}
                          </span>
                          <span className="shrink-0 text-xs opacity-75">
                            {itemCount}
                          </span>
                        </span>
                        {vault.decryptError ? (
                          <span className="block truncate text-xs text-red-400">
                            Decrypt failed
                          </span>
                        ) : null}
                      </button>
                      {isSelected && vault.metadata ? (
                        <div className="mt-2 flex flex-wrap gap-1">
                          <button
                            type="button"
                            className="rounded border border-neutral-600 px-2 py-0.5 text-xs hover:bg-neutral-700"
                            onClick={() => props.onShareVault(vault)}
                          >
                            Share
                          </button>
                          <button
                            type="button"
                            className="rounded border border-neutral-600 px-2 py-0.5 text-xs hover:bg-neutral-700"
                            onClick={() => {
                              setRenamingVaultId(vault.envelope.id);
                              setRenameValue(vault.metadata?.name ?? "");
                            }}
                          >
                            Rename
                          </button>
                          <button
                            type="button"
                            className="rounded border border-neutral-600 px-2 py-0.5 text-xs hover:bg-neutral-700"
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
            <div className="flex gap-1">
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

      <div className="space-y-1 border-t border-neutral-100 pt-3">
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
