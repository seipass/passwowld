import { useState, type FormEvent } from "react";
import type { ItemEntry, VaultEntry } from "../types";
import { inputClass } from "../utils";
import { PasswowldWordmark } from "./Brand";
import {
  IconAllItems,
  IconClose,
  IconEdit,
  IconGenerator,
  IconImportExport,
  IconLock,
  IconLogout,
  IconPlus,
  IconSettings,
  IconShare,
  IconStar,
  IconSync,
  IconTrash,
  IconWatchtower,
  VaultBadge,
} from "./ItemBadge";

export type NavSection =
  | { type: "all" }
  | { type: "favorites" }
  | { type: "vault"; vaultId: string }
  | { type: "watchtower" }
  | { type: "trash" }
  | { type: "settings" };

export function Sidebar(props: {
  email: string;
  vaults: VaultEntry[];
  items: ItemEntry[];
  trashCount?: number;
  nav: NavSection;
  syncStatus: "idle" | "syncing" | "error";
  syncLabel: string;
  busy: boolean;
  onSync: () => void;
  onLock: () => void;
  onLogout: () => void;
  onSelectNav: (nav: NavSection) => void;
  onCreateVault: (name: string) => Promise<void>;
  onRenameVault: (vault: VaultEntry, newName: string) => Promise<void>;
  onShareVault: (vault: VaultEntry) => void;
  onDeleteVault: (vault: VaultEntry) => Promise<void>;
  onOpenGenerator: () => void;
  onOpenImportExport: () => void;
  onOpenPairExtension: () => void;
  onCloseMobile?: () => void;
}) {
  const [showNewVault, setShowNewVault] = useState(false);
  const [newVaultName, setNewVaultName] = useState("");
  const [renamingVaultId, setRenamingVaultId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");

  const submitNewVault = (e: FormEvent) => {
    e.preventDefault();
    const name = newVaultName.trim();
    if (!name) return;
    void props.onCreateVault(name).then(() => {
      setNewVaultName("");
      setShowNewVault(false);
    });
  };

  const navItemClass = (active: boolean) =>
    `btn-tactile flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-[13.5px] font-medium ${
      active
        ? "bg-brand-soft text-brand ring-1 ring-inset ring-brand-row-ring"
        : "text-body hover:bg-surface-hover"
    }`;

  const countClass = (active: boolean) =>
    `shrink-0 text-xs tabular-nums ${active ? "text-brand/75" : "text-subtle"}`;

  const favoritesCount = props.items.filter((i) => i.data?.favorite).length;

  const handleSelectNav = (next: NavSection) => {
    props.onSelectNav(next);
    props.onCloseMobile?.();
  };

  const dotClass =
    props.syncStatus === "error"
      ? "bg-danger"
      : props.syncStatus === "syncing"
        ? "animate-pulse bg-owl"
        : "bg-safe";

  return (
    <aside
      aria-label="Navigation"
      className="flex h-full w-[228px] shrink-0 flex-col border-r border-hairline bg-page"
    >
      {/* Top brand bar */}
      <div className="flex h-[52px] shrink-0 items-center justify-between gap-2 px-4">
        <div className="flex min-w-0 items-center gap-2">
          <h1 className="text-[17px] leading-none">
            <PasswowldWordmark />
          </h1>
          <span
            className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotClass}`}
            title={props.syncLabel}
            aria-hidden="true"
          />
        </div>
        {props.onCloseMobile ? (
          <button
            type="button"
            aria-label="Close navigation"
            className="btn-tactile rounded-md p-1 text-muted hover:bg-badge hover:text-ink lg:hidden"
            onClick={props.onCloseMobile}
          >
            <IconClose />
          </button>
        ) : null}
      </div>

      {/* Scrollable navigation */}
      <div className="min-h-0 flex-1 space-y-6 overflow-y-auto px-2.5 py-2">
        {/* Library */}
        <nav className="space-y-0.5">
          <button
            type="button"
            className={navItemClass(props.nav.type === "all")}
            aria-current={props.nav.type === "all" ? "true" : undefined}
            onClick={() => handleSelectNav({ type: "all" })}
          >
            <span className="flex min-w-0 items-center gap-2.5">
              <IconAllItems
                className={`h-4 w-4 ${
                  props.nav.type === "all" ? "text-brand" : "text-muted"
                }`}
              />
              <span className="truncate">All items</span>
            </span>
            <span className={countClass(props.nav.type === "all")}>
              {props.items.length}
            </span>
          </button>

          <button
            type="button"
            className={navItemClass(props.nav.type === "favorites")}
            aria-current={props.nav.type === "favorites" ? "true" : undefined}
            onClick={() => handleSelectNav({ type: "favorites" })}
          >
            <span className="flex min-w-0 items-center gap-2.5">
              <IconStar
                className={`h-4 w-4 ${
                  props.nav.type === "favorites" ? "text-brand" : "text-muted"
                }`}
              />
              <span className="truncate">Favorites</span>
            </span>
            {favoritesCount > 0 ? (
              <span className={countClass(props.nav.type === "favorites")}>
                {favoritesCount}
              </span>
            ) : null}
          </button>

          <button
            type="button"
            className={navItemClass(props.nav.type === "trash")}
            aria-current={props.nav.type === "trash" ? "true" : undefined}
            onClick={() => handleSelectNav({ type: "trash" })}
          >
            <span className="flex min-w-0 items-center gap-2.5">
              <IconTrash
                className={`h-4 w-4 ${
                  props.nav.type === "trash" ? "text-brand" : "text-muted"
                }`}
              />
              <span className="truncate">Trash</span>
            </span>
            {typeof props.trashCount === "number" && props.trashCount > 0 ? (
              <span className={countClass(props.nav.type === "trash")}>
                {props.trashCount}
              </span>
            ) : null}
          </button>
        </nav>

        {/* Vaults section */}
        <div>
          <div className="mb-1 flex items-center justify-between px-2.5">
            <h2 className="text-[11px] font-semibold uppercase tracking-[0.06em] text-kicker">
              Vaults
            </h2>
            <button
              type="button"
              aria-label="New vault"
              title="Create vault"
              className="btn-tactile inline-flex h-5 w-5 items-center justify-center rounded text-subtle hover:bg-badge hover:text-ink"
              onClick={() => setShowNewVault((v) => !v)}
            >
              <IconPlus className="h-3.5 w-3.5" />
            </button>
          </div>

          {showNewVault ? (
            <form
              onSubmit={submitNewVault}
              className="mb-1.5 space-y-1.5 rounded-lg border border-hairline bg-canvas p-2"
            >
              <input
                id="new-vault-name"
                aria-label="New vault name"
                className={`${inputClass} py-1.5 text-xs`}
                value={newVaultName}
                onChange={(e) => setNewVaultName(e.target.value)}
                placeholder="Vault name…"
                autoFocus
              />
              <div className="flex items-center gap-1.5">
                <button
                  type="submit"
                  className="btn-tactile inline-flex flex-1 items-center justify-center rounded-md bg-brand px-2.5 py-1 text-xs font-medium text-white hover:bg-brand-hover disabled:opacity-50"
                  disabled={props.busy || !newVaultName.trim()}
                >
                  Add
                </button>
                <button
                  type="button"
                  className="btn-tactile inline-flex items-center justify-center rounded-md px-2.5 py-1 text-xs font-medium text-muted hover:bg-badge hover:text-ink"
                  onClick={() => {
                    setShowNewVault(false);
                    setNewVaultName("");
                  }}
                >
                  Cancel
                </button>
              </div>
            </form>
          ) : null}

          <nav className="space-y-0.5">
            {props.vaults.map((vault) => {
              const isSelected =
                props.nav.type === "vault" &&
                props.nav.vaultId === vault.envelope.id;
              const itemCount = props.items.filter(
                (i) => i.envelope.vault_id === vault.envelope.id,
              ).length;
              const vaultName = vault.metadata?.name ?? "(undecryptable vault)";

              if (renamingVaultId === vault.envelope.id) {
                return (
                  <form
                    key={vault.envelope.id}
                    className="space-y-1.5 rounded-lg border border-hairline bg-canvas p-2"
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
                      className={`${inputClass} py-1.5 text-xs`}
                      value={renameValue}
                      onChange={(e) => setRenameValue(e.target.value)}
                      autoFocus
                    />
                    <div className="flex gap-1">
                      <button
                        type="submit"
                        className="btn-tactile flex-1 rounded-md bg-brand px-2 py-1 text-xs font-medium text-white hover:bg-brand-hover disabled:opacity-50"
                        disabled={props.busy}
                      >
                        Save
                      </button>
                      <button
                        type="button"
                        className="btn-tactile rounded-md px-2 py-1 text-xs font-medium text-muted hover:bg-badge hover:text-ink"
                        onClick={() => setRenamingVaultId(null)}
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                );
              }

              return (
                <div
                  key={vault.envelope.id}
                  className={`group rounded-lg transition-colors duration-150 ${
                    isSelected
                      ? "bg-brand-soft ring-1 ring-inset ring-brand-row-ring"
                      : "hover:bg-surface-hover"
                  }`}
                >
                  <button
                    type="button"
                    className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-[13.5px] font-medium ${
                      isSelected ? "text-brand" : "text-body"
                    }`}
                    aria-current={isSelected ? "true" : undefined}
                    onClick={() =>
                      handleSelectNav({
                        type: "vault",
                        vaultId: vault.envelope.id,
                      })
                    }
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <VaultBadge active={isSelected} />
                      <span className="truncate">{vaultName}</span>
                    </span>
                    <span className={countClass(isSelected)}>{itemCount}</span>
                  </button>
                  {vault.decryptError ? (
                    <p className="px-2.5 pb-1.5 text-[11px] text-danger">
                      Decrypt failed
                    </p>
                  ) : null}
                  {isSelected && vault.metadata ? (
                    <div className="flex items-center gap-0.5 px-2 pb-1.5">
                      <button
                        type="button"
                        title="Share vault"
                        aria-label={`Share ${vaultName}`}
                        className="btn-tactile inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-muted hover:bg-canvas hover:text-ink"
                        onClick={() => {
                          props.onShareVault(vault);
                          props.onCloseMobile?.();
                        }}
                      >
                        <IconShare className="h-3 w-3" />
                        Share
                      </button>
                      <button
                        type="button"
                        title="Rename vault"
                        aria-label={`Rename ${vaultName}`}
                        className="btn-tactile inline-flex items-center justify-center rounded p-1 text-muted hover:bg-canvas hover:text-ink"
                        onClick={() => {
                          setRenamingVaultId(vault.envelope.id);
                          setRenameValue(vault.metadata?.name ?? "");
                        }}
                      >
                        <IconEdit className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        title="Delete vault"
                        aria-label={`Delete ${vaultName}`}
                        disabled={props.busy}
                        className="btn-tactile inline-flex items-center justify-center rounded p-1 text-muted hover:bg-danger-bg hover:text-danger disabled:opacity-40"
                        onClick={() => void props.onDeleteVault(vault)}
                      >
                        <IconTrash className="h-3 w-3" />
                      </button>
                    </div>
                  ) : null}
                </div>
              );
            })}

            {props.vaults.length === 0 && !showNewVault ? (
              <p className="px-2.5 py-1 text-xs text-subtle">
                No vaults yet.
              </p>
            ) : null}
          </nav>
        </div>

        {/* Tools section */}
        <div>
          <h2 className="mb-1 px-2.5 text-[11px] font-semibold uppercase tracking-[0.06em] text-kicker">
            Tools
          </h2>
          <div className="space-y-0.5">
            <button
              type="button"
              className={navItemClass(props.nav.type === "watchtower")}
              aria-current={
                props.nav.type === "watchtower" ? "true" : undefined
              }
              onClick={() => handleSelectNav({ type: "watchtower" })}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <IconWatchtower
                  className={`h-4 w-4 ${
                    props.nav.type === "watchtower" ? "text-brand" : "text-muted"
                  }`}
                />
                <span className="truncate">Watchtower</span>
              </span>
            </button>
            <button
              type="button"
              className={navItemClass(false)}
              onClick={() => {
                props.onOpenGenerator();
                props.onCloseMobile?.();
              }}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <IconGenerator className="h-4 w-4 text-muted" />
                <span className="truncate">Generator</span>
              </span>
            </button>
            <button
              type="button"
              className={navItemClass(false)}
              onClick={() => {
                props.onOpenImportExport();
                props.onCloseMobile?.();
              }}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <IconImportExport className="h-4 w-4 text-muted" />
                <span className="truncate">Import / Export</span>
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* Quiet bottom account footer */}
      <div className="shrink-0 space-y-2 border-t border-hairline px-3 py-3">
        <div className="flex items-center justify-between gap-2 px-1">
          <div className="flex min-w-0 items-center gap-2">
            <span
              className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotClass}`}
              title={props.syncLabel}
              aria-hidden="true"
            />
            <span
              className="min-w-0 truncate text-xs text-muted"
              title={`${props.email} — ${props.syncLabel}`}
            >
              {props.email}
            </span>
            <span aria-live="polite" className="sr-only">
              {props.syncLabel}
            </span>
          </div>
          <button
            type="button"
            aria-label="Sync now"
            title={props.syncLabel}
            disabled={props.syncStatus === "syncing"}
            className="btn-tactile shrink-0 rounded-md p-1 text-subtle hover:bg-badge hover:text-ink disabled:opacity-40"
            onClick={props.onSync}
          >
            <IconSync
              className={
                props.syncStatus === "syncing"
                  ? "h-3.5 w-3.5 animate-spin"
                  : "h-3.5 w-3.5"
              }
            />
          </button>
        </div>

        <button
          type="button"
          className="btn-tactile mb-1.5 flex w-full items-center justify-center gap-1.5 rounded-lg border border-hairline bg-canvas px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-badge"
          onClick={() => {
            props.onOpenPairExtension();
            props.onCloseMobile?.();
          }}
        >
          <svg
            className="h-3.5 w-3.5 shrink-0 text-brand"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <rect x="3" y="3" width="7" height="7" rx="1" />
            <rect x="14" y="3" width="7" height="7" rx="1" />
            <rect x="3" y="14" width="7" height="7" rx="1" />
            <path d="M14 14h3v3h-3zM20 14v3h-1M14 20h3M20 20h.01" />
          </svg>
          <span>Pair Extension (QR)</span>
        </button>

        <div className="flex items-center justify-between gap-1">
          <button
            type="button"
            className={`btn-tactile inline-flex items-center justify-center gap-1 whitespace-nowrap rounded-md px-1.5 py-1.5 text-[11.5px] font-medium ${
              props.nav.type === "settings"
                ? "bg-brand-soft text-brand"
                : "text-muted hover:bg-badge hover:text-ink"
            }`}
            aria-current={props.nav.type === "settings" ? "true" : undefined}
            onClick={() => handleSelectNav({ type: "settings" })}
          >
            <IconSettings className="h-3.5 w-3.5 shrink-0" />
            <span>Settings</span>
          </button>
          <button
            type="button"
            className="btn-tactile inline-flex items-center justify-center gap-1 whitespace-nowrap rounded-md px-1.5 py-1.5 text-[11.5px] font-medium text-muted hover:bg-badge hover:text-ink"
            onClick={props.onLock}
          >
            <IconLock className="h-3.5 w-3.5 shrink-0" />
            <span>Lock</span>
          </button>
          <button
            type="button"
            className="btn-tactile inline-flex items-center justify-center gap-1 whitespace-nowrap rounded-md px-1.5 py-1.5 text-[11.5px] font-medium text-muted hover:bg-danger-bg hover:text-danger"
            onClick={props.onLogout}
          >
            <IconLogout className="h-3.5 w-3.5 shrink-0" />
            <span>Sign out</span>
          </button>
        </div>
      </div>
    </aside>
  );
}
