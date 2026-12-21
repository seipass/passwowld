import { useState, type FormEvent } from "react";
import type { ItemEntry, VaultEntry } from "../types";
import { inputClass, secondaryButtonClass } from "../utils";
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
    `flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-2 text-left text-[13.5px] transition-colors ${
      active
        ? "bg-brand-soft font-semibold text-brand"
        : "font-medium text-ink hover:bg-sky"
    }`;

  const countBadgeClass = (active: boolean) =>
    `shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold tabular-nums ${
      active ? "bg-canvas text-brand" : "bg-canvas/70 text-muted"
    }`;

  const initial = (props.email.trim()[0] ?? "U").toUpperCase();

  const handleSelectNav = (next: NavSection) => {
    props.onSelectNav(next);
    props.onCloseMobile?.();
  };

  return (
    <aside
      aria-label="Navigation"
      className="flex h-full w-[248px] shrink-0 flex-col border-r border-hairline bg-ice"
    >
      {/* Top brand bar */}
      <div className="flex h-14 shrink-0 items-center justify-between gap-2 border-b border-hairline px-4">
        <div className="flex min-w-0 items-center gap-2">
          <h1 className="text-[19px] leading-none">
            <PasswowldWordmark />
          </h1>
          <span
            className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-semibold ${
              props.syncStatus === "error"
                ? "border-danger-border bg-danger-bg text-danger"
                : props.syncStatus === "syncing"
                  ? "border-blue-border bg-brand-soft text-brand"
                  : "border-safe-border bg-safe-bg text-safe"
            }`}
            title={props.syncLabel}
          >
            <span
              aria-hidden="true"
              className={`h-1.5 w-1.5 rounded-full ${
                props.syncStatus === "error"
                  ? "bg-danger"
                  : props.syncStatus === "syncing"
                    ? "animate-pulse bg-owl"
                    : "bg-safe"
              }`}
            />
            {props.syncStatus === "error"
              ? "Issue"
              : props.syncStatus === "syncing"
                ? "Sync"
                : "Live SSE"}
          </span>
        </div>
        {props.onCloseMobile ? (
          <button
            type="button"
            aria-label="Close navigation"
            className="rounded-lg p-1 text-muted hover:bg-sky hover:text-ink lg:hidden"
            onClick={props.onCloseMobile}
          >
            <IconClose />
          </button>
        ) : null}
      </div>

      {/* Scrollable middle navigation */}
      <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-3 py-3.5">
        {/* VAULTS section */}
        <div>
          <div className="mb-1.5 flex items-center justify-between px-2">
            <h2 className="text-[10.5px] font-bold uppercase tracking-wider text-muted">
              Vaults
            </h2>
            <button
              type="button"
              aria-label="New vault"
              title="Create vault"
              className="inline-flex h-6 w-6 items-center justify-center rounded-lg text-muted transition-colors hover:bg-sky hover:text-brand"
              onClick={() => setShowNewVault((v) => !v)}
            >
              <IconPlus className="h-3.5 w-3.5" />
            </button>
          </div>

          {showNewVault ? (
            <form
              onSubmit={submitNewVault}
              className="mb-2 space-y-1.5 rounded-xl border border-blue-border bg-canvas p-2 shadow-sm"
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
                  className="inline-flex flex-1 items-center justify-center rounded-full bg-brand px-2.5 py-1 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50"
                  disabled={props.busy || !newVaultName.trim()}
                >
                  Add
                </button>
                <button
                  type="button"
                  className="inline-flex items-center justify-center rounded-full border border-hairline bg-canvas px-2.5 py-1 text-xs font-medium text-muted hover:bg-sky"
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
            <button
              type="button"
              className={navItemClass(props.nav.type === "all")}
              aria-current={props.nav.type === "all" ? "true" : undefined}
              onClick={() => handleSelectNav({ type: "all" })}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <span
                  className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg ${
                    props.nav.type === "all"
                      ? "bg-brand text-white"
                      : "bg-canvas text-brand"
                  }`}
                >
                  <IconAllItems className="h-3.5 w-3.5" />
                </span>
                <span className="truncate">All items</span>
              </span>
              <span className={countBadgeClass(props.nav.type === "all")}>
                {props.items.length}
              </span>
            </button>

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
                    className="space-y-1.5 rounded-xl border border-blue-border bg-canvas p-2"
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
                        className={`${secondaryButtonClass} flex-1 py-1 text-xs`}
                        disabled={props.busy}
                      >
                        Save
                      </button>
                      <button
                        type="button"
                        className={`${secondaryButtonClass} py-1 text-xs`}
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
                  className={`group rounded-xl transition-colors ${
                    isSelected ? "bg-brand-soft" : "hover:bg-sky"
                  }`}
                >
                  <div className="flex items-center gap-1 pr-1.5">
                    <button
                      type="button"
                      className={`flex min-w-0 flex-1 items-center justify-between gap-2 rounded-xl px-2.5 py-2 text-left text-[13.5px] ${
                        isSelected
                          ? "font-semibold text-brand"
                          : "font-medium text-ink"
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
                        <VaultBadge id={vault.envelope.id} name={vaultName} />
                        <span className="truncate">{vaultName}</span>
                      </span>
                      <span className={countBadgeClass(isSelected)}>
                        {itemCount}
                      </span>
                    </button>
                  </div>
                  {vault.decryptError ? (
                    <p className="px-3 pb-1.5 text-[11px] text-danger">
                      Decrypt failed
                    </p>
                  ) : null}
                  {vault.metadata ? (
                    <div
                      className={`items-center gap-1 px-2.5 pb-1.5 ${
                        isSelected
                          ? "flex"
                          : "hidden group-focus-within:flex group-hover:flex"
                      }`}
                    >
                      <button
                        type="button"
                        title="Share vault"
                        aria-label={`Share ${vaultName}`}
                        className="inline-flex items-center gap-1 rounded-full border border-blue-border/70 bg-canvas px-2 py-0.5 text-[11px] font-medium text-brand transition-colors hover:bg-brand hover:text-white"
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
                        className="inline-flex items-center justify-center rounded-full border border-hairline bg-canvas p-1 text-muted transition-colors hover:border-blue-border hover:text-ink"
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
                        className="inline-flex items-center justify-center rounded-full border border-danger-border/70 bg-canvas p-1 text-danger transition-colors hover:bg-danger-bg disabled:opacity-50"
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
              <p className="px-2.5 py-1.5 text-xs text-muted">
                No vaults yet. Click + to create one.
              </p>
            ) : null}

            <button
              type="button"
              className={navItemClass(props.nav.type === "trash")}
              aria-current={props.nav.type === "trash" ? "true" : undefined}
              onClick={() => handleSelectNav({ type: "trash" })}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <span
                  className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg ${
                    props.nav.type === "trash"
                      ? "bg-brand text-white"
                      : "bg-canvas text-muted"
                  }`}
                >
                  <IconTrash className="h-3.5 w-3.5" />
                </span>
                <span className="truncate">Trash</span>
              </span>
              {typeof props.trashCount === "number" && props.trashCount > 0 ? (
                <span className={countBadgeClass(props.nav.type === "trash")}>
                  {props.trashCount}
                </span>
              ) : null}
            </button>
          </nav>
        </div>

        {/* SECURITY & TOOLS section */}
        <div>
          <h2 className="mb-1.5 px-2 text-[10.5px] font-bold uppercase tracking-wider text-muted">
            Security &amp; Tools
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
                <span
                  className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg ${
                    props.nav.type === "watchtower"
                      ? "bg-brand text-white"
                      : "bg-canvas text-safe"
                  }`}
                >
                  <IconWatchtower className="h-3.5 w-3.5" />
                </span>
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
                <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-canvas text-brand">
                  <IconGenerator className="h-3.5 w-3.5" />
                </span>
                <span className="truncate">Password generator</span>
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
                <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-canvas text-muted">
                  <IconImportExport className="h-3.5 w-3.5" />
                </span>
                <span className="truncate">Import / Export</span>
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* Pinned bottom account footer */}
      <div className="shrink-0 space-y-2.5 border-t border-hairline bg-ice px-3 py-3">
        <div className="flex items-center justify-between gap-2 rounded-lg bg-canvas/70 px-2.5 py-1.5">
          <p
            aria-live="polite"
            className="flex min-w-0 items-center gap-1.5 truncate text-[11px] font-medium text-muted"
            title={props.syncLabel}
          >
            <span
              aria-hidden="true"
              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                props.syncStatus === "error"
                  ? "bg-danger"
                  : props.syncStatus === "syncing"
                    ? "animate-pulse bg-owl"
                    : "bg-safe"
              }`}
            />
            <span className="truncate">{props.syncLabel}</span>
          </p>
          <button
            type="button"
            aria-label="Sync now"
            title="Sync now"
            disabled={props.syncStatus === "syncing"}
            className="shrink-0 rounded-md p-1 text-muted transition-colors hover:bg-sky hover:text-brand disabled:opacity-50"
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

        <div className="flex items-center gap-2.5 px-1">
          <span
            aria-hidden="true"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-blue-border bg-brand-soft text-xs font-bold text-brand"
          >
            {initial}
          </span>
          <span
            className="min-w-0 flex-1 truncate text-xs font-semibold text-ink"
            title={props.email}
          >
            {props.email}
          </span>
        </div>

        <div className="grid grid-cols-3 gap-1">
          <button
            type="button"
            className={`inline-flex flex-col items-center justify-center gap-0.5 rounded-xl px-1.5 py-1.5 text-[11px] font-medium transition-colors ${
              props.nav.type === "settings"
                ? "bg-brand-soft text-brand"
                : "text-muted hover:bg-sky hover:text-ink"
            }`}
            aria-current={props.nav.type === "settings" ? "true" : undefined}
            onClick={() => handleSelectNav({ type: "settings" })}
          >
            <IconSettings className="h-3.5 w-3.5" />
            <span>Settings</span>
          </button>
          <button
            type="button"
            className="inline-flex flex-col items-center justify-center gap-0.5 rounded-xl px-1.5 py-1.5 text-[11px] font-medium text-muted transition-colors hover:bg-sky hover:text-ink"
            onClick={props.onLock}
          >
            <IconLock className="h-3.5 w-3.5" />
            <span>Lock</span>
          </button>
          <button
            type="button"
            className="inline-flex flex-col items-center justify-center gap-0.5 rounded-xl px-1.5 py-1.5 text-[11px] font-medium text-muted transition-colors hover:bg-danger-bg hover:text-danger"
            onClick={props.onLogout}
          >
            <IconLogout className="h-3.5 w-3.5" />
            <span>Sign out</span>
          </button>
        </div>
      </div>
    </aside>
  );
}
