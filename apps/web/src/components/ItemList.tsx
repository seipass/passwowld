import type { ItemEntry, ItemKindType } from "../types";
import { itemSummary } from "../utils";
import { ITEM_KIND_OPTIONS, ItemBadge } from "./ItemBadge";

export type ItemSortMode = "alpha" | "recent";

export function ItemList(props: {
  heading: string;
  items: ItemEntry[];
  selectedItemId: string | null;
  search: string;
  kindFilter: ItemKindType | "all";
  onKindFilterChange: (kind: ItemKindType | "all") => void;
  sortMode: ItemSortMode;
  onSortModeChange: (mode: ItemSortMode) => void;
  onSelectItem: (item: ItemEntry) => void;
}) {
  return (
    <section
      aria-label="Items"
      className="flex h-full min-h-0 w-full shrink-0 flex-col border-r border-hairline bg-canvas md:w-[308px]"
    >
      {/* Compact quiet toolbar */}
      <div className="shrink-0 space-y-1.5 border-b border-hairline px-3.5 py-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-baseline gap-2">
            <h2 className="truncate text-[13px] font-semibold tracking-tight text-ink">
              {props.heading}
            </h2>
            <span className="shrink-0 text-xs tabular-nums text-subtle">
              {props.items.length}
            </span>
          </div>
          <button
            type="button"
            title={
              props.sortMode === "alpha"
                ? "Sorted alphabetically — click for most recent"
                : "Sorted by recently updated — click for A–Z"
            }
            className="btn-tactile shrink-0 rounded-md px-1.5 py-0.5 text-[11.5px] font-medium text-muted hover:bg-badge hover:text-ink"
            onClick={() =>
              props.onSortModeChange(
                props.sortMode === "alpha" ? "recent" : "alpha",
              )
            }
          >
            {props.sortMode === "alpha" ? "A–Z" : "Recent"}
          </button>
        </div>

        <div className="flex items-center">
          <select
            aria-label="Filter by item type"
            value={props.kindFilter}
            onChange={(e) =>
              props.onKindFilterChange(e.target.value as ItemKindType | "all")
            }
            className="cursor-pointer rounded-md bg-transparent py-0.5 pr-1 text-xs font-medium text-muted transition-colors duration-150 hover:text-ink focus:outline-none focus:ring-2 focus:ring-owl/20"
          >
            <option value="all">All types</option>
            {ITEM_KIND_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.shortLabel}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Airy icon-led item list */}
      <div className="min-h-0 flex-1 overflow-y-auto px-2 py-2">
        {props.items.length === 0 ? (
          <div className="px-4 py-12 text-center">
            <p className="text-[13px] font-medium text-ink">
              {props.search ? "No matching items" : "No items yet"}
            </p>
            <p className="mt-1 text-xs text-muted">
              {props.search
                ? "Try a different search or type filter."
                : "Click + New to add your first item."}
            </p>
          </div>
        ) : (
          <ul className="space-y-0.5">
            {props.items.map((item) => {
              const isSelected = props.selectedItemId === item.envelope.id;
              const hasTotp =
                item.data?.kind.type === "login" && Boolean(item.data.kind.totp);
              return (
                <li key={item.envelope.id}>
                  <button
                    type="button"
                    disabled={!item.data}
                    onClick={() => props.onSelectItem(item)}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition-colors duration-150 ${
                      isSelected
                        ? "bg-brand-row ring-1 ring-inset ring-brand-row-ring"
                        : "hover:bg-page"
                    } disabled:opacity-60`}
                  >
                    <ItemBadge
                      kind={item.data?.kind.type ?? "login"}
                      title={item.data?.title ?? "?"}
                      size="md"
                      active={isSelected}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`truncate text-[13.5px] font-medium leading-snug ${
                            isSelected ? "text-brand" : "text-ink"
                          }`}
                        >
                          {item.data?.title ?? "(undecryptable item)"}
                        </span>
                        {hasTotp ? (
                          <span className="shrink-0 text-[10.5px] font-medium tabular-nums text-subtle">
                            2FA
                          </span>
                        ) : null}
                      </div>
                      <p className="mt-0.5 truncate text-xs text-muted">
                        {item.decryptError
                          ? `Decrypt failed: ${item.decryptError}`
                          : item.data
                            ? itemSummary(item.data)
                            : ""}
                      </p>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}
