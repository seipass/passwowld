import type { ItemEntry, ItemKindType } from "../types";
import { itemSummary } from "../utils";
import { ITEM_KIND_OPTIONS, ItemBadge } from "./ItemBadge";

export type ItemSortMode = "alpha" | "recent";

const KIND_FILTERS: { value: ItemKindType | "all"; label: string }[] = [
  { value: "all", label: "All" },
  ...ITEM_KIND_OPTIONS.map((opt) => ({
    value: opt.value,
    label: opt.shortLabel,
  })),
];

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
      className="flex h-full min-h-0 w-full shrink-0 flex-col border-r border-hairline bg-canvas md:w-[340px]"
    >
      {/* Compact top toolbar */}
      <div className="shrink-0 space-y-2.5 border-b border-hairline px-3.5 pb-2.5 pt-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <h2 className="truncate text-sm font-bold tracking-tight text-ink">
              {props.heading}
            </h2>
            <span className="shrink-0 rounded-full bg-ice px-2 py-0.5 text-[11px] font-semibold tabular-nums text-muted">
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
            className="shrink-0 rounded-full border border-hairline bg-page px-2.5 py-0.5 text-[11px] font-medium text-muted transition-colors hover:border-blue-border hover:text-brand"
            onClick={() =>
              props.onSortModeChange(
                props.sortMode === "alpha" ? "recent" : "alpha",
              )
            }
          >
            {props.sortMode === "alpha" ? "A–Z" : "Recent"}
          </button>
        </div>

        <div className="flex items-center gap-1 overflow-x-auto pb-0.5">
          {KIND_FILTERS.map((filter) => {
            const active = props.kindFilter === filter.value;
            return (
              <button
                key={filter.value}
                type="button"
                aria-pressed={active}
                className={`shrink-0 rounded-full border px-2.5 py-1 text-[11.5px] font-medium transition-colors ${
                  active
                    ? "border-brand bg-brand text-white"
                    : "border-transparent bg-ice text-muted hover:border-blue-border hover:bg-sky hover:text-brand"
                }`}
                onClick={() => props.onKindFilterChange(filter.value)}
              >
                {filter.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Dense icon-led item list */}
      <div className="min-h-0 flex-1 overflow-y-auto p-2">
        {props.items.length === 0 ? (
          <div className="mx-1.5 mt-8 rounded-2xl border border-dashed border-hairline bg-ice/60 px-4 py-8 text-center">
            <p className="text-sm font-medium text-ink">
              {props.search
                ? "No matching items"
                : "No items here yet"}
            </p>
            <p className="mt-1 text-xs text-muted">
              {props.search
                ? "Try a different search term or type filter."
                : "Click + New above to add your first item."}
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
                    className={`flex w-full items-center gap-3 rounded-xl border px-2.5 py-2 text-left transition-all ${
                      isSelected
                        ? "border-blue-border bg-brand-soft"
                        : "border-transparent hover:bg-sky/70"
                    } disabled:opacity-60`}
                  >
                    <ItemBadge
                      kind={item.data?.kind.type ?? "login"}
                      title={item.data?.title ?? "?"}
                      size="md"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-1.5">
                        <span
                          className={`truncate text-[13.5px] font-semibold leading-snug ${
                            isSelected ? "text-brand" : "text-ink"
                          }`}
                        >
                          {item.data?.title ?? "(undecryptable item)"}
                        </span>
                        <span className="flex shrink-0 items-center gap-1">
                          {hasTotp ? (
                            <span className="rounded-full border border-safe-border bg-safe-bg px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-wide text-safe">
                              2FA
                            </span>
                          ) : null}
                          {item.data?.favorite ? (
                            <span
                              aria-label="Favorite"
                              className="text-xs leading-none text-warn"
                            >
                              ★
                            </span>
                          ) : null}
                        </span>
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
