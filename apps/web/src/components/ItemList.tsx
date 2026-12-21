import type { ItemEntry, ItemKindType } from "../types";
import {
  cardClass,
  inputClass,
  itemKindLabel,
  itemSummary,
  primaryButtonClass,
  selectClass,
} from "../utils";

const KIND_FILTERS: { value: ItemKindType | "all"; label: string }[] = [
  { value: "all", label: "All" },
  { value: "login", label: "Logins" },
  { value: "secure_note", label: "Notes" },
  { value: "card", label: "Cards" },
  { value: "identity", label: "Identities" },
  { value: "ssh_key", label: "SSH" },
  { value: "api_credential", label: "API" },
];

export function ItemList(props: {
  heading: string;
  items: ItemEntry[];
  selectedItemId: string | null;
  search: string;
  onSearchChange: (q: string) => void;
  kindFilter: ItemKindType | "all";
  onKindFilterChange: (kind: ItemKindType | "all") => void;
  canCreate: boolean;
  onSelectItem: (item: ItemEntry) => void;
  onNewItem: (kind: ItemKindType) => void;
}) {
  return (
    <section
      aria-label="Items"
      className={`${cardClass} flex flex-col p-4`}
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-muted">
          {props.heading}
        </h2>
        <div className="flex items-center gap-1.5">
          <select
            aria-label="New item type"
            className={selectClass}
            defaultValue="login"
            id="new-item-kind-select"
          >
            <option value="login">Login</option>
            <option value="secure_note">Secure note</option>
            <option value="card">Card</option>
            <option value="identity">Identity</option>
            <option value="ssh_key">SSH key</option>
            <option value="api_credential">API credential</option>
          </select>
          <button
            type="button"
            className={`${primaryButtonClass} px-3.5 py-1.5 text-xs`}
            disabled={!props.canCreate}
            onClick={() => {
              const el = document.getElementById(
                "new-item-kind-select",
              ) as HTMLSelectElement | null;
              const kind = (el?.value ?? "login") as ItemKindType;
              props.onNewItem(kind);
            }}
          >
            + New
          </button>
        </div>
      </div>

      <input
        id="item-search"
        type="search"
        aria-label="Search items"
        className={inputClass}
        value={props.search}
        onChange={(e) => props.onSearchChange(e.target.value)}
        placeholder="Fuzzy search title, username, URL, tags…"
      />

      <div className="mt-2.5 flex flex-wrap gap-1.5">
        {KIND_FILTERS.map((filter) => (
          <button
            key={filter.value}
            type="button"
            className={`rounded-full px-2.5 py-1 text-xs font-medium transition-colors ${
              props.kindFilter === filter.value
                ? "bg-brand text-white shadow-sm"
                : "bg-sky text-muted hover:bg-brand-soft hover:text-brand"
            }`}
            onClick={() => props.onKindFilterChange(filter.value)}
          >
            {filter.label}
          </button>
        ))}
      </div>

      {props.items.length === 0 ? (
        <p className="mt-8 rounded-xl border border-dashed border-hairline bg-ice/60 px-4 py-6 text-center text-sm text-muted">
          {props.search
            ? "No items match your search."
            : "No items here yet."}
        </p>
      ) : (
        <ul className="mt-3 space-y-1">
          {props.items.map((item) => {
            const isSelected = props.selectedItemId === item.envelope.id;
            return (
              <li key={item.envelope.id}>
                <button
                  type="button"
                  disabled={!item.data}
                  onClick={() => props.onSelectItem(item)}
                  className={`w-full rounded-xl border px-3 py-2.5 text-left transition-all ${
                    isSelected
                      ? "border-blue-border bg-brand-soft shadow-[0_2px_8px_rgba(35,69,230,0.06)]"
                      : "border-transparent hover:bg-sky/70"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`truncate text-sm font-semibold ${
                        isSelected ? "text-brand" : "text-ink"
                      }`}
                    >
                      {item.data?.favorite ? (
                        <span className="mr-1 text-warn">★</span>
                      ) : null}
                      {item.data?.title ?? "(undecryptable item)"}
                    </span>
                    {item.data ? (
                      <span
                        className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          isSelected
                            ? "bg-canvas text-brand"
                            : "bg-ice text-muted"
                        }`}
                      >
                        {itemKindLabel(item.data.kind.type)}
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
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
