import type { ItemEntry, ItemKindType } from "../types";
import {
  inputClass,
  itemKindLabel,
  itemSummary,
  primaryButtonClass,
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
      className="flex flex-col rounded-lg border border-neutral-200 bg-white p-4 shadow-sm"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-neutral-500">
          {props.heading}
        </h2>
        <div className="flex items-center gap-1.5">
          <select
            aria-label="New item type"
            className="rounded-md border border-neutral-300 bg-white px-2 py-1.5 text-xs text-neutral-700"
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
            className={primaryButtonClass}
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

      <div className="mt-2 flex flex-wrap gap-1">
        {KIND_FILTERS.map((filter) => (
          <button
            key={filter.value}
            type="button"
            className={`rounded-full px-2.5 py-0.5 text-xs ${
              props.kindFilter === filter.value
                ? "bg-neutral-900 text-white"
                : "bg-neutral-100 text-neutral-600 hover:bg-neutral-200"
            }`}
            onClick={() => props.onKindFilterChange(filter.value)}
          >
            {filter.label}
          </button>
        ))}
      </div>

      {props.items.length === 0 ? (
        <p className="mt-6 text-center text-sm text-neutral-500">
          {props.search
            ? "No items match your search."
            : "No items here yet."}
        </p>
      ) : (
        <ul className="mt-3 divide-y divide-neutral-100">
          {props.items.map((item) => {
            const isSelected = props.selectedItemId === item.envelope.id;
            return (
              <li key={item.envelope.id}>
                <button
                  type="button"
                  disabled={!item.data}
                  onClick={() => props.onSelectItem(item)}
                  className={`w-full rounded-md px-2.5 py-2.5 text-left transition-colors ${
                    isSelected ? "bg-neutral-100" : "hover:bg-neutral-50"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-sm font-medium text-neutral-900">
                      {item.data?.favorite ? "★ " : ""}
                      {item.data?.title ?? "(undecryptable item)"}
                    </span>
                    {item.data ? (
                      <span className="shrink-0 rounded bg-neutral-100 px-1.5 py-0.5 text-[10px] font-medium text-neutral-600">
                        {itemKindLabel(item.data.kind.type)}
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-0.5 truncate text-xs text-neutral-500">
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
