import { useEffect, useMemo, useState } from "react";
import type { ItemEntry } from "../types";
import {
  copyToClipboard,
  inputClass,
  itemKindLabel,
  itemSummary,
  secondaryButtonClass,
} from "../utils";
import { generateTotp, searchItems } from "../wasm";

export function CommandPalette(props: {
  items: ItemEntry[];
  onClose: () => void;
  onSelectItem: (item: ItemEntry) => void;
}) {
  const [query, setQuery] = useState("");
  const [rankedIds, setRankedIds] = useState<string[] | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);
  const [feedback, setFeedback] = useState<string | null>(null);

  const decryptedItems = useMemo(
    () => props.items.filter((i) => i.data !== null),
    [props.items],
  );

  useEffect(() => {
    const trimmed = query.trim();
    if (!trimmed) {
      setRankedIds(null);
      setActiveIndex(0);
      return;
    }
    let cancelled = false;
    void searchItems(
      decryptedItems.map((i) => i.data!),
      trimmed,
      false,
    )
      .then((hits) => {
        if (!cancelled) {
          setRankedIds(hits.map((h) => h.item_id));
          setActiveIndex(0);
        }
      })
      .catch(() => {
        if (!cancelled) setRankedIds([]);
      });
    return () => {
      cancelled = true;
    };
  }, [query, decryptedItems]);

  const results = useMemo(() => {
    if (rankedIds === null) return decryptedItems.slice(0, 12);
    const byId = new Map(decryptedItems.map((i) => [i.envelope.id, i]));
    return rankedIds
      .map((id) => byId.get(id))
      .filter((i): i is ItemEntry => i !== undefined)
      .slice(0, 12);
  }, [decryptedItems, rankedIds]);

  const showFeedback = (msg: string) => {
    setFeedback(msg);
    setTimeout(() => setFeedback(null), 1500);
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((idx) =>
          results.length === 0 ? 0 : (idx + 1) % results.length,
        );
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((idx) =>
          results.length === 0
            ? 0
            : (idx - 1 + results.length) % results.length,
        );
      } else if (e.key === "Enter" && results[activeIndex]) {
        e.preventDefault();
        props.onSelectItem(results[activeIndex]);
        props.onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [results, activeIndex, props]);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Quick command palette"
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 p-4 pt-16 sm:pt-24"
      onClick={props.onClose}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-lg border border-neutral-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="border-b border-neutral-200 p-3">
          <input
            type="text"
            autoFocus
            aria-label="Search vault items"
            className={inputClass}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type to search items… (↑/↓ navigate, Enter open, Esc close)"
          />
          {feedback ? (
            <p className="mt-1.5 text-xs text-emerald-700">{feedback}</p>
          ) : null}
        </div>

        <ul className="max-h-96 overflow-y-auto divide-y divide-neutral-100">
          {results.length === 0 ? (
            <li className="px-4 py-6 text-center text-sm text-neutral-500">
              No matching items.
            </li>
          ) : (
            results.map((entry, idx) => {
              const data = entry.data!;
              const isActive = idx === activeIndex;
              const login = data.kind.type === "login" ? data.kind : null;
              return (
                <li
                  key={entry.envelope.id}
                  className={`flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 ${
                    isActive ? "bg-neutral-100" : "hover:bg-neutral-50"
                  }`}
                  onMouseEnter={() => setActiveIndex(idx)}
                >
                  <button
                    type="button"
                    className="min-w-0 flex-1 text-left"
                    onClick={() => {
                      props.onSelectItem(entry);
                      props.onClose();
                    }}
                  >
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-medium text-neutral-900">
                        {data.favorite ? "★ " : ""}
                        {data.title}
                      </span>
                      <span className="rounded bg-neutral-200/70 px-1.5 py-0.5 text-[10px] text-neutral-600">
                        {itemKindLabel(data.kind.type)}
                      </span>
                    </div>
                    <p className="truncate text-xs text-neutral-500">
                      {itemSummary(data)}
                    </p>
                  </button>

                  {login ? (
                    <div className="flex shrink-0 gap-1">
                      {login.username || login.email ? (
                        <button
                          type="button"
                          className={secondaryButtonClass}
                          onClick={() => {
                            void copyToClipboard(
                              login.username || login.email || "",
                              false,
                            ).then(() => showFeedback("Username copied"));
                          }}
                        >
                          User
                        </button>
                      ) : null}
                      {login.password ? (
                        <button
                          type="button"
                          className={secondaryButtonClass}
                          onClick={() => {
                            void copyToClipboard(login.password || "", true).then(
                              () => showFeedback("Password copied (clears in 30s)"),
                            );
                          }}
                        >
                          Pass
                        </button>
                      ) : null}
                      {login.totp ? (
                        <button
                          type="button"
                          className={secondaryButtonClass}
                          onClick={() => {
                            void generateTotp(
                              login.totp!,
                              Math.floor(Date.now() / 1000),
                            )
                              .then((res) => copyToClipboard(res.code, true))
                              .then(() =>
                                showFeedback("TOTP copied (clears in 30s)"),
                              );
                          }}
                        >
                          TOTP
                        </button>
                      ) : null}
                    </div>
                  ) : null}
                </li>
              );
            })
          )}
        </ul>
      </div>
    </div>
  );
}
