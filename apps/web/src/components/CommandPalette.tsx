import { useEffect, useMemo, useState } from "react";
import type { ItemEntry } from "../types";
import {
  copyToClipboard,
  ghostButtonClass,
  itemKindLabel,
  itemSummary,
} from "../utils";
import { generateTotp, searchItems } from "../wasm";
import { PasswowldOwlIcon } from "./Brand";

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
      className="fixed inset-0 z-50 flex items-start justify-center bg-ink/25 p-4 pt-16 backdrop-blur-[2px] sm:pt-24"
      onClick={props.onClose}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-xl border border-hairline bg-canvas shadow-[0_12px_32px_rgba(15,23,42,0.1),0_2px_6px_rgba(15,23,42,0.04)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2.5">
            <PasswowldOwlIcon size={18} className="shrink-0" />
            <input
              type="text"
              autoFocus
              aria-label="Search vault items"
              className="min-w-0 flex-1 bg-transparent text-sm text-body placeholder:text-subtle focus:outline-none"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search items… (↑/↓ navigate, Enter open)"
            />
            <span className="shrink-0 font-mono text-[11px] text-subtle">
              ESC
            </span>
          </div>
          {feedback ? (
            <p className="mt-2 text-xs font-medium text-safe">{feedback}</p>
          ) : null}
        </div>

        <ul className="max-h-96 divide-y divide-hairline-subtle overflow-y-auto">
          {results.length === 0 ? (
            <li className="px-4 py-8 text-center text-sm text-muted">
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
                  className={`flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 ${
                    isActive ? "bg-brand-row" : "hover:bg-page"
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
                      <span
                        className={`truncate text-[13.5px] font-medium ${
                          isActive ? "text-brand" : "text-ink"
                        }`}
                      >
                        {data.title}
                      </span>
                      <span className="text-[11px] text-subtle">
                        {itemKindLabel(data.kind.type)}
                      </span>
                    </div>
                    <p className="truncate text-xs text-muted">
                      {itemSummary(data)}
                    </p>
                  </button>

                  {login ? (
                    <div className="flex shrink-0 gap-0.5">
                      {login.username || login.email ? (
                        <button
                          type="button"
                          className={ghostButtonClass}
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
                          className={ghostButtonClass}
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
                          className={ghostButtonClass}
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
