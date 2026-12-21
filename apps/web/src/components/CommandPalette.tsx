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
        className="w-full max-w-xl overflow-hidden rounded-2xl border border-blue-border bg-canvas shadow-[0_18px_44px_rgba(26,27,36,0.12),0_4px_12px_rgba(35,69,230,0.08)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="border-b border-hairline bg-ice p-3.5">
          <div className="mb-2 flex items-center justify-between text-xs font-medium text-muted">
            <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
              <PasswowldOwlIcon size={16} />
              Quick Command Palette
            </span>
            <span className="rounded-lg border border-hairline bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-subtle">
              ESC
            </span>
          </div>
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
            <p className="mt-2 rounded-lg border border-safe-border bg-safe-bg px-2.5 py-1 text-xs font-medium text-safe">
              {feedback}
            </p>
          ) : null}
        </div>

        <ul className="max-h-96 divide-y divide-hairline overflow-y-auto">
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
                  className={`flex flex-wrap items-center justify-between gap-2 px-4 py-3 transition-colors ${
                    isActive ? "bg-brand-soft" : "hover:bg-sky/60"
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
                        className={`truncate text-sm font-semibold ${
                          isActive ? "text-brand" : "text-ink"
                        }`}
                      >
                        {data.favorite ? (
                          <span className="mr-1 text-warn">★</span>
                        ) : null}
                        {data.title}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          isActive
                            ? "bg-canvas text-brand"
                            : "bg-ice text-muted"
                        }`}
                      >
                        {itemKindLabel(data.kind.type)}
                      </span>
                    </div>
                    <p className="truncate text-xs text-muted">
                      {itemSummary(data)}
                    </p>
                  </button>

                  {login ? (
                    <div className="flex shrink-0 gap-1">
                      {login.username || login.email ? (
                        <button
                          type="button"
                          className={`${secondaryButtonClass} px-2.5 py-1 text-xs`}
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
                          className={`${secondaryButtonClass} px-2.5 py-1 text-xs`}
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
                          className={`${secondaryButtonClass} px-2.5 py-1 text-xs`}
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
