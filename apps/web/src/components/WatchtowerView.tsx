import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { ItemData, ItemEntry, WatchtowerReport } from "../types";
import {
  errorMessage,
  primaryButtonClass,
  ghostButtonClass,
} from "../utils";
import {
  analyzeVaultHealth,
  hibpSha1PrefixSuffix,
  nowRfc3339,
  parseHibpRangeResponse,
} from "../wasm";
import { ErrorBanner, NoticeBanner } from "./ui";

const HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/";

function scoreMeta(score: number): {
  label: string;
  barClass: string;
  textClass: string;
} {
  if (score >= 85) {
    return {
      label: "Strong",
      barClass: "bg-safe",
      textClass: "text-safe",
    };
  }
  if (score >= 60) {
    return {
      label: "Fair",
      barClass: "bg-warn",
      textClass: "text-warn",
    };
  }
  return {
    label: "Needs attention",
    barClass: "bg-danger",
    textClass: "text-danger",
  };
}

export function WatchtowerView(props: {
  items: ItemEntry[];
  onSelectItem: (itemId: string) => void;
}) {
  const [report, setReport] = useState<WatchtowerReport | null>(null);
  const [breachedCounts, setBreachedCounts] = useState<Record<string, number>>(
    {},
  );
  const [breachCheckedAt, setBreachCheckedAt] = useState<Date | null>(null);
  const [checkingBreaches, setCheckingBreaches] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const decryptedItems = useMemo(
    () =>
      props.items
        .map((i) => i.data)
        .filter((d): d is ItemData => d !== null),
    [props.items],
  );

  useEffect(() => {
    let cancelled = false;
    void analyzeVaultHealth(decryptedItems, nowRfc3339(), breachedCounts)
      .then((res) => {
        if (!cancelled) {
          setReport(res);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, [decryptedItems, breachedCounts]);

  const handleCheckBreaches = async () => {
    setCheckingBreaches(true);
    setError(null);
    setNotice(null);
    setProgress(null);
    try {
      // Compute 5-char SHA-1 prefixes inside WASM; only the prefix ever leaves the device.
      const targets: { itemId: string; prefix: string; suffix: string }[] = [];
      const uniquePrefixes = new Set<string>();
      for (const item of decryptedItems) {
        if (item.kind.type !== "login" || !item.kind.password) continue;
        const { prefix, suffix } = await hibpSha1PrefixSuffix(
          item.kind.password,
        );
        targets.push({ itemId: item.id, prefix, suffix });
        uniquePrefixes.add(prefix);
      }

      if (targets.length === 0) {
        setBreachedCounts({});
        setBreachCheckedAt(new Date());
        setNotice("No login passwords to check.");
        return;
      }

      const prefixList = [...uniquePrefixes];
      const rangeBodies = new Map<string, string>();
      for (let i = 0; i < prefixList.length; i += 1) {
        const prefix = prefixList[i];
        setProgress(`Checking prefix ${i + 1} / ${prefixList.length}…`);
        const res = await fetch(`${HIBP_RANGE_URL}${encodeURIComponent(prefix)}`);
        if (!res.ok) {
          throw new Error(
            `HIBP range API returned status ${res.status} for prefix ${prefix}.`,
          );
        }
        rangeBodies.set(prefix, await res.text());
      }

      const nextCounts: Record<string, number> = {};
      let found = 0;
      for (const t of targets) {
        const body = rangeBodies.get(t.prefix) ?? "";
        const count = await parseHibpRangeResponse(t.suffix, body);
        if (count > 0) {
          nextCounts[t.itemId] = count;
          found += 1;
        }
      }
      setBreachedCounts(nextCounts);
      setBreachCheckedAt(new Date());
      setNotice(
        found === 0
          ? `Checked ${targets.length} password(s) via k-Anonymity — no known breaches found.`
          : `Checked ${targets.length} password(s) — ${found} appeared in known data breaches.`,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCheckingBreaches(false);
      setProgress(null);
    }
  };

  const score = report?.overall_score ?? 100;
  const meta = scoreMeta(score);
  const summary = report?.summary;

  return (
    <section
      aria-label="Security Watchtower"
      className="space-y-6 rounded-xl border border-hairline bg-canvas p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-hairline pb-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">
            Watchtower
          </h2>
          <p className="mt-1 text-[13px] text-muted">
            Local zero-knowledge health report. Optional breach checks use HIBP
            k-Anonymity — only 5-character SHA-1 prefixes leave your browser.
          </p>
        </div>
        <button
          type="button"
          className={primaryButtonClass}
          disabled={checkingBreaches}
          onClick={() => void handleCheckBreaches()}
        >
          {checkingBreaches
            ? (progress ?? "Checking…")
            : "Check breaches"}
        </button>
      </div>

      {error ? <ErrorBanner message={error} /> : null}
      {notice ? <NoticeBanner message={notice} /> : null}

      <div className="border-b border-hairline pb-5">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-subtle">
              Security health score
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-4xl font-semibold tabular-nums tracking-tight text-ink">
                {score}
              </span>
              <span className="text-sm tabular-nums text-subtle">/ 100</span>
              <span className={`ml-1 text-xs font-medium ${meta.textClass}`}>
                {meta.label}
              </span>
            </div>
          </div>
          <div className="text-xs tabular-nums text-muted">
            {summary
              ? `${summary.logins_with_password} logins · ${summary.card_items} cards`
              : "Analyzing…"}
            {breachCheckedAt
              ? ` · checked ${breachCheckedAt.toLocaleTimeString()}`
              : ""}
          </div>
        </div>
        <div className="mt-4 h-1 w-full overflow-hidden rounded-full bg-hairline">
          <div
            className={`h-full rounded-full ${meta.barClass}`}
            style={{
              width: `${Math.max(0, Math.min(100, score))}%`,
              transition: "width 250ms cubic-bezier(0.23, 1, 0.32, 1)",
            }}
          />
        </div>
      </div>

      {summary ? (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          <SummaryCard label="Breached" count={summary.breached_count} tone="red" />
          <SummaryCard
            label="Reused Groups"
            count={summary.reused_group_count}
            sub={`${summary.reused_count} item(s)`}
            tone="amber"
          />
          <SummaryCard label="Weak Passwords" count={summary.weak_count} tone="amber" />
          <SummaryCard label="Missing 2FA" count={summary.missing_2fa_count} tone="neutral" />
          <SummaryCard
            label="Cards"
            count={summary.expired_card_count + summary.expiring_soon_card_count}
            sub={`${summary.expired_card_count} expired · ${summary.expiring_soon_card_count} soon`}
            tone={summary.expired_card_count > 0 ? "red" : "neutral"}
          />
        </div>
      ) : null}

      {report ? (
        <div className="space-y-4">
          {report.breached_items.length > 0 ? (
            <FindingSection title={`Breached Passwords (${report.breached_items.length})`}>
              <ul className="divide-y divide-hairline">
                {report.breached_items.map((item) => (
                  <li
                    key={item.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5"
                  >
                    <div>
                      <div className="text-sm font-medium text-ink">
                        {item.title}
                      </div>
                      <div className="text-xs font-medium text-danger">
                        Found in {item.breach_count.toLocaleString()} breach record(s)
                      </div>
                    </div>
                    <button
                      type="button"
                      className={ghostButtonClass}
                      onClick={() => props.onSelectItem(item.item_id)}
                    >
                      Open
                    </button>
                  </li>
                ))}
              </ul>
            </FindingSection>
          ) : null}

          {report.reused_password_groups.length > 0 ? (
            <FindingSection
              title={`Reused Password Groups (${report.reused_password_groups.length})`}
            >
              <div className="space-y-2.5">
                {report.reused_password_groups.map((group, idx) => (
                  <div
                    key={group.item_ids.join("-")}
                    className="rounded-lg border border-hairline bg-page p-3.5"
                  >
                    <div className="mb-2 text-xs font-medium text-warn">
                      Group #{idx + 1} · {group.count} items share the same password
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {group.items.map((ref) => (
                        <button
                          key={ref.item_id}
                          type="button"
                          className={ghostButtonClass}
                          onClick={() => props.onSelectItem(ref.item_id)}
                        >
                          {ref.title}
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </FindingSection>
          ) : null}

          {report.weak_passwords.length > 0 ? (
            <FindingSection title={`Weak Passwords (${report.weak_passwords.length})`}>
              <ul className="divide-y divide-hairline">
                {report.weak_passwords.map((item) => (
                  <li
                    key={item.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5"
                  >
                    <div>
                      <div className="text-sm font-medium text-ink">
                        {item.title}
                      </div>
                      <div className="text-xs text-muted">
                        {item.reason} ({item.length} chars, ~{item.entropy_bits} bits)
                      </div>
                    </div>
                    <button
                      type="button"
                      className={ghostButtonClass}
                      onClick={() => props.onSelectItem(item.item_id)}
                    >
                      Open
                    </button>
                  </li>
                ))}
              </ul>
            </FindingSection>
          ) : null}

          {report.missing_2fa_items.length > 0 ? (
            <FindingSection title={`Missing 2FA (${report.missing_2fa_items.length})`}>
              <ul className="divide-y divide-hairline">
                {report.missing_2fa_items.map((item) => (
                  <li
                    key={item.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5"
                  >
                    <span className="text-sm font-medium text-ink">{item.title}</span>
                    <button
                      type="button"
                      className={ghostButtonClass}
                      onClick={() => props.onSelectItem(item.item_id)}
                    >
                      Open
                    </button>
                  </li>
                ))}
              </ul>
            </FindingSection>
          ) : null}

          {report.expired_cards.length > 0 || report.expiring_soon_cards.length > 0 ? (
            <FindingSection
              title={`Expired / Expiring Cards (${report.expired_cards.length + report.expiring_soon_cards.length})`}
            >
              <ul className="divide-y divide-hairline">
                {report.expired_cards.map((card) => (
                  <li
                    key={card.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5"
                  >
                    <div>
                      <div className="text-sm font-medium text-ink">
                        {card.title}
                      </div>
                      <div className="text-xs font-medium text-danger">
                        Expired ({String(card.exp_month).padStart(2, "0")}/{card.exp_year})
                      </div>
                    </div>
                    <button
                      type="button"
                      className={ghostButtonClass}
                      onClick={() => props.onSelectItem(card.item_id)}
                    >
                      Open
                    </button>
                  </li>
                ))}
                {report.expiring_soon_cards.map((card) => (
                  <li
                    key={card.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5"
                  >
                    <div>
                      <div className="text-sm font-medium text-ink">
                        {card.title}
                      </div>
                      <div className="text-xs font-medium text-warn">
                        Expires in {card.days_until_expiry} day(s) (
                        {String(card.exp_month).padStart(2, "0")}/{card.exp_year})
                      </div>
                    </div>
                    <button
                      type="button"
                      className={ghostButtonClass}
                      onClick={() => props.onSelectItem(card.item_id)}
                    >
                      Open
                    </button>
                  </li>
                ))}
              </ul>
            </FindingSection>
          ) : null}

          {report.breached_items.length === 0 &&
          report.reused_password_groups.length === 0 &&
          report.weak_passwords.length === 0 &&
          report.missing_2fa_items.length === 0 &&
          report.expired_cards.length === 0 &&
          report.expiring_soon_cards.length === 0 ? (
            <p className="rounded-xl border border-safe-border bg-safe-bg p-4 text-center text-sm font-medium text-safe">
              No security issues detected across your decrypted vault items.
            </p>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

function SummaryCard({
  label,
  count,
  sub,
  tone,
}: {
  label: string;
  count: number;
  sub?: string;
  tone: "red" | "amber" | "neutral";
}) {
  const countClass =
    count === 0
      ? "text-ink"
      : tone === "red"
        ? "text-danger"
        : tone === "amber"
          ? "text-warn"
          : "text-ink";
  return (
    <div className="rounded-lg border border-hairline bg-canvas p-3.5">
      <div className="text-xs text-muted">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${countClass}`}>
        {count}
      </div>
      {sub ? <div className="mt-0.5 text-[11px] text-subtle">{sub}</div> : null}
    </div>
  );
}

function FindingSection({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <div className="border-t border-hairline-subtle pt-4 first:border-t-0 first:pt-0">
      <h3 className="mb-2 text-[11px] font-medium uppercase tracking-wider text-subtle">
        {title}
      </h3>
      {children}
    </div>
  );
}
