import { useEffect, useMemo, useState } from "react";
import type { ItemData, ItemEntry, WatchtowerReport } from "../types";
import { errorMessage, primaryButtonClass, secondaryButtonClass } from "../utils";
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
      barClass: "bg-emerald-600",
      textClass: "text-emerald-700",
    };
  }
  if (score >= 60) {
    return {
      label: "Fair",
      barClass: "bg-amber-500",
      textClass: "text-amber-700",
    };
  }
  return {
    label: "Needs attention",
    barClass: "bg-red-600",
    textClass: "text-red-700",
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
      className="space-y-5 rounded-lg border border-neutral-200 bg-white p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-neutral-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-neutral-900">Watchtower</h2>
          <p className="mt-1 text-xs text-neutral-500">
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
            : "Check Breaches (HIBP k-Anonymity)"}
        </button>
      </div>

      {error ? <ErrorBanner message={error} /> : null}
      {notice ? <NoticeBanner message={notice} /> : null}

      <div className="rounded-lg border border-neutral-200 bg-neutral-50 p-4">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <div className="text-xs font-medium uppercase tracking-wide text-neutral-500">
              Security Health Score
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-neutral-900">
                {score}
              </span>
              <span className="text-sm text-neutral-500">/ 100</span>
              <span className={`ml-2 text-sm font-semibold ${meta.textClass}`}>
                {meta.label}
              </span>
            </div>
          </div>
          <div className="text-xs text-neutral-500">
            {summary
              ? `${summary.logins_with_password} login(s) · ${summary.card_items} card(s)`
              : "Analyzing…"}
            {breachCheckedAt
              ? ` · breaches checked ${breachCheckedAt.toLocaleTimeString()}`
              : ""}
          </div>
        </div>
        <div className="mt-3 h-2.5 w-full overflow-hidden rounded-full bg-neutral-200">
          <div
            className={`h-full transition-all ${meta.barClass}`}
            style={{ width: `${Math.max(0, Math.min(100, score))}%` }}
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
              <ul className="divide-y divide-neutral-100">
                {report.breached_items.map((item) => (
                  <li
                    key={item.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2"
                  >
                    <div>
                      <div className="text-sm font-medium text-neutral-900">
                        {item.title}
                      </div>
                      <div className="text-xs text-red-700">
                        Found in {item.breach_count.toLocaleString()} breach record(s)
                      </div>
                    </div>
                    <button
                      type="button"
                      className={secondaryButtonClass}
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
              <div className="space-y-2">
                {report.reused_password_groups.map((group, idx) => (
                  <div
                    key={group.item_ids.join("-")}
                    className="rounded-md border border-amber-200 bg-amber-50 p-3"
                  >
                    <div className="mb-1.5 text-xs font-medium text-amber-900">
                      Group #{idx + 1} · {group.count} item(s) share the same password
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {group.items.map((ref) => (
                        <button
                          key={ref.item_id}
                          type="button"
                          className={secondaryButtonClass}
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
              <ul className="divide-y divide-neutral-100">
                {report.weak_passwords.map((item) => (
                  <li
                    key={item.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2"
                  >
                    <div>
                      <div className="text-sm font-medium text-neutral-900">
                        {item.title}
                      </div>
                      <div className="text-xs text-neutral-600">
                        {item.reason} ({item.length} chars, ~{item.entropy_bits} bits)
                      </div>
                    </div>
                    <button
                      type="button"
                      className={secondaryButtonClass}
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
              <ul className="divide-y divide-neutral-100">
                {report.missing_2fa_items.map((item) => (
                  <li
                    key={item.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2"
                  >
                    <span className="text-sm text-neutral-900">{item.title}</span>
                    <button
                      type="button"
                      className={secondaryButtonClass}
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
              <ul className="divide-y divide-neutral-100">
                {report.expired_cards.map((card) => (
                  <li
                    key={card.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2"
                  >
                    <div>
                      <div className="text-sm font-medium text-neutral-900">
                        {card.title}
                      </div>
                      <div className="text-xs text-red-700">
                        Expired ({String(card.exp_month).padStart(2, "0")}/{card.exp_year})
                      </div>
                    </div>
                    <button
                      type="button"
                      className={secondaryButtonClass}
                      onClick={() => props.onSelectItem(card.item_id)}
                    >
                      Open
                    </button>
                  </li>
                ))}
                {report.expiring_soon_cards.map((card) => (
                  <li
                    key={card.item_id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2"
                  >
                    <div>
                      <div className="text-sm font-medium text-neutral-900">
                        {card.title}
                      </div>
                      <div className="text-xs text-amber-700">
                        Expires in {card.days_until_expiry} day(s) (
                        {String(card.exp_month).padStart(2, "0")}/{card.exp_year})
                      </div>
                    </div>
                    <button
                      type="button"
                      className={secondaryButtonClass}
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
            <p className="rounded-md border border-emerald-200 bg-emerald-50 p-4 text-center text-sm text-emerald-800">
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
      ? "text-emerald-700"
      : tone === "red"
        ? "text-red-700"
        : tone === "amber"
          ? "text-amber-700"
          : "text-neutral-900";
  return (
    <div className="rounded-md border border-neutral-200 bg-white p-3">
      <div className="text-xs text-neutral-500">{label}</div>
      <div className={`mt-1 text-2xl font-semibold ${countClass}`}>{count}</div>
      {sub ? <div className="mt-0.5 text-[11px] text-neutral-500">{sub}</div> : null}
    </div>
  );
}

function FindingSection({
  title,
  children,
}: {
  title: string;
  children: import("react").ReactNode;
}) {
  return (
    <div className="rounded-md border border-neutral-200 p-3">
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-neutral-600">
        {title}
      </h3>
      {children}
    </div>
  );
}
