/**
 * Closed Shadow DOM Passkey confirmation & account picker modal.
 *
 * SECURITY:
 * - Rendered exclusively inside `host.attachShadow({ mode: "closed" })` so page
 *   JavaScript cannot inspect credentials, read RP metadata, or auto-click approval.
 * - Uses ONLY `document.createElement` + `textContent` (zero `innerHTML`).
 */
import type { PasskeySummary } from "../shared/messages";

const PROMPT_CSS = `
  :host {
    all: initial;
    position: fixed;
    inset: 0;
    z-index: 2147483647;
    display: flex;
    align-items: flex-start;
    justify-content: center;
    padding-top: 12vh;
    background: rgba(2, 6, 23, 0.58);
    backdrop-filter: blur(2px);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }
  .card {
    box-sizing: border-box;
    width: min(420px, 92vw);
    background: #0f172a;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 14px;
    padding: 18px;
    box-shadow: 0 24px 64px rgba(2, 6, 23, 0.7);
  }
  .badge {
    display: inline-block;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: #93c5fd;
    background: #1e3a8a;
    padding: 3px 8px;
    border-radius: 999px;
    margin-bottom: 10px;
  }
  .title {
    font-size: 16px;
    font-weight: 700;
    margin: 0 0 6px;
    color: #f8fafc;
    word-break: break-word;
  }
  .desc {
    font-size: 13px;
    line-height: 1.45;
    color: #cbd5e1;
    margin: 0 0 14px;
    word-break: break-word;
  }
  .list {
    list-style: none;
    margin: 0 0 14px;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 240px;
    overflow-y: auto;
  }
  .option {
    box-sizing: border-box;
    width: 100%;
    text-align: left;
    border: 1px solid #334155;
    background: #1e293b;
    color: #f8fafc;
    border-radius: 10px;
    padding: 10px 12px;
    cursor: pointer;
    font-family: inherit;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .option[data-selected="true"] {
    border-color: #3b82f6;
    background: #172554;
  }
  .option:hover {
    border-color: #60a5fa;
  }
  .opt-title {
    font-size: 13px;
    font-weight: 600;
    color: #f8fafc;
  }
  .opt-user {
    font-size: 12px;
    color: #94a3b8;
    word-break: break-all;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  button.btn {
    all: initial;
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    padding: 8px 14px;
    border-radius: 8px;
    cursor: pointer;
  }
  button.cancel {
    color: #e2e8f0;
    background: #1e293b;
    border: 1px solid #334155;
  }
  button.cancel:hover {
    background: #334155;
  }
  button.primary {
    color: #ffffff;
    background: #2563eb;
  }
  button.primary:hover {
    background: #1d4ed8;
  }
`;

export class PasskeyPromptController {
  private host: HTMLDivElement | null = null;
  private cancelPending: (() => void) | null = null;
  private keydownHandler: ((e: KeyboardEvent) => void) | null = null;

  confirmCreate(params: {
    rpId: string;
    rpName?: string;
    userName?: string;
  }): Promise<boolean> {
    this.dismiss();

    return new Promise((resolve) => {
      let settled = false;
      const finish = (accepted: boolean) => {
        if (settled) return;
        settled = true;
        this.cleanupDom();
        resolve(accepted);
      };

      const { host, shadow, card } = this.createShell(
        "Passwowld create passkey confirmation",
      );

      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = "Passwowld Passkey";

      const title = document.createElement("h3");
      title.className = "title";
      title.textContent = `Create Passkey for ${params.rpId}`;

      const desc = document.createElement("p");
      desc.className = "desc";
      const accountLabel = params.userName?.trim() || "this account";
      const rpLabel =
        params.rpName?.trim() && params.rpName.trim() !== params.rpId
          ? ` (${params.rpName.trim()})`
          : "";
      desc.textContent = `Save a hardware-bound passkey for ${accountLabel}${rpLabel} in your encrypted vault.`;

      const actions = document.createElement("div");
      actions.className = "actions";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn cancel";
      cancelBtn.setAttribute("data-action", "cancel");
      cancelBtn.textContent = "Use device / cancel";
      cancelBtn.addEventListener("click", () => finish(false));

      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "btn primary";
      confirmBtn.setAttribute("data-action", "approve");
      confirmBtn.textContent = "Use Passwowld";
      confirmBtn.addEventListener("click", () => finish(true));

      actions.append(cancelBtn, confirmBtn);
      card.append(badge, title, desc, actions);
      shadow.append(card);
      document.documentElement.append(host);

      const onKeyDown = (e: KeyboardEvent) => {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          finish(false);
        }
      };
      this.host = host;
      this.cancelPending = () => finish(false);
      this.keydownHandler = onKeyDown;
      window.addEventListener("keydown", onKeyDown, true);
      confirmBtn.focus();
    });
  }

  chooseAssertion(params: {
    rpId: string;
    passkeys: PasskeySummary[];
  }): Promise<PasskeySummary | null> {
    this.dismiss();
    if (params.passkeys.length === 0) {
      return Promise.resolve(null);
    }

    return new Promise((resolve) => {
      let settled = false;
      let selectedIndex = 0;
      const optionButtons: HTMLButtonElement[] = [];

      const finish = (choice: PasskeySummary | null) => {
        if (settled) return;
        settled = true;
        this.cleanupDom();
        resolve(choice);
      };

      const updateSelection = (idx: number) => {
        selectedIndex =
          ((idx % params.passkeys.length) + params.passkeys.length) %
          params.passkeys.length;
        optionButtons.forEach((btn, i) => {
          btn.setAttribute("data-selected", i === selectedIndex ? "true" : "false");
        });
      };

      const { host, shadow, card } = this.createShell(
        "Passwowld passkey sign-in picker",
      );

      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = "Passwowld Passkey";

      const title = document.createElement("h3");
      title.className = "title";
      const single = params.passkeys[0]!;
      title.textContent =
        params.passkeys.length === 1 && single.userName
          ? `Sign in with Passkey (${single.userName})`
          : `Sign in with Passkey`;

      const desc = document.createElement("p");
      desc.className = "desc";
      desc.textContent = `Choose a passkey saved for ${params.rpId}.`;

      const list = document.createElement("ul");
      list.className = "list";
      list.setAttribute("role", "listbox");

      params.passkeys.forEach((pk, idx) => {
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "option";
        btn.setAttribute("role", "option");
        btn.setAttribute("data-selected", idx === 0 ? "true" : "false");

        const optTitle = document.createElement("span");
        optTitle.className = "opt-title";
        optTitle.textContent = pk.title || pk.rpName || pk.rpId;

        const optUser = document.createElement("span");
        optUser.className = "opt-user";
        optUser.textContent = pk.userName || pk.rpId;

        btn.append(optTitle, optUser);
        btn.addEventListener("click", () => {
          updateSelection(idx);
          finish(pk);
        });
        optionButtons.push(btn);
        li.append(btn);
        list.append(li);
      });

      const actions = document.createElement("div");
      actions.className = "actions";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn cancel";
      cancelBtn.setAttribute("data-action", "cancel");
      cancelBtn.textContent = "Use device / cancel";
      cancelBtn.addEventListener("click", () => finish(null));

      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "btn primary";
      confirmBtn.setAttribute("data-action", "approve");
      confirmBtn.textContent = "Use Passwowld";
      confirmBtn.addEventListener("click", () =>
        finish(params.passkeys[selectedIndex] ?? null),
      );

      actions.append(cancelBtn, confirmBtn);
      card.append(badge, title, desc, list, actions);
      shadow.append(card);
      document.documentElement.append(host);

      const onKeyDown = (e: KeyboardEvent) => {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          finish(null);
        } else if (e.key === "ArrowDown") {
          e.preventDefault();
          updateSelection(selectedIndex + 1);
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          updateSelection(selectedIndex - 1);
        } else if (e.key === "Enter") {
          const active = document.activeElement;
          if (active !== host && active !== null && host.contains(active)) {
            return;
          }
          e.preventDefault();
          e.stopPropagation();
          finish(params.passkeys[selectedIndex] ?? null);
        }
      };
      this.host = host;
      this.cancelPending = () => finish(null);
      this.keydownHandler = onKeyDown;
      window.addEventListener("keydown", onKeyDown, true);
      confirmBtn.focus();
    });
  }

  dismiss(): void {
    if (this.cancelPending) {
      const cancel = this.cancelPending;
      this.cancelPending = null;
      cancel();
    } else {
      this.cleanupDom();
    }
  }

  private createShell(ariaLabel: string): {
    host: HTMLDivElement;
    shadow: ShadowRoot;
    card: HTMLDivElement;
  } {
    const host = document.createElement("div");
    host.setAttribute("data-passwowld-ui", "passkey-prompt");
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = PROMPT_CSS;
    shadow.append(style);

    const card = document.createElement("div");
    card.className = "card";
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-modal", "true");
    card.setAttribute("aria-label", ariaLabel);

    return { host, shadow, card };
  }

  private cleanupDom(): void {
    if (this.keydownHandler) {
      window.removeEventListener("keydown", this.keydownHandler, true);
      this.keydownHandler = null;
    }
    this.cancelPending = null;
    if (this.host) {
      this.host.remove();
      this.host = null;
    }
  }
}
