/**
 * Closed Shadow DOM Quick Command Palette (`Cmd/Ctrl + K` or `Alt+Shift+K`).
 *
 * SECURITY:
 * - Renders exclusively inside `host.attachShadow({ mode: "closed" })`.
 * - Receives ONLY sanitized `PaletteSearchSummary[]` (never passwords or TOTP
 *   secrets) from `SEARCH_PALETTE`.
 * - Copying a field sends `COPY_FIELD` for a single item & field and schedules
 *   a 30-second clipboard auto-clear.
 */
import type {
  CopyableField,
  PaletteSearchSummary,
} from "../shared/messages";
import { copyWithAutoClear } from "./domFill";
import { sendContentMessage } from "./runtime";

const PALETTE_CSS = `
  :host {
    all: initial;
    position: fixed;
    inset: 0;
    z-index: 2147483647;
    display: flex;
    align-items: flex-start;
    justify-content: center;
    padding-top: 14vh;
    background: rgba(2, 6, 23, 0.55);
    backdrop-filter: blur(2px);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }
  .modal {
    box-sizing: border-box;
    width: min(520px, 92vw);
    background: #0f172a;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 14px;
    box-shadow: 0 24px 64px rgba(2, 6, 23, 0.65);
    overflow: hidden;
  }
  .search {
    box-sizing: border-box;
    width: 100%;
    border: none;
    outline: none;
    background: #0f172a;
    color: #f8fafc;
    font-size: 15px;
    padding: 14px 16px;
    border-bottom: 1px solid #1e293b;
  }
  .list {
    list-style: none;
    margin: 0;
    padding: 6px;
    max-height: 320px;
    overflow-y: auto;
  }
  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 9px 10px;
    border-radius: 8px;
  }
  .row[data-active="true"],
  .row:hover {
    background: #1e293b;
  }
  .meta {
    min-width: 0;
    flex: 1;
  }
  .title {
    font-size: 13px;
    font-weight: 600;
    color: #f8fafc;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sub {
    font-size: 12px;
    color: #94a3b8;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .actions {
    display: flex;
    gap: 6px;
    flex-shrink: 0;
  }
  button {
    all: initial;
    font-family: inherit;
    font-size: 11px;
    font-weight: 600;
    padding: 4px 8px;
    border-radius: 5px;
    background: #334155;
    color: #f8fafc;
    cursor: pointer;
  }
  button:hover {
    background: #2563eb;
  }
  .status {
    padding: 8px 14px;
    border-top: 1px solid #1e293b;
    font-size: 11px;
    color: #94a3b8;
    display: flex;
    justify-content: space-between;
  }
  .empty {
    padding: 20px;
    text-align: center;
    font-size: 13px;
    color: #94a3b8;
  }
`;

export class CommandPaletteController {
  private host: HTMLDivElement | null = null;
  private shadow: ShadowRoot | null = null;
  private results: PaletteSearchSummary[] = [];
  private activeIndex = 0;
  private statusText = "Enter: copy password • Esc: close";
  private searchSeq = 0;

  get isOpen(): boolean {
    return this.host !== null;
  }

  toggle(): void {
    if (this.isOpen) {
      this.close();
    } else {
      this.open();
    }
  }

  open(): void {
    if (this.host) return;
    const host = document.createElement("div");
    host.setAttribute("data-passwowld-ui", "command-palette");
    const shadow = host.attachShadow({ mode: "closed" });

    host.addEventListener("mousedown", (e) => {
      if (e.target === host) this.close();
    });

    this.host = host;
    this.shadow = shadow;
    this.results = [];
    this.activeIndex = 0;
    this.statusText = "Enter: copy password • Esc: close";

    this.renderShell();
    document.body.append(host);
    void this.runSearch("");
  }

  close(): void {
    if (this.host) {
      this.host.remove();
      this.host = null;
      this.shadow = null;
    }
  }

  private renderShell(): void {
    if (!this.shadow) return;
    this.shadow.replaceChildren();

    const style = document.createElement("style");
    style.textContent = PALETTE_CSS;

    const modal = document.createElement("div");
    modal.className = "modal";
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-label", "Passwowld Quick Palette");

    const input = document.createElement("input");
    input.className = "search";
    input.type = "text";
    input.placeholder = "Search Passwowld items…";
    input.autocomplete = "off";
    input.spellcheck = false;

    const list = document.createElement("ul");
    list.className = "list";
    list.setAttribute("data-role", "results");

    const status = document.createElement("div");
    status.className = "status";
    status.setAttribute("data-role", "status");
    status.textContent = this.statusText;

    input.addEventListener("input", () => {
      void this.runSearch(input.value);
    });

    input.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        this.close();
      } else if (e.key === "ArrowDown" && this.results.length > 0) {
        e.preventDefault();
        this.activeIndex = (this.activeIndex + 1) % this.results.length;
        this.renderResults();
      } else if (e.key === "ArrowUp" && this.results.length > 0) {
        e.preventDefault();
        this.activeIndex =
          (this.activeIndex - 1 + this.results.length) % this.results.length;
        this.renderResults();
      } else if (e.key === "Enter" && this.results.length > 0) {
        e.preventDefault();
        const selected = this.results[this.activeIndex];
        if (selected) {
          void this.copyField(selected.itemId, "password");
        }
      }
    });

    modal.append(input, list, status);
    this.shadow.append(style, modal);
    requestAnimationFrame(() => input.focus());
  }

  private async runSearch(query: string): Promise<void> {
    const seq = ++this.searchSeq;
    const res = await sendContentMessage({
      type: "SEARCH_PALETTE",
      query,
    });
    if (seq !== this.searchSeq || !this.shadow) return;

    if (!res.ok) {
      this.results = [];
      this.statusText =
        res.code === "VAULT_LOCKED"
          ? "Vault is locked. Unlock from the popup."
          : res.error;
      this.renderResults();
      return;
    }

    if ("results" in res) {
      this.results = res.results;
      this.activeIndex = res.results.length > 0 ? 0 : -1;
      this.statusText = "Enter: copy password • Esc: close";
      this.renderResults();
    }
  }

  private renderResults(): void {
    if (!this.shadow) return;
    const list = this.shadow.querySelector('[data-role="results"]');
    const status = this.shadow.querySelector('[data-role="status"]');
    if (status) status.textContent = this.statusText;
    if (!list) return;

    list.replaceChildren();
    if (this.results.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "No matching items.";
      list.append(empty);
      return;
    }

    this.results.forEach((item, index) => {
      const li = document.createElement("li");
      li.className = "row";
      li.setAttribute("data-active", String(index === this.activeIndex));

      const meta = document.createElement("div");
      meta.className = "meta";
      const title = document.createElement("div");
      title.className = "title";
      title.textContent = item.title;
      const sub = document.createElement("div");
      sub.className = "sub";
      sub.textContent = item.username
        ? `${item.username} • ${item.subtitle}`
        : item.subtitle;
      meta.append(title, sub);

      const actions = document.createElement("div");
      actions.className = "actions";

      const userBtn = document.createElement("button");
      userBtn.type = "button";
      userBtn.textContent = "User";
      userBtn.addEventListener("click", () => {
        void this.copyField(item.itemId, "username");
      });

      const passBtn = document.createElement("button");
      passBtn.type = "button";
      passBtn.textContent = "Pass";
      passBtn.addEventListener("click", () => {
        void this.copyField(item.itemId, "password");
      });

      actions.append(userBtn, passBtn);

      if (item.hasTotp) {
        const totpBtn = document.createElement("button");
        totpBtn.type = "button";
        totpBtn.textContent = "TOTP";
        totpBtn.addEventListener("click", () => {
          void this.copyField(item.itemId, "totp");
        });
        actions.append(totpBtn);
      }

      li.append(meta, actions);
      li.addEventListener("mouseenter", () => {
        this.activeIndex = index;
        for (const sibling of Array.from(list.children)) {
          sibling.setAttribute("data-active", "false");
        }
        li.setAttribute("data-active", "true");
      });

      list.append(li);
    });
  }

  private async copyField(
    itemId: string,
    field: CopyableField,
  ): Promise<void> {
    const res = await sendContentMessage({
      type: "COPY_FIELD",
      itemId,
      field,
    });
    if (!res.ok || !("value" in res)) {
      this.statusText = res.ok ? "Field unavailable." : res.error;
      this.renderResults();
      return;
    }

    const copied = await copyWithAutoClear(res.value, res.clearAfterMs);
    this.statusText = copied
      ? `Copied ${field} (auto-clears in ${Math.round(res.clearAfterMs / 1000)}s)`
      : `Clipboard permission denied`;
    this.renderResults();
  }
}
