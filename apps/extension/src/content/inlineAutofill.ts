/**
 * Closed Shadow DOM inline autofill trigger icon & keyboard-navigable popover.
 *
 * SECURITY:
 * - Mounted inside `host.attachShadow({ mode: "closed" })` so
 *   `host.shadowRoot === null` and page scripts/CSS cannot read or tamper with
 *   the autofill UI or suggestion list.
 * - Holds ONLY sanitized `OriginMatchSummary[]` metadata (never passwords).
 * - Fetches `{ username, password, totpCode? }` via `GET_FILL_CREDENTIAL` for
 *   ONLY the single item the user explicitly selects.
 */
import {
  CLIPBOARD_AUTO_CLEAR_MS,
  type FillCredential,
  type OriginMatchSummary,
} from "../shared/messages";
import {
  createOwlSvgElement,
  DESIGN_FONT_SANS,
  getBadgeInitial,
} from "./brand";
import { copyWithAutoClear, fillInputElement } from "./domFill";
import type { DetectedLoginForm } from "./formDetector";
import { sendContentMessage } from "./runtime";

interface Attachment {
  form: DetectedLoginForm;
  anchorInput: HTMLInputElement;
  iconHost: HTMLDivElement;
  iconShadow: ShadowRoot;
  popoverHost: HTMLDivElement;
  popoverShadow: ShadowRoot;
  popoverOpen: boolean;
  activeIndex: number;
  matches: OriginMatchSummary[];
  cleanup: () => void;
}

const TRIGGER_WIDTH = 28;
const TRIGGER_HEIGHT = 22;

const ICON_CSS = `
  :host {
    all: initial;
    position: fixed;
    z-index: 2147483646;
    width: ${TRIGGER_WIDTH}px;
    height: ${TRIGGER_HEIGHT}px;
    pointer-events: auto;
  }
  button {
    all: initial;
    box-sizing: border-box;
    width: ${TRIGGER_WIDTH}px;
    height: ${TRIGGER_HEIGHT}px;
    border-radius: 6px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: #FFFFFF;
    border: 1px solid #E5EAF2;
    color: #5068FC;
    cursor: pointer;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.06);
    transition: transform 150ms cubic-bezier(0.23, 1, 0.32, 1), background-color 150ms ease, border-color 150ms ease;
    font-family: ${DESIGN_FONT_SANS};
  }
  button:hover {
    background: #F4F6F9;
    border-color: #D2DAE6;
  }
  button:active {
    transform: scale(0.95);
  }
  button:focus-visible {
    outline: 2px solid #5068FC;
    outline-offset: 1px;
  }
  svg {
    display: block;
    pointer-events: none;
  }
`;

const POPOVER_CSS = `
  :host {
    all: initial;
    position: fixed;
    z-index: 2147483647;
    pointer-events: auto;
    font-family: ${DESIGN_FONT_SANS};
    font-feature-settings: "cv02", "cv03", "cv04", "cv11";
    -webkit-font-smoothing: antialiased;
  }
  .panel {
    box-sizing: border-box;
    min-width: 276px;
    max-width: 344px;
    background: #FFFFFF;
    color: #111827;
    border: 1px solid #E5EAF2;
    border-radius: 12px;
    box-shadow: 0 12px 32px rgba(15, 23, 42, 0.10), 0 2px 6px rgba(15, 23, 42, 0.04);
    overflow: hidden;
  }
  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 12px;
    background: #FFFFFF;
    border-bottom: 1px solid #EAEEF4;
  }
  .brand {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: #717B8C;
  }
  .hint {
    font-size: 10.5px;
    font-weight: 400;
    color: #717B8C;
    letter-spacing: 0.01em;
  }
  .list {
    list-style: none;
    margin: 0;
    padding: 4px;
    max-height: 232px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 9px;
    border-radius: 8px;
    cursor: pointer;
    font-size: 13px;
    transition: background-color 120ms ease;
  }
  .item[data-active="true"],
  .item:hover {
    background: #F0F4FF;
  }
  .avatar {
    flex-shrink: 0;
    width: 30px;
    height: 30px;
    border-radius: 8px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    font-weight: 500;
    background: #F3F5F8;
    color: #4B5565;
    border: none;
    transition: background-color 120ms ease, color 120ms ease;
  }
  .item[data-active="true"] .avatar,
  .item:hover .avatar {
    background: #E2E9FF;
    color: #2345E6;
  }
  .meta {
    min-width: 0;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .title {
    color: #111827;
    font-weight: 500;
    font-size: 13px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .username {
    color: #6B7280;
    font-size: 12px;
    font-weight: 400;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .badge {
    flex-shrink: 0;
    font-size: 11px;
    font-weight: 400;
    color: #717B8C;
    letter-spacing: 0.02em;
  }
  .footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 12px;
    background: #FFFFFF;
    border-top: 1px solid #EAEEF4;
    font-size: 11.5px;
    color: #6B7280;
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
    font-weight: 400;
    color: #6B7280;
  }
  .toggle input[type="checkbox"] {
    accent-color: #2345E6;
    margin: 0;
    cursor: pointer;
  }
  .empty {
    padding: 16px 14px;
    font-size: 12px;
    color: #6B7280;
    text-align: center;
    line-height: 1.45;
  }
`;

export class InlineAutofillController {
  private attachments = new Map<HTMLInputElement, Attachment>();
  private matches: OriginMatchSummary[] = [];
  private locked = true;
  private autoCopyTotp = true;
  private onAfterFill: ((itemId: string) => void) | null = null;
  private repositionBound: () => void;

  constructor(onAfterFill?: (itemId: string) => void) {
    this.onAfterFill = onAfterFill ?? null;
    this.repositionBound = () => this.repositionAll();
    window.addEventListener("scroll", this.repositionBound, true);
    window.addEventListener("resize", this.repositionBound, { passive: true });
  }

  setState(locked: boolean, matches: OriginMatchSummary[]): void {
    this.locked = locked;
    this.matches = matches;
    for (const att of this.attachments.values()) {
      att.matches = matches;
      if (att.popoverOpen) {
        this.renderPopover(att);
      }
    }
  }

  syncForms(forms: DetectedLoginForm[]): void {
    const activeAnchors = new Set<HTMLInputElement>();

    for (const form of forms) {
      const anchor = form.anchorInput;
      activeAnchors.add(anchor);
      const existing = this.attachments.get(anchor);
      if (existing) {
        existing.form = form;
        existing.matches = this.matches;
        this.positionAttachment(existing);
        continue;
      }
      this.attach(form);
    }

    for (const [anchor, att] of this.attachments.entries()) {
      if (!activeAnchors.has(anchor) || !anchor.isConnected) {
        att.cleanup();
        this.attachments.delete(anchor);
      }
    }
  }

  closeAllPopovers(): void {
    for (const att of this.attachments.values()) {
      if (att.popoverOpen) {
        att.popoverOpen = false;
        att.popoverHost.style.display = "none";
      }
    }
  }

  destroy(): void {
    window.removeEventListener("scroll", this.repositionBound, true);
    window.removeEventListener("resize", this.repositionBound);
    for (const att of this.attachments.values()) {
      att.cleanup();
    }
    this.attachments.clear();
  }

  private attach(form: DetectedLoginForm): void {
    const anchor = form.anchorInput;

    // 1. Inline trigger icon inside Closed Shadow DOM (host.shadowRoot === null).
    const iconHost = document.createElement("div");
    iconHost.setAttribute("data-passwowld-ui", "autofill-trigger");
    const iconShadow = iconHost.attachShadow({ mode: "closed" });
    const iconStyle = document.createElement("style");
    iconStyle.textContent = ICON_CSS;
    const iconButton = document.createElement("button");
    iconButton.type = "button";
    iconButton.title = "Autofill with Passwowld";
    iconButton.setAttribute("aria-label", "Autofill with Passwowld");
    iconButton.append(createOwlSvgElement({ size: 14 }));
    iconShadow.append(iconStyle, iconButton);

    // 2. Popover dropdown inside Closed Shadow DOM (host.shadowRoot === null).
    const popoverHost = document.createElement("div");
    popoverHost.setAttribute("data-passwowld-ui", "autofill-popover");
    popoverHost.style.display = "none";
    const popoverShadow = popoverHost.attachShadow({ mode: "closed" });

    document.body.append(iconHost, popoverHost);

    const att: Attachment = {
      form,
      anchorInput: anchor,
      iconHost,
      iconShadow,
      popoverHost,
      popoverShadow,
      popoverOpen: false,
      activeIndex: 0,
      matches: this.matches,
      cleanup: () => {
        iconButton.removeEventListener("mousedown", onIconMouseDown);
        iconButton.removeEventListener("click", onIconClick);
        anchor.removeEventListener("keydown", onAnchorKeyDown);
        anchor.removeEventListener("blur", onAnchorBlur);
        anchor.removeEventListener("focus", onAnchorFocus);
        document.removeEventListener("mousedown", onDocMouseDown, true);
        iconHost.remove();
        popoverHost.remove();
      },
    };

    const onIconMouseDown = (e: MouseEvent): void => {
      // Prevent blurring the target input before click toggles popover.
      e.preventDefault();
      e.stopPropagation();
    };

    const onIconClick = (e: MouseEvent): void => {
      e.preventDefault();
      e.stopPropagation();
      if (att.popoverOpen) {
        this.closePopover(att);
      } else {
        this.openPopover(att);
      }
    };

    const onAnchorFocus = (): void => {
      this.positionAttachment(att);
    };

    const onAnchorKeyDown = (e: KeyboardEvent): void => {
      if (e.key === "ArrowDown") {
        if (!att.popoverOpen && !this.locked && att.matches.length > 0) {
          e.preventDefault();
          e.stopPropagation();
          this.openPopover(att);
          return;
        }
        if (att.popoverOpen && att.matches.length > 0) {
          e.preventDefault();
          e.stopPropagation();
          att.activeIndex = (att.activeIndex + 1) % att.matches.length;
          this.renderPopover(att);
          return;
        }
      }
      if (e.key === "ArrowUp" && att.popoverOpen && att.matches.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        att.activeIndex =
          (att.activeIndex - 1 + att.matches.length) % att.matches.length;
        this.renderPopover(att);
        return;
      }
      if (e.key === "Enter" && att.popoverOpen && att.matches.length > 0) {
        const selected = att.matches[att.activeIndex];
        if (selected) {
          e.preventDefault();
          e.stopPropagation();
          void this.applySelection(att, selected);
        }
        return;
      }
      if (e.key === "Escape" && att.popoverOpen) {
        e.preventDefault();
        e.stopPropagation();
        this.closePopover(att);
      }
    };

    const onAnchorBlur = (): void => {
      // Delay slightly so clicks inside the popover complete cleanly.
      setTimeout(() => {
        if (!att.popoverOpen) return;
        const active = document.activeElement;
        if (active !== anchor && active !== popoverHost && active !== iconHost) {
          this.closePopover(att);
        }
      }, 160);
    };

    const onDocMouseDown = (e: MouseEvent): void => {
      if (!att.popoverOpen) return;
      const path = e.composedPath();
      if (
        path.includes(popoverHost) ||
        path.includes(iconHost) ||
        path.includes(anchor)
      ) {
        return;
      }
      this.closePopover(att);
    };

    iconButton.addEventListener("mousedown", onIconMouseDown);
    iconButton.addEventListener("click", onIconClick);
    anchor.addEventListener("keydown", onAnchorKeyDown);
    anchor.addEventListener("blur", onAnchorBlur);
    anchor.addEventListener("focus", onAnchorFocus);
    document.addEventListener("mousedown", onDocMouseDown, true);

    this.positionAttachment(att);
    this.attachments.set(anchor, att);
  }

  private openPopover(att: Attachment): void {
    this.closeAllPopovers();
    att.popoverOpen = true;
    att.activeIndex = att.matches.length > 0 ? 0 : -1;
    this.renderPopover(att);
    att.popoverHost.style.display = "block";
    this.positionAttachment(att);
  }

  private closePopover(att: Attachment): void {
    att.popoverOpen = false;
    att.popoverHost.style.display = "none";
  }

  private renderPopover(att: Attachment): void {
    const shadow = att.popoverShadow;
    shadow.replaceChildren();

    const style = document.createElement("style");
    style.textContent = POPOVER_CSS;

    const panel = document.createElement("div");
    panel.className = "panel";
    panel.setAttribute("role", "listbox");
    panel.setAttribute("aria-label", "Passwowld saved logins");

    const header = document.createElement("div");
    header.className = "header";
    const brand = document.createElement("span");
    brand.className = "brand";
    brand.append(
      createOwlSvgElement({ size: 14 }),
      document.createTextNode("Passwowld"),
    );
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = "↑↓ Enter";
    header.append(brand, hint);
    panel.append(header);

    if (this.locked) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "Vault is locked. Open Passwowld popup to unlock.";
      panel.append(empty);
    } else if (att.matches.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "No saved logins match this origin.";
      panel.append(empty);
    } else {
      const list = document.createElement("ul");
      list.className = "list";
      att.matches.forEach((entry, index) => {
        const li = document.createElement("li");
        li.className = "item";
        li.setAttribute("role", "option");
        li.setAttribute("data-active", String(index === att.activeIndex));
        li.setAttribute("aria-selected", String(index === att.activeIndex));

        const avatar = document.createElement("div");
        avatar.className = "avatar";
        avatar.textContent = getBadgeInitial(entry.title);
        avatar.setAttribute("aria-hidden", "true");

        const meta = document.createElement("div");
        meta.className = "meta";
        const itemTitle = document.createElement("div");
        itemTitle.className = "title";
        itemTitle.textContent = entry.title;
        const itemUser = document.createElement("div");
        itemUser.className = "username";
        itemUser.textContent = entry.username || "(no username)";
        meta.append(itemTitle, itemUser);
        li.append(avatar, meta);

        if (entry.hasTotp) {
          const badge = document.createElement("span");
          badge.className = "badge";
          badge.textContent = "2FA";
          li.append(badge);
        }

        li.addEventListener("mousedown", (e) => {
          e.preventDefault();
          e.stopPropagation();
        });
        li.addEventListener("click", (e) => {
          e.preventDefault();
          e.stopPropagation();
          void this.applySelection(att, entry);
        });
        li.addEventListener("mouseenter", () => {
          att.activeIndex = index;
          for (const sibling of Array.from(list.children)) {
            sibling.setAttribute("data-active", "false");
            sibling.setAttribute("aria-selected", "false");
          }
          li.setAttribute("data-active", "true");
          li.setAttribute("aria-selected", "true");
        });

        list.append(li);
      });
      panel.append(list);

      const footer = document.createElement("div");
      footer.className = "footer";
      const label = document.createElement("label");
      label.className = "toggle";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = this.autoCopyTotp;
      checkbox.addEventListener("change", () => {
        this.autoCopyTotp = checkbox.checked;
      });
      const text = document.createElement("span");
      text.textContent = "Auto-copy TOTP";
      label.append(checkbox, text);
      footer.append(label);
      panel.append(footer);
    }

    shadow.append(style, panel);
  }

  async fillCredential(
    form: DetectedLoginForm,
    credential: FillCredential,
  ): Promise<void> {
    this.closeAllPopovers();
    const { username, password, totpCode } = credential;
    if (form.usernameInput && username) {
      fillInputElement(form.usernameInput, username);
    }
    if (form.passwordInput && password) {
      fillInputElement(form.passwordInput, password);
    }
    if (this.autoCopyTotp && totpCode) {
      await copyWithAutoClear(totpCode, CLIPBOARD_AUTO_CLEAR_MS);
    }
  }

  private async applySelection(
    att: Attachment,
    selected: OriginMatchSummary,
  ): Promise<void> {
    this.closePopover(att);

    // Fetch ONLY this single origin-verified credential from Background.
    const res = await sendContentMessage({
      type: "GET_FILL_CREDENTIAL",
      itemId: selected.itemId,
      origin: window.location.origin,
    });
    if (!res.ok || !("credential" in res)) {
      return;
    }

    const { username, password, totpCode } = res.credential;
    const { usernameInput, passwordInput } = att.form;

    if (usernameInput && username) {
      fillInputElement(usernameInput, username);
    }
    if (passwordInput && password) {
      fillInputElement(passwordInput, password);
    }
    if (this.autoCopyTotp && totpCode) {
      await copyWithAutoClear(totpCode, CLIPBOARD_AUTO_CLEAR_MS);
    }

    this.onAfterFill?.(selected.itemId);
  }

  private positionAttachment(att: Attachment): void {
    const rect = att.anchorInput.getBoundingClientRect();
    const visible =
      rect.width >= 20 &&
      rect.height >= 14 &&
      rect.bottom > 0 &&
      rect.right > 0 &&
      rect.top < window.innerHeight &&
      rect.left < window.innerWidth;

    if (!visible) {
      att.iconHost.style.display = "none";
      att.popoverHost.style.display = "none";
      return;
    }

    att.iconHost.style.display = "block";
    const top = Math.round(rect.top + (rect.height - TRIGGER_HEIGHT) / 2);
    const left = Math.round(rect.right - TRIGGER_WIDTH - 6);
    att.iconHost.style.top = `${Math.max(4, top)}px`;
    att.iconHost.style.left = `${Math.max(4, left)}px`;

    if (att.popoverOpen) {
      const popTop = Math.round(rect.bottom + 6);
      const popLeft = Math.min(
        Math.max(8, Math.round(rect.left)),
        Math.max(8, window.innerWidth - 356),
      );
      att.popoverHost.style.top = `${popTop}px`;
      att.popoverHost.style.left = `${popLeft}px`;
    }
  }

  private repositionAll(): void {
    for (const att of this.attachments.values()) {
      this.positionAttachment(att);
    }
  }
}
