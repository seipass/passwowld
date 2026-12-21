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
  getBadgeColors,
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
    border-radius: 9999px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: #EEF4FF;
    border: 1px solid #C7DCFF;
    color: #5068FC;
    cursor: pointer;
    box-shadow: 0 1px 3px rgba(35, 69, 230, 0.14);
    transition: transform 120ms ease, background 120ms ease, border-color 120ms ease, box-shadow 120ms ease;
    font-family: ${DESIGN_FONT_SANS};
  }
  button:hover {
    background: #E2EBFF;
    border-color: #5068FC;
    box-shadow: 0 2px 8px rgba(80, 104, 252, 0.22);
    transform: scale(1.05);
  }
  button:active {
    transform: scale(0.97);
  }
  button:focus-visible {
    outline: 2px solid #5068FC;
    outline-offset: 2px;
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
  }
  .panel {
    box-sizing: border-box;
    min-width: 276px;
    max-width: 348px;
    background: #FFFFFF;
    color: #1A1B24;
    border: 1px solid #C7DCFF;
    border-radius: 16px;
    box-shadow: 0 18px 44px rgba(26, 27, 36, 0.12), 0 4px 12px rgba(35, 69, 230, 0.08);
    overflow: hidden;
  }
  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 9px 12px;
    background: #F2FAFE;
    border-bottom: 1px solid #E5ECF4;
  }
  .brand {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #1A1B24;
  }
  .hint {
    font-size: 10px;
    font-weight: 600;
    color: #5B6478;
    background: #FFFFFF;
    border: 1px solid #E5ECF4;
    border-radius: 6px;
    padding: 2px 6px;
    letter-spacing: 0.02em;
  }
  .list {
    list-style: none;
    margin: 0;
    padding: 6px;
    max-height: 232px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 10px;
    border-radius: 12px;
    cursor: pointer;
    font-size: 13px;
    transition: background 100ms ease, box-shadow 100ms ease;
  }
  .item[data-active="true"],
  .item:hover {
    background: #EEF2FF;
    box-shadow: inset 0 0 0 1px #C7DCFF;
  }
  .avatar {
    flex-shrink: 0;
    width: 30px;
    height: 30px;
    border-radius: 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: -0.02em;
    border: 1px solid rgba(35, 69, 230, 0.12);
  }
  .meta {
    min-width: 0;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .title {
    color: #1A1B24;
    font-weight: 600;
    font-size: 13px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .username {
    color: #5B6478;
    font-size: 12px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .badge {
    flex-shrink: 0;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.03em;
    padding: 2px 7px;
    border-radius: 9999px;
    background: #ECFDF5;
    color: #16A34A;
    border: 1px solid #BBF7D0;
  }
  .footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 12px;
    background: #F2FAFE;
    border-top: 1px solid #E5ECF4;
    font-size: 11px;
    color: #5B6478;
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
    font-weight: 500;
    color: #5B6478;
  }
  .toggle input[type="checkbox"] {
    accent-color: #2345E6;
    margin: 0;
    cursor: pointer;
  }
  .empty {
    padding: 16px 14px;
    font-size: 12px;
    color: #5B6478;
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
        const colors = getBadgeColors(entry.title || entry.username);
        avatar.style.background = colors.bg;
        avatar.style.color = colors.fg;
        avatar.style.borderColor = colors.border;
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
