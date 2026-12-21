/**
 * Closed Shadow DOM Save / Update login prompt banner.
 *
 * SECURITY: Rendered inside `host.attachShadow({ mode: "closed" })` so the
 * host page cannot inspect or spoof the prompt.
 */
import type { SaveCandidateResult } from "../shared/messages";
import { createOwlSvgElement, DESIGN_FONT_SANS } from "./brand";
import { sendContentMessage } from "./runtime";

const BANNER_CSS = `
  :host {
    all: initial;
    position: fixed;
    top: 16px;
    right: 16px;
    z-index: 2147483647;
    font-family: ${DESIGN_FONT_SANS};
  }
  .card {
    box-sizing: border-box;
    width: 332px;
    background: #FFFFFF;
    color: #1A1B24;
    border: 1px solid #C7DCFF;
    border-radius: 16px;
    padding: 16px;
    box-shadow: 0 18px 44px rgba(26, 27, 36, 0.12), 0 4px 12px rgba(35, 69, 230, 0.08);
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: #2345E6;
    background: #F2FAFE;
    border: 1px solid #C7DCFF;
    padding: 3px 9px;
    border-radius: 9999px;
    margin-bottom: 10px;
  }
  .title {
    font-size: 14px;
    font-weight: 700;
    color: #1A1B24;
    letter-spacing: -0.01em;
    margin: 0 0 4px;
  }
  .desc {
    font-size: 12px;
    color: #5B6478;
    margin: 0 0 14px;
    word-break: break-all;
    line-height: 1.45;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  button {
    all: initial;
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    padding: 7px 14px;
    border-radius: 9999px;
    cursor: pointer;
    transition: background 120ms ease, transform 100ms ease, box-shadow 120ms ease;
  }
  button:active {
    transform: scale(0.98);
  }
  button:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }
  .cancel {
    color: #1A1B24;
    background: #E5ECF4;
  }
  .cancel:hover:not(:disabled) {
    background: #D8E2EE;
  }
  .save {
    color: #FFFFFF;
    background: #2345E6;
    box-shadow: 0 4px 12px rgba(35, 69, 230, 0.22);
  }
  .save:hover:not(:disabled) {
    background: #1C38C4;
  }
`;

export class SaveBannerController {
  private host: HTMLDivElement | null = null;

  show(params: {
    username: string;
    password: string;
    candidate: SaveCandidateResult;
  }): void {
    this.dismiss();
    if (params.candidate.action === "unchanged") return;

    const host = document.createElement("div");
    host.setAttribute("data-passwowld-ui", "save-banner");
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = BANNER_CSS;

    const card = document.createElement("div");
    card.className = "card";
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-label", "Passwowld save login prompt");

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.append(
      createOwlSvgElement({ size: 13 }),
      document.createTextNode("Passwowld"),
    );

    const isUpdate = params.candidate.action === "update";
    const heading = document.createElement("h3");
    heading.className = "title";
    heading.textContent = isUpdate
      ? `Update login for ${params.candidate.existingTitle ?? window.location.host}?`
      : `Save login to Passwowld?`;

    const desc = document.createElement("p");
    desc.className = "desc";
    desc.textContent = `${window.location.host} — ${params.username || "(no username)"}`;

    const actions = document.createElement("div");
    actions.className = "actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "cancel";
    cancelBtn.textContent = "Not now";
    cancelBtn.addEventListener("click", () => this.dismiss());

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "save";
    saveBtn.textContent = isUpdate ? "Update" : "Save";
    saveBtn.addEventListener("click", () => {
      saveBtn.disabled = true;
      void sendContentMessage({
        type: "SAVE_LOGIN",
        username: params.username,
        password: params.password,
        existingItemId: params.candidate.existingItemId,
        origin: window.location.origin,
      }).finally(() => this.dismiss());
    });

    actions.append(cancelBtn, saveBtn);
    card.append(badge, heading, desc, actions);
    shadow.append(style, card);
    document.body.append(host);
    this.host = host;
  }

  dismiss(): void {
    if (this.host) {
      this.host.remove();
      this.host = null;
    }
  }
}
