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
    font-feature-settings: "cv02", "cv03", "cv04", "cv11";
    -webkit-font-smoothing: antialiased;
  }
  .card {
    box-sizing: border-box;
    width: 320px;
    background: #FFFFFF;
    color: #111827;
    border: 1px solid #E5EAF2;
    border-radius: 12px;
    padding: 16px;
    box-shadow: 0 12px 32px rgba(15, 23, 42, 0.10), 0 2px 6px rgba(15, 23, 42, 0.04);
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: #717B8C;
    margin-bottom: 8px;
  }
  .title {
    font-size: 14px;
    font-weight: 600;
    color: #111827;
    letter-spacing: -0.015em;
    margin: 0 0 4px;
  }
  .desc {
    font-size: 12.5px;
    font-weight: 400;
    color: #6B7280;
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
    font-size: 12.5px;
    font-weight: 500;
    padding: 7px 13px;
    border-radius: 8px;
    cursor: pointer;
    transition: background-color 150ms ease, transform 150ms cubic-bezier(0.23, 1, 0.32, 1);
  }
  button:active {
    transform: scale(0.97);
  }
  button:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .cancel {
    color: #374151;
    background: #F3F5F8;
  }
  .cancel:hover:not(:disabled) {
    background: #E5E9F0;
  }
  .save {
    color: #FFFFFF;
    background: #2345E6;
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
