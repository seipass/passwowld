/**
 * Closed Shadow DOM Save / Update login prompt banner.
 *
 * SECURITY: Rendered inside `host.attachShadow({ mode: "closed" })` so the
 * host page cannot inspect or spoof the prompt.
 */
import type { SaveCandidateResult } from "../shared/messages";
import { sendContentMessage } from "./runtime";

const BANNER_CSS = `
  :host {
    all: initial;
    position: fixed;
    top: 16px;
    right: 16px;
    z-index: 2147483647;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }
  .card {
    box-sizing: border-box;
    width: 320px;
    background: #0f172a;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 14px;
    box-shadow: 0 16px 40px rgba(2, 6, 23, 0.5);
  }
  .title {
    font-size: 13px;
    font-weight: 700;
    margin: 0 0 6px;
  }
  .desc {
    font-size: 12px;
    color: #94a3b8;
    margin: 0 0 12px;
    word-break: break-all;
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
    padding: 6px 12px;
    border-radius: 6px;
    cursor: pointer;
  }
  .cancel {
    color: #cbd5e1;
    background: #1e293b;
  }
  .save {
    color: #ffffff;
    background: #2563eb;
  }
  .save:hover {
    background: #1d4ed8;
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
    card.append(heading, desc, actions);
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
