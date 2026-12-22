/**
 * In-page QR code region selector & login status toast rendered strictly
 * inside a Closed Shadow DOM (`mode: "closed"`).
 */
import { sendContentMessage } from "./runtime";

export class QrPickerController {
  private host: HTMLDivElement | null = null;
  private toastHost: HTMLDivElement | null = null;
  private toastTimer: ReturnType<typeof setTimeout> | null = null;
  private keyHandler: ((e: KeyboardEvent) => void) | null = null;

  open(): void {
    this.close();

    const host = document.createElement("div");
    host.setAttribute("data-passwowld-ui", "qr-picker");
    host.style.position = "fixed";
    host.style.inset = "0";
    host.style.zIndex = "2147483647";
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .backdrop {
        position: fixed;
        inset: 0;
        background: rgba(15, 23, 42, 0.36);
        cursor: crosshair;
        user-select: none;
        -webkit-user-select: none;
      }
      .bar {
        position: fixed;
        top: 16px;
        left: 50%;
        transform: translateX(-50%);
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 8px 14px;
        border-radius: 9999px;
        background: #0f172a;
        color: #f8fafc;
        font-size: 13px;
        font-weight: 500;
        box-shadow: 0 12px 32px rgba(15, 23, 42, 0.35);
        cursor: default;
        z-index: 2;
      }
      .btn {
        border: 0;
        border-radius: 9999px;
        padding: 4px 10px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .btn-primary {
        background: #5068fc;
        color: #ffffff;
      }
      .btn-primary:hover { background: #3f57eb; }
      .btn-ghost {
        background: rgba(255, 255, 255, 0.12);
        color: #e2e8f0;
      }
      .btn-ghost:hover { background: rgba(255, 255, 255, 0.22); }
      .box {
        position: fixed;
        border: 2px solid #5068fc;
        background: rgba(80, 104, 252, 0.14);
        border-radius: 6px;
        pointer-events: none;
        display: none;
        box-shadow: 0 0 0 1px rgba(255, 255, 255, 0.7);
      }
    `;

    const backdrop = document.createElement("div");
    backdrop.className = "backdrop";

    const bar = document.createElement("div");
    bar.className = "bar";
    bar.addEventListener("mousedown", (e) => e.stopPropagation());

    const label = document.createElement("span");
    label.textContent = "Drag to select the Passwowld QR code";

    const autoBtn = document.createElement("button");
    autoBtn.type = "button";
    autoBtn.className = "btn btn-primary";
    autoBtn.textContent = "Auto-scan";
    autoBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      this.close();
      this.showToast("Scanning QR code…", "info");
      void sendContentMessage({
        type: "QR_PICKER_REGION_SELECTED",
        rect: null,
      });
    });

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-ghost";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      this.cancel();
    });

    bar.append(label, autoBtn, cancelBtn);

    const box = document.createElement("div");
    box.className = "box";

    let dragging = false;
    let startX = 0;
    let startY = 0;

    backdrop.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
      box.style.display = "block";
      box.style.left = `${startX}px`;
      box.style.top = `${startY}px`;
      box.style.width = "0px";
      box.style.height = "0px";
    });

    backdrop.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      const x = Math.min(startX, e.clientX);
      const y = Math.min(startY, e.clientY);
      const w = Math.abs(e.clientX - startX);
      const h = Math.abs(e.clientY - startY);
      box.style.left = `${x}px`;
      box.style.top = `${y}px`;
      box.style.width = `${w}px`;
      box.style.height = `${h}px`;
    });

    backdrop.addEventListener("mouseup", (e) => {
      if (!dragging) return;
      dragging = false;
      const x = Math.min(startX, e.clientX);
      const y = Math.min(startY, e.clientY);
      const width = Math.abs(e.clientX - startX);
      const height = Math.abs(e.clientY - startY);
      this.close();
      this.showToast("Signing in with QR code…", "info");
      void sendContentMessage({
        type: "QR_PICKER_REGION_SELECTED",
        rect:
          width >= 16 && height >= 16
            ? {
                x,
                y,
                width,
                height,
                viewportWidth: window.innerWidth,
                viewportHeight: window.innerHeight,
              }
            : null,
      });
    });

    shadow.append(style, backdrop, bar, box);
    (document.documentElement ?? document.body).appendChild(host);
    this.host = host;

    this.keyHandler = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        this.cancel();
      }
    };
    window.addEventListener("keydown", this.keyHandler, true);
  }

  cancel(): void {
    this.close();
    void sendContentMessage({ type: "QR_PICKER_CANCELLED" });
  }

  close(): void {
    if (this.keyHandler) {
      window.removeEventListener("keydown", this.keyHandler, true);
      this.keyHandler = null;
    }
    if (this.host) {
      this.host.remove();
      this.host = null;
    }
  }

  showToast(message: string, tone: "info" | "success" | "error"): void {
    if (this.toastTimer !== null) {
      clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
    if (this.toastHost) {
      this.toastHost.remove();
      this.toastHost = null;
    }

    const host = document.createElement("div");
    host.setAttribute("data-passwowld-ui", "qr-toast");
    host.style.position = "fixed";
    host.style.top = "18px";
    host.style.right = "18px";
    host.style.zIndex = "2147483647";
    const shadow = host.attachShadow({ mode: "closed" });

    const bg =
      tone === "success"
        ? "#166534"
        : tone === "error"
          ? "#991b1b"
          : "#0f172a";

    const pill = document.createElement("div");
    pill.textContent = message;
    pill.style.padding = "10px 14px";
    pill.style.borderRadius = "10px";
    pill.style.background = bg;
    pill.style.color = "#ffffff";
    pill.style.fontFamily =
      '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';
    pill.style.fontSize = "13px";
    pill.style.fontWeight = "600";
    pill.style.boxShadow = "0 10px 28px rgba(15, 23, 42, 0.28)";

    shadow.appendChild(pill);
    (document.documentElement ?? document.body).appendChild(host);
    this.toastHost = host;

    this.toastTimer = setTimeout(() => {
      this.toastHost?.remove();
      this.toastHost = null;
      this.toastTimer = null;
    }, tone === "info" ? 8000 : 3800);
  }
}
