/**
 * Passwowld Content Script entrypoint (MV3, `allFrames: true`).
 *
 * SECURITY BOUNDARY:
 * - Zero WASM, zero crypto, zero keys, zero IndexedDB access.
 * - All UI renders in Closed Shadow DOM (`mode: "closed"`).
 * - Communicates exclusively via typed messages to the Background Worker.
 */
import { defineContentScript } from "wxt/utils/define-content-script";
import { CommandPaletteController } from "../src/content/commandPalette";
import { detectLoginForms, type DetectedLoginForm } from "../src/content/formDetector";
import { InlineAutofillController } from "../src/content/inlineAutofill";
import { PasskeyBridgeController } from "../src/content/passkeyBridge";
import { onBackgroundEvent, sendContentMessage } from "../src/content/runtime";
import { QrPickerController } from "../src/content/qrPicker";
import { SaveBannerController } from "../src/content/saveBanner";

function bootstrap(): void {
  // Guard against double initialization inside the same frame.
  const win = window as unknown as { __passwowldInitialized?: boolean };
  if (win.__passwowldInitialized) return;
  win.__passwowldInitialized = true;

  const saveBanner = new SaveBannerController();
  const qrPicker = new QrPickerController();
  const palette = new CommandPaletteController();
  const autofill = new InlineAutofillController();
  const passkeyBridge = new PasskeyBridgeController();
  passkeyBridge.start();

  const observedForms = new WeakSet<Element>();
  let lastKnownUsername = "";
  let scanScheduled = false;

  const refreshMatchesAndScan = async (): Promise<void> => {
    const forms = detectLoginForms(document);
    // Attach listeners synchronously using any cached matches so focusin /
    // fast 2-step transitions work immediately with zero debounce lag.
    autofill.syncForms(forms);
    for (const form of forms) {
      attachSubmitWatcher(form);
    }

    if (forms.length > 0) {
      const res = await sendContentMessage({
        type: "GET_ORIGIN_MATCHES",
        origin: window.location.origin,
      });
      if (res.ok && "matches" in res) {
        autofill.setState(res.locked, res.matches);
      }
      autofill.syncForms(detectLoginForms(document));
    }
  };

  const attachSubmitWatcher = (form: DetectedLoginForm): void => {
    if (observedForms.has(form.container)) return;
    observedForms.add(form.container);

    const captureUsername = (): void => {
      const val = form.usernameInput?.value?.trim();
      if (val) lastKnownUsername = val;
    };

    const handlePotentialSubmit = (): void => {
      captureUsername();
      const password = form.passwordInput?.value ?? "";
      const username = form.usernameInput?.value?.trim() || lastKnownUsername;
      if (!password) return;

      void sendContentMessage({
        type: "CHECK_SAVE_CANDIDATE",
        username,
        password,
        origin: window.location.origin,
      }).then((res) => {
        if (res.ok && "candidate" in res && res.candidate.action !== "unchanged") {
          saveBanner.show({
            username,
            password,
            candidate: res.candidate,
          });
        }
      });
    };

    form.usernameInput?.addEventListener("change", captureUsername);
    form.usernameInput?.addEventListener("blur", captureUsername);

    if (form.container instanceof HTMLFormElement) {
      form.container.addEventListener("submit", handlePotentialSubmit, {
        capture: true,
      });
    } else {
      for (const btn of form.submitButtons) {
        btn.addEventListener("click", handlePotentialSubmit, {
          capture: true,
        });
      }
    }
  };

  const scheduleScan = (): void => {
    if (scanScheduled) return;
    scanScheduled = true;
    queueMicrotask(() => {
      setTimeout(() => {
        scanScheduled = false;
        void refreshMatchesAndScan();
      }, 60);
    });
  };

  // Watch DOM changes for SPAs, 2-step logins (step 2 password field insertion),
  // and dynamically attached open Shadow DOM custom elements.
  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (m.type === "childList") {
        // Ignore mutations from our own Closed Shadow DOM hosts.
        const added = Array.from(m.addedNodes);
        const removed = Array.from(m.removedNodes);
        const relevant = [...added, ...removed].some(
          (n) =>
            !(n instanceof HTMLElement && n.hasAttribute("data-passwowld-ui")),
        );
        if (relevant) {
          scheduleScan();
          break;
        }
      }
    }
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });
  }

  // Ensure dynamically inserted inputs (2-step logins, SPAs) are attached
  // immediately when focused, without waiting for the MutationObserver debounce.
  document.addEventListener(
    "focusin",
    (e) => {
      const target = e.target;
      if (target instanceof HTMLInputElement && !target.hasAttribute("data-passwowld-ui")) {
        void refreshMatchesAndScan();
      }
    },
    true,
  );

  // Listen for Quick Command Palette shortcuts (`Cmd/Ctrl + K` or `Alt+Shift+K`).
  window.addEventListener(
    "keydown",
    (e) => {
      const isAltShiftK =
        e.altKey && e.shiftKey && e.key.toLowerCase() === "k";
      const isModK =
        (e.metaKey || e.ctrlKey) &&
        !e.altKey &&
        !e.shiftKey &&
        e.key.toLowerCase() === "k";

      if (isAltShiftK || isModK) {
        e.preventDefault();
        e.stopPropagation();
        palette.toggle();
      }
    },
    true,
  );

  // Listen for background push events (command palette shortcut, lock event, popup fill).
  onBackgroundEvent((event) => {
    if (event.type === "OPEN_COMMAND_PALETTE") {
      palette.toggle();
    } else if (event.type === "VAULT_LOCKED") {
      autofill.setState(true, []);
      autofill.closeAllPopovers();
      palette.close();
      saveBanner.dismiss();
      passkeyBridge.dismiss();
    } else if (event.type === "FILL_FROM_POPUP") {
      if (window.location.origin !== event.origin) return;
      const forms = detectLoginForms(document);
      autofill.syncForms(forms);
      if (forms.length > 0) {
        void autofill.fillCredential(forms[0]!, event.credential);
      }
    } else if (event.type === "OPEN_QR_PICKER") {
      qrPicker.open();
    } else if (event.type === "QR_LOGIN_RESULT") {
      qrPicker.close();
      if (event.ok) {
        qrPicker.showToast(
          event.email
            ? `Passwowld: Signed in as ${event.email}`
            : "Passwowld: Signed in!",
          "success",
        );
      } else {
        qrPicker.showToast(
          `Passwowld: ${event.error ?? "QR sign-in failed."}`,
          "error",
        );
      }
    }
  });

  // Initial scan on load.
  void refreshMatchesAndScan();
}

export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: true,
  runAt: "document_idle",
  main() {
    bootstrap();
  },
});
