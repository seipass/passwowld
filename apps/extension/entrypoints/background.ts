import { defineBackground } from "wxt/utils/define-background";
import { browser } from "wxt/browser";
import {
  handleContentMessage,
  handlePopupMessage,
  isContentMessage,
  isPopupMessage,
} from "../src/background/protocol";
import { VaultService } from "../src/background/vaultService";
import type { BackgroundPushEvent } from "../src/shared/messages";

const AUTO_LOCK_ALARM = "passwowld-auto-lock";
const SYNC_ALARM = "passwowld-periodic-sync";

function broadcastToTabs(event: BackgroundPushEvent): void {
  browser.tabs
    .query({})
    .then((tabs) => {
      for (const tab of tabs) {
        if (typeof tab.id === "number") {
          browser.tabs.sendMessage(tab.id, event).catch(() => {
            // Content script may not be injected on restricted browser pages.
          });
        }
      }
    })
    .catch(() => {
      // Ignore query failures.
    });
}

export default defineBackground(() => {
  const vault = new VaultService();
  vault.setOnLock(() => {
    broadcastToTabs({ type: "VAULT_LOCKED" });
  });

  const ready = vault.init();

  // Periodic alarms for auto-lock enforcement and background delta sync.
  browser.alarms.create(AUTO_LOCK_ALARM, { periodInMinutes: 1 });
  browser.alarms.create(SYNC_ALARM, { periodInMinutes: 5 });

  browser.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === AUTO_LOCK_ALARM) {
      vault.checkAutoLock();
    } else if (alarm.name === SYNC_ALARM) {
      void ready.then(() => vault.syncNow());
    }
  });

  browser.commands.onCommand.addListener((command) => {
    if (command === "lock-vault") {
      vault.lock();
    } else if (command === "open-command-palette") {
      browser.tabs
        .query({ active: true, currentWindow: true })
        .then((tabs) => {
          const active = tabs[0];
          if (typeof active?.id === "number") {
            browser.tabs
              .sendMessage(active.id, {
                type: "OPEN_COMMAND_PALETTE",
              } satisfies BackgroundPushEvent)
              .catch(() => {
                // Ignore restricted pages.
              });
          }
        })
        .catch(() => {
          // Ignore query failures.
        });
    }
  });

  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    void (async () => {
      await ready;
      if (isPopupMessage(message)) {
        // Only trust POPUP_* messages originating from our own extension pages.
        if (sender.id !== browser.runtime.id || sender.tab !== undefined) {
          sendResponse({
            ok: false,
            code: "ORIGIN_MISMATCH",
            error: "Popup commands are rejected from content scripts.",
          });
          return;
        }
        sendResponse(await handlePopupMessage(vault, message));
        return;
      }

      if (isContentMessage(message)) {
        sendResponse(
          await handleContentMessage(vault, message, {
            url: sender.url,
            tab: sender.tab ? { id: sender.tab.id, url: sender.tab.url } : undefined,
          }),
        );
        return;
      }

      sendResponse({
        ok: false,
        code: "INVALID_REQUEST",
        error: "Unknown message type.",
      });
    })();
    return true;
  });
});
