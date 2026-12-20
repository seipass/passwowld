/**
 * Thin typed wrapper around the extension runtime message channel.
 *
 * SECURITY: Content scripts NEVER touch WASM, keys, or IndexedDB. Every vault
 * operation goes through `browser.runtime.sendMessage` to the Background
 * Service Worker, which validates `sender.url` / `sender.tab.url`.
 */
import type {
  BackgroundPushEvent,
  ContentMessage,
  ContentResponse,
} from "../shared/messages";

interface RuntimeLike {
  sendMessage(message: unknown): Promise<unknown>;
  onMessage?: {
    addListener(
      listener: (
        message: unknown,
        sender: unknown,
        sendResponse: (response?: unknown) => void,
      ) => void,
    ): void;
  };
}

function getRuntime(): RuntimeLike | null {
  const g = globalThis as unknown as {
    browser?: { runtime?: RuntimeLike };
    chrome?: { runtime?: RuntimeLike };
  };
  if (g.browser?.runtime?.sendMessage) {
    return g.browser.runtime;
  }
  if (g.chrome?.runtime?.sendMessage) {
    const rt = g.chrome.runtime;
    return {
      sendMessage: (msg: unknown) =>
        new Promise((resolve, reject) => {
          try {
            const maybePromise = rt.sendMessage(msg);
            if (
              maybePromise &&
              typeof (maybePromise as Promise<unknown>).then === "function"
            ) {
              (maybePromise as Promise<unknown>).then(resolve, reject);
              return;
            }
            resolve(maybePromise);
          } catch (err) {
            reject(err);
          }
        }),
      onMessage: rt.onMessage,
    };
  }
  return null;
}

export async function sendContentMessage<
  T extends ContentResponse = ContentResponse,
>(message: ContentMessage): Promise<T> {
  const runtime = getRuntime();
  if (!runtime) {
    return {
      ok: false,
      code: "BACKEND_ERROR",
      error: "Extension runtime is unavailable.",
    } as T;
  }
  try {
    const response = await runtime.sendMessage(message);
    return response as T;
  } catch (err) {
    return {
      ok: false,
      code: "BACKEND_ERROR",
      error: err instanceof Error ? err.message : String(err),
    } as T;
  }
}

export function onBackgroundEvent(
  handler: (event: BackgroundPushEvent) => void,
): void {
  const runtime = getRuntime();
  if (!runtime?.onMessage) return;
  runtime.onMessage.addListener((message) => {
    if (!message || typeof message !== "object" || !("type" in message)) return;
    const msg = message as BackgroundPushEvent;
    if (msg.type === "OPEN_COMMAND_PALETTE" || msg.type === "VAULT_LOCKED") {
      handler(msg);
    }
  });
}
