import { existsSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { extname, resolve } from "node:path";
import { expect, test, type Frame, type Page } from "@playwright/test";

const FIXTURES_DIR = resolve(import.meta.dirname, "../fixtures");
const CONTENT_BUNDLE_PATH = resolve(
  import.meta.dirname,
  "../../.output/chrome-mv3/content-scripts/content.js",
);
const WEBAUTHN_HOOK_BUNDLE_PATH = resolve(
  import.meta.dirname,
  "../../.output/chrome-mv3/content-scripts/webauthn-hook.js",
);

const TEST_USER = "alice@example.com";
const TEST_PASS = "Correct-Horse-Battery-99!";

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

let server: Server;
let baseUrl = "";
let contentScriptBundle = "";
let webauthnHookBundle = "";

test.beforeAll(async () => {
  if (!existsSync(CONTENT_BUNDLE_PATH)) {
    throw new Error(
      `Compiled content script not found at ${CONTENT_BUNDLE_PATH}. Run \`bun run build\` first.`,
    );
  }
  if (!existsSync(WEBAUTHN_HOOK_BUNDLE_PATH)) {
    throw new Error(
      `Compiled WebAuthn hook not found at ${WEBAUTHN_HOOK_BUNDLE_PATH}. Run \`bun run build\` first.`,
    );
  }
  contentScriptBundle = readFileSync(CONTENT_BUNDLE_PATH, "utf8");
  webauthnHookBundle = readFileSync(WEBAUTHN_HOOK_BUNDLE_PATH, "utf8");

  server = createServer((req, res) => {
    const reqPath = (req.url ?? "/").split("?")[0] ?? "/";
    const fileName = reqPath === "/" ? "standard-login.html" : reqPath.slice(1);
    const fullPath = resolve(FIXTURES_DIR, fileName);
    if (!fullPath.startsWith(FIXTURES_DIR) || !existsSync(fullPath)) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const contentType = MIME[extname(fullPath)] ?? "application/octet-stream";
    res.writeHead(200, { "Content-Type": contentType });
    res.end(readFileSync(fullPath));
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

test.afterAll(async () => {
  if (server) {
    await new Promise<void>((resolveClose, rejectClose) => {
      server.close((err) => (err ? rejectClose(err) : resolveClose()));
    });
  }
});

/**
 * Install a deterministic runtime.sendMessage stub mimicking the Background
 * Service Worker's strict zero-leak security boundary for the test origin.
 */
async function installRuntimeBridge(page: Page, origin: string): Promise<void> {
  await page.addInitScript(
    ({ allowedOrigin, user, pass }) => {
      const listeners: Array<
        (msg: unknown, sender: unknown, sendResponse: (r?: unknown) => void) => void
      > = [];

      const items = [
        {
          itemId: "item-local-1",
          vaultId: "vault-1",
          origin: allowedOrigin,
          title: "Example Fixture Site",
          username: user,
          password: pass,
          hasTotp: true,
          totpCode: "123456",
        },
        {
          itemId: "item-evil-999",
          vaultId: "vault-1",
          origin: "https://evil.example",
          title: "Decoy Cross-Origin Item",
          username: "wrong@evil.example",
          password: "WRONG-PASSWORD",
          hasTotp: false,
        },
      ];

      const sendMessage = async (rawMsg: unknown): Promise<unknown> => {
        const msg = rawMsg as Record<string, unknown>;
        const callerOrigin = window.location.origin;

        if (msg.type === "GET_ORIGIN_MATCHES") {
          const matches = items
            .filter((i) => i.origin === callerOrigin)
            .map(({ itemId, vaultId, title, username, hasTotp }) => ({
              itemId,
              vaultId,
              title,
              username,
              hasTotp,
            }));
          return { ok: true, locked: false, origin: callerOrigin, matches };
        }

        if (msg.type === "GET_FILL_CREDENTIAL") {
          const target = items.find(
            (i) => i.itemId === msg.itemId && i.origin === callerOrigin,
          );
          if (!target) {
            return {
              ok: false,
              code: "ORIGIN_MISMATCH",
              error: "Cross-origin credential request denied",
            };
          }
          return {
            ok: true,
            credential: {
              username: target.username,
              password: target.password,
              ...(target.totpCode ? { totpCode: target.totpCode } : {}),
            },
          };
        }

        if (msg.type === "SEARCH_PALETTE") {
          const q = String(msg.query ?? "").toLowerCase();
          const results = items
            .filter(
              (i) =>
                !q ||
                i.title.toLowerCase().includes(q) ||
                i.username.toLowerCase().includes(q),
            )
            .map(({ itemId, title, username, origin: o, hasTotp }) => ({
              itemId,
              title,
              username,
              subtitle: new URL(o).host,
              hasTotp,
            }));
          return { ok: true, results };
        }

        if (msg.type === "COPY_FIELD") {
          const target = items.find((i) => i.itemId === msg.itemId);
          if (!target) {
            return { ok: false, code: "NOT_FOUND", error: "Not found" };
          }
          const value =
            msg.field === "username"
              ? target.username
              : msg.field === "password"
                ? target.password
                : target.totpCode ?? null;
          if (!value) {
            return {
              ok: false,
              code: "FIELD_UNAVAILABLE",
              error: "Unavailable",
            };
          }
          return { ok: true, field: msg.field, value, clearAfterMs: 30_000 };
        }

        if (msg.type === "CHECK_SAVE_CANDIDATE") {
          return { ok: true, candidate: { action: "save" } };
        }

        const isRpValid = (rpId: string): boolean => {
          const host = window.location.hostname.toLowerCase();
          const norm = rpId.trim().replace(/\.+$/, "").toLowerCase();
          if (host === "127.0.0.1" || host === "localhost") {
            return host === norm;
          }
          return host === norm || host.endsWith(`.${norm}`);
        };

        if (msg.type === "PASSKEY_LIST_FOR_RP") {
          const rpId = String(msg.rpId ?? "");
          if (!isRpValid(rpId)) {
            return {
              ok: false,
              code: "RP_ID_MISMATCH",
              error: "Origin is not valid for the requested Passkey RP ID.",
            };
          }
          return {
            ok: true,
            passkeys: [
              {
                itemId: "item-local-1",
                credentialId: "Y3JlZC1sb2NhbC1wYXNza2V5LTAx",
                rpId,
                rpName: "Fixture Site",
                userName: user,
                title: "Fixture Passkey",
              },
            ],
          };
        }

        if (msg.type === "PASSKEY_CREATE") {
          const rpId = String(msg.rpId ?? "");
          if (!isRpValid(rpId)) {
            return {
              ok: false,
              code: "RP_ID_MISMATCH",
              error: "Origin is not valid for the requested Passkey RP ID.",
            };
          }
          return {
            ok: true,
            created: {
              credentialIdB64Url: "Y3JlZC1jcmVhdGVkLTAwMDE",
              clientDataJsonB64Url: btoa(
                JSON.stringify({
                  type: "webauthn.create",
                  challenge: msg.challengeB64Url,
                  origin: callerOrigin,
                  crossOrigin: false,
                }),
              )
                .replace(/\+/g, "-")
                .replace(/\//g, "_")
                .replace(/=+$/, ""),
              attestationObjectB64Url: "o2NmbXRkbm9uZWdhdHRTdG10oA",
              publicKeySpkiB64Url: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
              coseAlgorithm: -7,
            },
          };
        }

        if (msg.type === "PASSKEY_GET") {
          const rpId = String(msg.rpId ?? "");
          if (!isRpValid(rpId)) {
            return {
              ok: false,
              code: "RP_ID_MISMATCH",
              error: "Origin is not valid for the requested Passkey RP ID.",
            };
          }
          return {
            ok: true,
            assertion: {
              credentialIdB64Url: String(msg.credentialId ?? ""),
              clientDataJsonB64Url: btoa(
                JSON.stringify({
                  type: "webauthn.get",
                  challenge: msg.challengeB64Url,
                  origin: callerOrigin,
                  crossOrigin: false,
                }),
              )
                .replace(/\+/g, "-")
                .replace(/\//g, "_")
                .replace(/=+$/, ""),
              authenticatorDataB64Url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
              signatureB64Url: "MEQCID1234567890abcdef",
              userHandleB64Url: "dXNlci1oYW5kbGUtYWxpY2UtMTIz",
            },
          };
        }

        return { ok: false, code: "INVALID_REQUEST", error: "Unsupported" };
      };

      const runtime = {
        sendMessage,
        onMessage: {
          addListener: (
            fn: (
              msg: unknown,
              sender: unknown,
              sendResponse: (r?: unknown) => void,
            ) => void,
          ) => {
            listeners.push(fn);
          },
        },
      };

      (globalThis as Record<string, unknown>).browser = { runtime };
      (globalThis as Record<string, unknown>).chrome = { runtime };
    },
    { allowedOrigin: origin, user: TEST_USER, pass: TEST_PASS },
  );
}

async function injectContentScript(target: Page | Frame): Promise<void> {
  await target.addScriptTag({ content: contentScriptBundle });
}

async function injectPasskeyScripts(page: Page): Promise<void> {
  await page.addScriptTag({ content: webauthnHookBundle });
  await page.addScriptTag({ content: contentScriptBundle });
}

test.describe("Passwowld Extension Content Script E2E", () => {
  test("1. Standard login: Closed Shadow DOM + ArrowDown/Enter autofills and dispatches events", async ({
    page,
  }) => {
    await installRuntimeBridge(page, baseUrl);
    await page.goto(`${baseUrl}/standard-login.html`);
    await injectContentScript(page);

    const triggerHost = page.locator('[data-passwowld-ui="autofill-trigger"]');
    await expect(triggerHost).toHaveCount(1);

    // Closed Shadow DOM MUST be opaque to page scripts.
    const shadowRoots = await page.evaluate(() => {
      const hosts = Array.from(document.querySelectorAll("[data-passwowld-ui]"));
      return hosts.map((el) => el.shadowRoot);
    });
    expect(shadowRoots.length).toBeGreaterThanOrEqual(2);
    for (const sr of shadowRoots) {
      expect(sr).toBeNull();
    }

    // Keyboard flow: focus email -> ArrowDown opens popover -> Enter fills.
    const emailInput = page.locator("#email");
    const passwordInput = page.locator("#password");
    await emailInput.focus();
    await page.keyboard.press("ArrowDown");
    await expect(page.locator('[data-passwowld-ui="autofill-popover"]')).toBeVisible();
    await page.keyboard.press("Enter");

    await expect(emailInput).toHaveValue(TEST_USER);
    await expect(passwordInput).toHaveValue(TEST_PASS);

    const events = await page.evaluate(
      () => (window as unknown as { __events: string[] }).__events,
    );
    expect(events).toContain("input:email");
    expect(events).toContain("change:email");
    expect(events).toContain("input:password");
    expect(events).toContain("change:password");
  });

  test("2. Two-step login: fills email on step 1, detects dynamically rendered step 2 password", async ({
    page,
  }) => {
    await installRuntimeBridge(page, baseUrl);
    await page.goto(`${baseUrl}/two-step-login.html`);
    await injectContentScript(page);

    const triggerHost = page.locator('[data-passwowld-ui="autofill-trigger"]');
    await expect(triggerHost).toHaveCount(1);

    const emailInput = page.locator("#step1-email");
    await emailInput.focus();
    await page.keyboard.press("ArrowDown");
    await expect(page.locator('[data-passwowld-ui="autofill-popover"]')).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(emailInput).toHaveValue(TEST_USER);

    // Advance to step 2 (password input inserted dynamically).
    await page.locator("#next-btn").click();
    const passwordInput = page.locator("#step2-password");
    await expect(passwordInput).toBeVisible();

    // MutationObserver must detect step 2 password field and attach trigger.
    await expect(triggerHost).toHaveCount(1);
    await passwordInput.focus();
    await page.keyboard.press("ArrowDown");
    await expect(page.locator('[data-passwowld-ui="autofill-popover"]')).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(passwordInput).toHaveValue(TEST_PASS);
  });

  test("3. Shadow DOM login: traverses open Shadow DOM and fills login inputs", async ({
    page,
  }) => {
    await installRuntimeBridge(page, baseUrl);
    await page.goto(`${baseUrl}/shadow-dom-login.html`);
    await injectContentScript(page);

    const triggerHost = page.locator('[data-passwowld-ui="autofill-trigger"]');
    await expect(triggerHost).toHaveCount(1);

    // Focus input inside the custom element's open Shadow DOM.
    const shadowUser = page.locator("#widget #shadow-user");
    const shadowPass = page.locator("#widget #shadow-pass");
    await shadowUser.focus();
    await page.keyboard.press("ArrowDown");
    await expect(page.locator('[data-passwowld-ui="autofill-popover"]')).toBeVisible();
    await page.keyboard.press("Enter");

    await expect(shadowUser).toHaveValue(TEST_USER);
    await expect(shadowPass).toHaveValue(TEST_PASS);
  });

  test("4. Iframe login: detects and autofills login inputs inside iframe", async ({
    page,
  }) => {
    await installRuntimeBridge(page, baseUrl);
    await page.goto(`${baseUrl}/iframe-login.html`);

    const frame = page.frame({ url: /iframe-login-inner\.html/ });
    expect(frame).not.toBeNull();
    await injectContentScript(frame!);

    const frameLocator = page.frameLocator("#auth-frame");
    await expect(
      frameLocator.locator('[data-passwowld-ui="autofill-trigger"]'),
    ).toHaveCount(1);

    const iframeEmail = frameLocator.locator("#iframe-email");
    const iframePass = frameLocator.locator("#iframe-password");
    await iframeEmail.focus();
    await page.keyboard.press("ArrowDown");
    await expect(
      frameLocator.locator('[data-passwowld-ui="autofill-popover"]'),
    ).toBeVisible();
    await page.keyboard.press("Enter");

    await expect(iframeEmail).toHaveValue(TEST_USER);
    await expect(iframePass).toHaveValue(TEST_PASS);
  });

  test("5. False positives: ZERO autofill triggers on search, newsletter, promo, or checkout forms", async ({
    page,
  }) => {
    await installRuntimeBridge(page, baseUrl);
    await page.goto(`${baseUrl}/false-positives.html`);
    await injectContentScript(page);

    // Give MutationObserver & initial scan time to settle.
    await page.waitForTimeout(300);

    await expect(page.locator('[data-passwowld-ui="autofill-trigger"]')).toHaveCount(
      0,
    );
    await expect(page.locator('[data-passwowld-ui="autofill-popover"]')).toHaveCount(
      0,
    );
  });

  test("6. Passkey create: Closed Shadow DOM confirmation resolves PublicKeyCredential", async ({
    page,
  }) => {
    await installRuntimeBridge(page, baseUrl);
    await page.goto(`${baseUrl}/passkey-login.html`);
    await injectPasskeyScripts(page);

    await page.locator("#create-passkey-btn").click();

    const promptHost = page.locator('[data-passwowld-ui="passkey-prompt"]');
    await expect(promptHost).toBeVisible();

    // Closed Shadow DOM MUST be opaque to page JavaScript.
    const isShadowNull = await page.evaluate(() => {
      const el = document.querySelector('[data-passwowld-ui="passkey-prompt"]');
      return el !== null && el.shadowRoot === null;
    });
    expect(isShadowNull).toBe(true);

    // Approve via Enter (focus defaults to the primary "Use Passwowld" button).
    await page.keyboard.press("Enter");
    await expect(promptHost).toHaveCount(0);

    await page.evaluate(
      () =>
        (window as unknown as { __passkeyCreatePromise: Promise<unknown> })
          .__passkeyCreatePromise,
    );
    const result = await page.evaluate(
      () =>
        (window as unknown as { __passkeyCreateResult: Record<string, unknown> })
          .__passkeyCreateResult,
    );
    expect(result).toEqual({
      id: "Y3JlZC1jcmVhdGVkLTAwMDE",
      type: "public-key",
      rawIdIsArrayBuffer: true,
      rawIdByteLength: 17,
      clientDataIsArrayBuffer: true,
      clientDataByteLength: expect.any(Number),
      attestationIsArrayBuffer: true,
      attestationByteLength: expect.any(Number),
      publicKeyIsArrayBuffer: true,
      publicKeyAlgorithm: -7,
      hasPrivateKeyLeak: false,
    });
  });

  test("7. Passkey get: Closed Shadow DOM picker resolves valid assertion & rejects spoofed RP ID", async ({
    page,
  }) => {
    await installRuntimeBridge(page, baseUrl);
    await page.goto(`${baseUrl}/passkey-login.html`);
    await injectPasskeyScripts(page);

    await page.locator("#get-passkey-btn").click();

    const promptHost = page.locator('[data-passwowld-ui="passkey-prompt"]');
    await expect(promptHost).toBeVisible();

    const isShadowNull = await page.evaluate(() => {
      const el = document.querySelector('[data-passwowld-ui="passkey-prompt"]');
      return el !== null && el.shadowRoot === null;
    });
    expect(isShadowNull).toBe(true);

    // Approve selected passkey with Enter.
    await page.keyboard.press("Enter");
    await expect(promptHost).toHaveCount(0);

    await page.evaluate(
      () =>
        (window as unknown as { __passkeyGetPromise: Promise<unknown> })
          .__passkeyGetPromise,
    );
    const result = await page.evaluate(
      () =>
        (window as unknown as { __passkeyGetResult: Record<string, unknown> })
          .__passkeyGetResult,
    );
    expect(result).toEqual({
      id: "Y3JlZC1sb2NhbC1wYXNza2V5LTAx",
      type: "public-key",
      rawIdIsArrayBuffer: true,
      clientDataIsArrayBuffer: true,
      authDataIsArrayBuffer: true,
      signatureIsArrayBuffer: true,
      userHandleIsArrayBuffer: true,
      rawIdByteLength: 21,
      signatureByteLength: expect.any(Number),
      hasPrivateKeyLeak: false,
    });

    // Cross-origin RP ID spoofing MUST be rejected with NotAllowedError without showing a prompt.
    await page.locator("#spoof-rp-btn").click();
    await page.evaluate(
      () =>
        (window as unknown as { __passkeyGetPromise: Promise<unknown> })
          .__passkeyGetPromise,
    );
    await expect(promptHost).toHaveCount(0);
    const err = await page.evaluate(
      () =>
        (window as unknown as { __passkeyError: { name: string; message: string } })
          .__passkeyError,
    );
    expect(err?.name).toBe("NotAllowedError");
  });
});
