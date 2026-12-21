import { expect, test } from "@playwright/test";

const SERVER_URL = process.env.SERVER_URL ?? "http://127.0.0.1:8080";
const EMAIL = process.env.SMOKE_EMAIL ?? `smoke-${Date.now()}@example.com`;
const MASTER_PASSWORD =
  process.env.SMOKE_PASSWORD ?? "SmokeTest!Passwowld#2026";
const ITEM_TITLE = process.env.SMOKE_ITEM_TITLE ?? "GitHub Smoke Vault";
const ITEM_USERNAME = process.env.SMOKE_ITEM_USERNAME ?? "smoke_octocat";
const ITEM_PASSWORD =
  process.env.SMOKE_ITEM_PASSWORD ?? "TopSecretSmokePassword!99";
const ITEM_URL = process.env.SMOKE_ITEM_URL ?? "https://github.com/login";
const ITEM_TOTP_SECRET =
  process.env.SMOKE_ITEM_TOTP_SECRET ?? "JBSWY3DPEHPK3PXP";

// Exact format from crates/core-crypto/src/secret_key.rs:
// PW1-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXX-C
const SECRET_KEY_RE =
  /^PW1-[0-9A-Z]{6}-[0-9A-Z]{6}-[0-9A-Z]{5}-[0-9A-Z]{5}-[0-9A-Z]{4}-[0-9A-Z]$/;

// TotpWidget renders 6-digit codes via formatTotpCode() as "123 456".
const TOTP_SIX_DIGIT_RE = /\b\d{3}\s\d{3}\b/;

test("live zero-knowledge full-stack smoke test (real WASM + server + PostgreSQL 17)", async ({
  page,
}) => {
  const pageErrors: string[] = [];
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  // 1. Open Web Vault and confirm REAL WASM loaded (no dev stub error banner).
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Passwowld" })).toBeVisible();
  await expect(page.getByText(/loading crypto module/i)).toHaveCount(0);
  await expect(page.getByText(/WASM module is not built yet/i)).toHaveCount(0);
  await expect(page.getByText(/run `bun run build:wasm`/i)).toHaveCount(0);

  // 2. Switch to Register tab ("Create account") and submit registration.
  await page.getByRole("tab", { name: "Create account" }).click();
  const continueToKitButton = page.getByRole("button", {
    name: "Continue to Emergency Kit",
  });
  await expect(continueToKitButton).toBeEnabled();

  await page.locator("#server-url").fill(SERVER_URL);
  await page.locator("#email").fill(EMAIL);
  await page.locator("#master-password").fill(MASTER_PASSWORD);
  await page.locator("#confirm-password").fill(MASTER_PASSWORD);
  await page.locator("#initial-vault").fill("Personal");
  await continueToKitButton.click();

  // 3. Emergency Kit appears with real PW1-... Secret Key and QR code image.
  await expect(
    page.getByRole("heading", { name: "Save your Emergency Kit" }),
  ).toBeVisible();
  const kitRegion = page.getByRole("region", { name: "Emergency Kit" });
  await expect(kitRegion).toBeVisible();

  const secretKeyDd = kitRegion.locator(
    'dl > div:has(dt:text-is("Secret Key")) dd',
  );
  await expect(secretKeyDd).toBeVisible();
  const secretKey = (await secretKeyDd.innerText()).trim();
  expect(secretKey).toMatch(SECRET_KEY_RE);

  const qrImage = kitRegion.getByRole("img", {
    name: "QR code containing the Passwowld setup URI",
  });
  await expect(qrImage).toBeVisible();
  await expect(qrImage).toHaveAttribute("src", /^data:image\/png;base64,/);
  const qrLoaded = await qrImage.evaluate(
    (img: HTMLImageElement) => img.complete && img.naturalWidth > 0,
  );
  expect(qrLoaded).toBe(true);

  await page
    .getByRole("checkbox", { name: /I have saved my Emergency Kit/i })
    .check();
  const createAccountButton = page.getByRole("button", {
    name: "Create account",
  });
  await expect(createAccountButton).toBeEnabled();
  await createAccountButton.click();

  // Registration completes and returns to the Login tab with a notice banner.
  await expect(
    page.getByRole("status").filter({ hasText: /Account created/i }),
  ).toBeVisible();
  await expect(page.getByRole("tab", { name: "Log in" })).toHaveAttribute(
    "aria-selected",
    "true",
  );

  // Log in with the newly registered credentials and captured PW1-... Secret Key.
  await page.locator("#server-url").fill(SERVER_URL);
  await page.locator("#email").fill(EMAIL);
  await page.locator("#master-password").fill(MASTER_PASSWORD);
  await page.locator("#secret-key").fill(secretKey);
  await page.getByRole("button", { name: "Unlock vault" }).click();

  // Verify unlocked vault screen and initial Personal vault loaded.
  const lockButton = page.getByRole("button", { name: "Lock", exact: true });
  await expect(lockButton).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "All items" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: /Personal/ }).first(),
  ).toBeVisible();

  // 4. Create a new Login item with username, password, URL, and TOTP secret.
  const newItemButton = page.getByRole("button", { name: "+ New" });
  await expect(newItemButton).toBeEnabled();
  await newItemButton.click();

  await expect(
    page.getByRole("region", { name: "New item" }),
  ).toBeVisible();
  await page.locator("#item-title").fill(ITEM_TITLE);
  await page.locator("#login-username").fill(ITEM_USERNAME);
  await page.locator("#login-password").fill(ITEM_PASSWORD);
  await page.locator("#login-totp").fill(ITEM_TOTP_SECRET);
  await page.getByRole("button", { name: "+ Add URL" }).click();
  await page.getByLabel("URL 1").fill(ITEM_URL);
  await page.getByRole("button", { name: "Save" }).click();

  // Verify item detail renders decrypted metadata and live 6-digit TOTP code.
  const detailRegion = page.getByRole("region", { name: "Item details" });
  await expect(detailRegion).toBeVisible();
  await expect(
    detailRegion.getByRole("heading", { name: ITEM_TITLE }),
  ).toBeVisible();
  await expect(detailRegion.getByText(ITEM_USERNAME)).toBeVisible();
  await expect(detailRegion.getByRole("link", { name: ITEM_URL })).toBeVisible();
  await expect(
    detailRegion.getByText("One-time password (TOTP)"),
  ).toBeVisible();
  await expect(detailRegion.getByText(TOTP_SIX_DIGIT_RE)).toBeVisible();
  // Password should stay masked until explicitly revealed.
  await expect(detailRegion.getByText(ITEM_PASSWORD)).toHaveCount(0);

  // Wait for sync indicator to settle so the encrypted item is committed on server.
  await expect(page.getByText(/Synced /)).toBeVisible();

  // 5. Lock the vault and verify the Lock Screen appears.
  await lockButton.click();
  await expect(
    page.getByRole("heading", { name: "Vault locked" }),
  ).toBeVisible();
  await expect(
    page.getByText(/All encryption keys were wiped from memory/i),
  ).toBeVisible();

  // 6. Reload cleanly (wiping in-memory tokens and WASM keys), log back in,
  //    and verify the item is fetched from the real server and decrypted in WASM.
  await page.reload();
  await expect(page.getByRole("tab", { name: "Log in" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(page.getByText(/loading crypto module/i)).toHaveCount(0);
  await expect(page.getByText(/WASM module is not built yet/i)).toHaveCount(0);

  await page.locator("#server-url").fill(SERVER_URL);
  await page.locator("#email").fill(EMAIL);
  await page.locator("#master-password").fill(MASTER_PASSWORD);
  await page.locator("#secret-key").fill(secretKey);
  const syncResponsePromise = page.waitForResponse(
    (res) =>
      res.url().includes("/v1/sync") &&
      res.request().method() === "GET" &&
      res.status() === 200,
  );
  await page.getByRole("button", { name: "Unlock vault" }).click();
  await syncResponsePromise;

  await expect(
    page.getByRole("button", { name: "Lock", exact: true }),
  ).toBeVisible();
  await expect(page.getByText(/Synced /)).toBeVisible();
  const itemRowButton = page
    .getByRole("region", { name: "Items" })
    .getByRole("button")
    .filter({ hasText: ITEM_TITLE });
  await expect(itemRowButton).toBeVisible();
  await itemRowButton.click();

  const reloadedDetail = page.getByRole("region", { name: "Item details" });
  await expect(reloadedDetail).toBeVisible();
  await expect(
    reloadedDetail.getByRole("heading", { name: ITEM_TITLE }),
  ).toBeVisible();
  await expect(reloadedDetail.getByText(ITEM_USERNAME)).toBeVisible();
  await expect(reloadedDetail.getByText(TOTP_SIX_DIGIT_RE)).toBeVisible();
  await expect(reloadedDetail.getByText(ITEM_PASSWORD)).toHaveCount(0);

  await reloadedDetail.getByRole("button", { name: "Reveal" }).click();
  await expect(reloadedDetail.getByText(ITEM_PASSWORD)).toBeVisible();

  expect(pageErrors).toEqual([]);
});
