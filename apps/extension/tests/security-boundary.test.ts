import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  handleContentMessage,
  isOriginValidForRpId,
  type MessageSenderContext,
  type VaultBackend,
} from "../src/background/protocol";
import { CLIPBOARD_AUTO_CLEAR_MS } from "../src/shared/messages";
import type { SyncStatus } from "../src/shared/types";

const FORBIDDEN_SECRET_KEYS = new Set([
  "masterKey",
  "accountKey",
  "vaultKey",
  "itemKey",
  "wrapped_account_key_b64",
  "wrapped_vault_key_b64",
  "wrapped_item_key_b64",
  "totpSecret",
  "secretKey",
  "private_key_pem",
  "private_key_pkcs8",
  "passkey",
]);

const SENTINEL_MASTER_KEY = "MASTER_KEY_SENTINEL_DO_NOT_LEAK";
const SENTINEL_ACCOUNT_KEY = "ACCOUNT_KEY_SENTINEL_DO_NOT_LEAK";
const SENTINEL_VAULT_KEY = "VAULT_KEY_SENTINEL_DO_NOT_LEAK";
const SENTINEL_ITEM_KEY = "ITEM_KEY_SENTINEL_DO_NOT_LEAK";
const SENTINEL_PASSKEY_PRIV = "PASSKEY_PRIVATE_KEY_PKCS8_SENTINEL";
const SENTINEL_GH_PASSWORD = "gh-super-secret-password-999!";
const SENTINEL_BANK_PASSWORD = "bank-ultra-secret-password-777!";
const SENTINEL_TOTP_CODE = "482913";

interface FixtureLogin {
  itemId: string;
  vaultId: string;
  origin: string;
  title: string;
  username: string;
  password: string;
  hasTotp: boolean;
  totpCode?: string;
}

const FIXTURE_LOGINS: FixtureLogin[] = [
  {
    itemId: "item-github-1",
    vaultId: "vault-personal",
    origin: "https://github.com",
    title: "GitHub",
    username: "octocat@example.com",
    password: SENTINEL_GH_PASSWORD,
    hasTotp: true,
    totpCode: SENTINEL_TOTP_CODE,
  },
  {
    itemId: "item-bank-2",
    vaultId: "vault-finance",
    origin: "https://bank.example.jp",
    title: "Example Bank",
    username: "alice-bank",
    password: SENTINEL_BANK_PASSWORD,
    hasTotp: false,
  },
];

function assertNoForbiddenKeysOrSentinels(
  value: unknown,
  forbiddenValues: string[],
  path = "root",
): void {
  if (typeof value === "string") {
    for (const secret of forbiddenValues) {
      expect(
        value.includes(secret),
        `Secret sentinel leaked at ${path}: ${secret}`,
      ).toBe(false);
    }
    return;
  }
  if (!value || typeof value !== "object") return;
  if (Array.isArray(value)) {
    value.forEach((entry, idx) =>
      assertNoForbiddenKeysOrSentinels(entry, forbiddenValues, `${path}[${idx}]`),
    );
    return;
  }
  for (const [key, nested] of Object.entries(value)) {
    expect(
      FORBIDDEN_SECRET_KEYS.has(key),
      `Forbidden key "${key}" leaked at ${path}.${key}`,
    ).toBe(false);
    assertNoForbiddenKeysOrSentinels(nested, forbiddenValues, `${path}.${key}`);
  }
}

function createLeakyMockBackend(initialUnlocked = true): VaultBackend {
  let unlocked = initialUnlocked;
  let lastTouch = 0;

  const status = (): SyncStatus => ({
    unlocked,
    loggedIn: true,
    hasQuickPin: true,
    serverUrl: "https://vault.example",
    accountEmail: "alice@example.com",
    accountId: "acct-1",
    lastSyncSeq: 42,
    lastSyncedAt: "2026-12-20T00:00:00.000Z",
    itemCount: FIXTURE_LOGINS.length,
    syncing: false,
    lastError: null,
  });

  return {
    isUnlocked: () => unlocked,
    getStatus: async () => status(),
    // Intentionally attach forbidden secret/key fields to prove protocol.ts strips them!
    getOriginMatches: async (origin: string) =>
      FIXTURE_LOGINS.filter((it) => it.origin === origin).map((it) => ({
        itemId: it.itemId,
        vaultId: it.vaultId,
        title: it.title,
        username: it.username,
        hasTotp: it.hasTotp,
        password: it.password,
        masterKey: SENTINEL_MASTER_KEY,
        accountKey: SENTINEL_ACCOUNT_KEY,
        vaultKey: SENTINEL_VAULT_KEY,
        itemKey: SENTINEL_ITEM_KEY,
      })) as never,
    getFillCredential: async (itemId: string, origin: string) => {
      const match = FIXTURE_LOGINS.find(
        (it) => it.itemId === itemId && it.origin === origin,
      );
      if (!match) return null;
      return {
        username: match.username,
        password: match.password,
        ...(match.totpCode ? { totpCode: match.totpCode } : {}),
        masterKey: SENTINEL_MASTER_KEY,
        accountKey: SENTINEL_ACCOUNT_KEY,
        vaultKey: SENTINEL_VAULT_KEY,
        itemKey: SENTINEL_ITEM_KEY,
      } as never;
    },
    // Intentionally attach passwords & keys to search hits to prove sanitization!
    searchPalette: async (query: string) => {
      const q = query.trim().toLowerCase();
      return FIXTURE_LOGINS.filter(
        (it) =>
          !q ||
          it.title.toLowerCase().includes(q) ||
          it.username.toLowerCase().includes(q),
      ).map((it) => ({
        itemId: it.itemId,
        title: it.title,
        username: it.username,
        subtitle: new URL(it.origin).host,
        hasTotp: it.hasTotp,
        password: it.password,
        masterKey: SENTINEL_MASTER_KEY,
        accountKey: SENTINEL_ACCOUNT_KEY,
        totpSecret: "JBSWY3DPEHPK3PXP",
      })) as never;
    },
    getCopyField: async (itemId, field) => {
      const item = FIXTURE_LOGINS.find((it) => it.itemId === itemId);
      if (!item) return null;
      if (field === "username") return item.username;
      if (field === "password") return item.password;
      if (field === "totp") return item.totpCode ?? null;
      return null;
    },
    checkSaveCandidate: async () => ({ action: "save" }),
    saveLogin: async () => "item-new-1",
    // Intentionally attach private_key_pkcs8 & key sentinels to prove protocol.ts strips them!
    listPasskeysForRp: async (rpId: string) =>
      [
        {
          itemId: "item-github-1",
          credentialId: "cred-gh-1",
          rpId,
          rpName: "GitHub",
          userName: "octocat@example.com",
          title: "GitHub Passkey",
          private_key_pkcs8: SENTINEL_PASSKEY_PRIV,
          masterKey: SENTINEL_MASTER_KEY,
          accountKey: SENTINEL_ACCOUNT_KEY,
        },
      ] as never,
    createPasskey: async () =>
      ({
        credentialIdB64Url: "Y3JlZC1uZXctMQ",
        clientDataJsonB64Url: "Y2xpZW50LWRhdGE",
        attestationObjectB64Url: "YXR0ZXN0YXRpb24",
        publicKeySpkiB64Url: "c3BraS1wdWI",
        coseAlgorithm: -7,
        private_key_pkcs8: SENTINEL_PASSKEY_PRIV,
        passkey: { private_key_pkcs8: SENTINEL_PASSKEY_PRIV },
        masterKey: SENTINEL_MASTER_KEY,
        accountKey: SENTINEL_ACCOUNT_KEY,
      }) as never,
    getPasskeyAssertion: async () =>
      ({
        credentialIdB64Url: "cred-gh-1",
        clientDataJsonB64Url: "Y2xpZW50LWRhdGEtZ2V0",
        authenticatorDataB64Url: "YXV0aC1kYXRh",
        signatureB64Url: "c2lnbmF0dXJl",
        userHandleB64Url: "dXNlci0x",
        private_key_pkcs8: SENTINEL_PASSKEY_PRIV,
        masterKey: SENTINEL_MASTER_KEY,
        vaultKey: SENTINEL_VAULT_KEY,
      }) as never,
    login: async () => ({ status: "authenticated", syncStatus: status() }),
    login2fa: async () => status(),
    unlockWithPin: async () => {
      unlocked = true;
      return status();
    },
    setQuickPin: async () => undefined,
    lock: () => {
      unlocked = false;
    },
    logout: async () => {
      unlocked = false;
    },
    syncNow: async () => status(),
    generatePassword: async () => ({
      secret: "Generated!Pass12345",
      entropy: {
        bits: 110,
        tier: "very_strong",
        has_lowercase: true,
        has_uppercase: true,
        has_digits: true,
        has_symbols: true,
        length: 20,
      },
    }),
    touchActivity: () => {
      lastTouch = Date.now();
      void lastTouch;
    },
  };
}

describe("Content Script zero-leak security boundary", () => {
  test("GET_ORIGIN_MATCHES returns ONLY sanitized metadata for sender.tab.url origin", async () => {
    const backend = createLeakyMockBackend(true);
    const sender: MessageSenderContext = {
      tab: { id: 1, url: "https://github.com/login" },
    };

    const res = await handleContentMessage(
      backend,
      { type: "GET_ORIGIN_MATCHES" },
      sender,
    );

    expect(res.ok).toBe(true);
    if (!res.ok || !("matches" in res)) return;
    expect(res.locked).toBe(false);
    expect(res.origin).toBe("https://github.com");
    expect(res.matches).toHaveLength(1);
    expect(res.matches[0]).toEqual({
      itemId: "item-github-1",
      vaultId: "vault-personal",
      title: "GitHub",
      username: "octocat@example.com",
      hasTotp: true,
    });

    assertNoForbiddenKeysOrSentinels(res, [
      SENTINEL_MASTER_KEY,
      SENTINEL_ACCOUNT_KEY,
      SENTINEL_VAULT_KEY,
      SENTINEL_ITEM_KEY,
      SENTINEL_GH_PASSWORD,
      SENTINEL_BANK_PASSWORD,
      "item-bank-2",
      "Example Bank",
    ]);
  });

  test("GET_ORIGIN_MATCHES rejects spoofed origin claim", async () => {
    const backend = createLeakyMockBackend(true);
    const res = await handleContentMessage(
      backend,
      { type: "GET_ORIGIN_MATCHES", origin: "https://github.com" },
      { tab: { id: 2, url: "https://evil.example/phish" } },
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe("ORIGIN_MISMATCH");
    }
  });

  test("GET_FILL_CREDENTIAL refuses cross-origin itemId requests", async () => {
    const backend = createLeakyMockBackend(true);
    const res = await handleContentMessage(
      backend,
      { type: "GET_FILL_CREDENTIAL", itemId: "item-github-1" },
      { tab: { id: 3, url: "https://evil.example/login" } },
    );

    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe("ORIGIN_MISMATCH");
    }
    assertNoForbiddenKeysOrSentinels(res, [
      SENTINEL_GH_PASSWORD,
      SENTINEL_MASTER_KEY,
      SENTINEL_ACCOUNT_KEY,
    ]);
  });

  test("GET_FILL_CREDENTIAL uses iframe sender.url rather than top-level tab URL", async () => {
    const backend = createLeakyMockBackend(true);
    // An attacker iframe hosted on evil.example inside github.com MUST be blocked.
    const res = await handleContentMessage(
      backend,
      { type: "GET_FILL_CREDENTIAL", itemId: "item-github-1" },
      {
        url: "https://evil.example/embed",
        tab: { id: 4, url: "https://github.com/settings" },
      },
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe("ORIGIN_MISMATCH");
    }
  });

  test("GET_FILL_CREDENTIAL returns ONLY sanitized { username, password, totpCode } on exact match", async () => {
    const backend = createLeakyMockBackend(true);
    const res = await handleContentMessage(
      backend,
      { type: "GET_FILL_CREDENTIAL", itemId: "item-github-1" },
      { tab: { id: 5, url: "https://github.com/login" } },
    );

    expect(res.ok).toBe(true);
    if (!res.ok || !("credential" in res)) return;
    expect(Object.keys(res.credential).sort()).toEqual([
      "password",
      "totpCode",
      "username",
    ]);
    expect(res.credential.username).toBe("octocat@example.com");
    expect(res.credential.password).toBe(SENTINEL_GH_PASSWORD);
    expect(res.credential.totpCode).toBe(SENTINEL_TOTP_CODE);

    assertNoForbiddenKeysOrSentinels(res, [
      SENTINEL_MASTER_KEY,
      SENTINEL_ACCOUNT_KEY,
      SENTINEL_VAULT_KEY,
      SENTINEL_ITEM_KEY,
      SENTINEL_BANK_PASSWORD,
    ]);
  });

  test("SEARCH_PALETTE NEVER leaks plaintext passwords, TOTP secrets, or key material", async () => {
    const backend = createLeakyMockBackend(true);
    const res = await handleContentMessage(
      backend,
      { type: "SEARCH_PALETTE", query: "" },
      { tab: { id: 6, url: "https://docs.example.com" } },
    );

    expect(res.ok).toBe(true);
    if (!res.ok || !("results" in res)) return;
    expect(res.results).toHaveLength(2);
    for (const hit of res.results) {
      expect(Object.keys(hit).sort()).toEqual([
        "hasTotp",
        "itemId",
        "subtitle",
        "title",
        "username",
      ]);
    }

    assertNoForbiddenKeysOrSentinels(res, [
      SENTINEL_GH_PASSWORD,
      SENTINEL_BANK_PASSWORD,
      SENTINEL_TOTP_CODE,
      SENTINEL_MASTER_KEY,
      SENTINEL_ACCOUNT_KEY,
      "JBSWY3DPEHPK3PXP",
    ]);
  });

  test("COPY_FIELD returns only the requested single field with 30s auto-clear", async () => {
    const backend = createLeakyMockBackend(true);
    const res = await handleContentMessage(
      backend,
      { type: "COPY_FIELD", itemId: "item-github-1", field: "totp" },
      { tab: { id: 7, url: "https://github.com" } },
    );

    expect(res.ok).toBe(true);
    if (!res.ok || !("value" in res)) return;
    expect(res.field).toBe("totp");
    expect(res.value).toBe(SENTINEL_TOTP_CODE);
    expect(res.clearAfterMs).toBe(CLIPBOARD_AUTO_CLEAR_MS);
    expect(res.clearAfterMs).toBe(30_000);
    assertNoForbiddenKeysOrSentinels(res, [
      SENTINEL_GH_PASSWORD,
      SENTINEL_MASTER_KEY,
    ]);
  });

  test("Locked vault returns empty matches and rejects all secret/search calls", async () => {
    const backend = createLeakyMockBackend(false);
    const sender: MessageSenderContext = {
      tab: { id: 8, url: "https://github.com/login" },
    };

    const matches = await handleContentMessage(
      backend,
      { type: "GET_ORIGIN_MATCHES" },
      sender,
    );
    expect(matches).toEqual({
      ok: true,
      locked: true,
      origin: "https://github.com",
      matches: [],
    });

    const fill = await handleContentMessage(
      backend,
      { type: "GET_FILL_CREDENTIAL", itemId: "item-github-1" },
      sender,
    );
    expect(fill.ok).toBe(false);
    if (!fill.ok) expect(fill.code).toBe("VAULT_LOCKED");

    const search = await handleContentMessage(
      backend,
      { type: "SEARCH_PALETTE", query: "git" },
      sender,
    );
    expect(search.ok).toBe(false);
    if (!search.ok) expect(search.code).toBe("VAULT_LOCKED");

    const copy = await handleContentMessage(
      backend,
      { type: "COPY_FIELD", itemId: "item-github-1", field: "password" },
      sender,
    );
    expect(copy.ok).toBe(false);
    if (!copy.ok) expect(copy.code).toBe("VAULT_LOCKED");
  });

  test("Rejects non-HTTP(S) origins (chrome://, javascript:, data:)", async () => {
    const backend = createLeakyMockBackend(true);
    for (const badUrl of [
      "chrome://settings",
      "about:blank",
      "javascript:alert(1)",
      "data:text/html,<h1>hi</h1>",
    ]) {
      const res = await handleContentMessage(
        backend,
        { type: "GET_ORIGIN_MATCHES" },
        { tab: { id: 9, url: badUrl } },
      );
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("INVALID_ORIGIN");
    }
  });
});

describe("Passkey WebAuthn security boundary", () => {
  test("isOriginValidForRpId enforces strict WebAuthn effective-domain rules", () => {
    expect(isOriginValidForRpId("https://github.com", "github.com")).toBe(true);
    expect(isOriginValidForRpId("https://login.github.com", "github.com")).toBe(true);
    expect(isOriginValidForRpId("https://a.b.github.com", "GITHUB.COM.")).toBe(true);
    expect(isOriginValidForRpId("http://localhost:3000", "localhost")).toBe(true);
    expect(isOriginValidForRpId("http://127.0.0.1:8080", "127.0.0.1")).toBe(true);

    // Must reject insecure non-localhost HTTP, spoofing, suffixes, IPv4 prefixes, TLDs.
    expect(isOriginValidForRpId("http://github.com", "github.com")).toBe(false);
    expect(isOriginValidForRpId("https://evil.example", "github.com")).toBe(false);
    expect(isOriginValidForRpId("https://evilgithub.com", "github.com")).toBe(false);
    expect(isOriginValidForRpId("https://github.com", "login.github.com")).toBe(false);
    expect(isOriginValidForRpId("https://github.com", "com")).toBe(false);
    expect(isOriginValidForRpId("http://127.0.0.1:8080", "0.0.1")).toBe(false);
    expect(isOriginValidForRpId("https://github.com", "github.com:443")).toBe(false);
    expect(isOriginValidForRpId("https://github.com", "github.com/path")).toBe(false);
  });

  test("PASSKEY_LIST_FOR_RP, PASSKEY_CREATE, PASSKEY_GET NEVER leak private_key_pkcs8 or key material", async () => {
    const backend = createLeakyMockBackend(true);
    const sender: MessageSenderContext = {
      url: "https://login.github.com/session",
      tab: { id: 10, url: "https://login.github.com/session" },
    };
    const forbidden = [
      SENTINEL_PASSKEY_PRIV,
      SENTINEL_MASTER_KEY,
      SENTINEL_ACCOUNT_KEY,
      SENTINEL_VAULT_KEY,
      SENTINEL_ITEM_KEY,
    ];

    const listRes = await handleContentMessage(
      backend,
      { type: "PASSKEY_LIST_FOR_RP", rpId: "github.com" },
      sender,
    );
    expect(listRes.ok).toBe(true);
    if (listRes.ok && "passkeys" in listRes) {
      expect(listRes.passkeys).toHaveLength(1);
      expect(Object.keys(listRes.passkeys[0]!).sort()).toEqual([
        "credentialId",
        "itemId",
        "rpId",
        "rpName",
        "title",
        "userName",
      ]);
    }
    assertNoForbiddenKeysOrSentinels(listRes, forbidden);

    const createRes = await handleContentMessage(
      backend,
      {
        type: "PASSKEY_CREATE",
        rpId: "github.com",
        rpName: "GitHub",
        userHandleB64Url: "dXNlci0x",
        userName: "octocat@example.com",
        challengeB64Url: "Y2hhbGxlbmdl",
        algorithm: "ES256",
      },
      sender,
    );
    expect(createRes.ok).toBe(true);
    if (createRes.ok && "created" in createRes) {
      expect(Object.keys(createRes.created).sort()).toEqual([
        "attestationObjectB64Url",
        "clientDataJsonB64Url",
        "coseAlgorithm",
        "credentialIdB64Url",
        "publicKeySpkiB64Url",
      ]);
    }
    assertNoForbiddenKeysOrSentinels(createRes, forbidden);

    const getRes = await handleContentMessage(
      backend,
      {
        type: "PASSKEY_GET",
        itemId: "item-github-1",
        credentialId: "cred-gh-1",
        rpId: "github.com",
        challengeB64Url: "Y2hhbGxlbmdl",
      },
      sender,
    );
    expect(getRes.ok).toBe(true);
    if (getRes.ok && "assertion" in getRes) {
      expect(Object.keys(getRes.assertion).sort()).toEqual([
        "authenticatorDataB64Url",
        "clientDataJsonB64Url",
        "credentialIdB64Url",
        "signatureB64Url",
        "userHandleB64Url",
      ]);
    }
    assertNoForbiddenKeysOrSentinels(getRes, forbidden);
  });

  test("Cross-origin RP ID spoofing is strictly rejected (top-level & iframe)", async () => {
    const backend = createLeakyMockBackend(true);
    const evilTop: MessageSenderContext = {
      url: "https://evil.example/phish",
      tab: { id: 11, url: "https://evil.example/phish" },
    };
    const evilIframe: MessageSenderContext = {
      url: "https://evil.example/frame",
      tab: { id: 12, url: "https://github.com/login" },
    };

    for (const sender of [evilTop, evilIframe]) {
      const listRes = await handleContentMessage(
        backend,
        { type: "PASSKEY_LIST_FOR_RP", rpId: "github.com" },
        sender,
      );
      expect(listRes.ok).toBe(false);
      if (!listRes.ok) expect(listRes.code).toBe("RP_ID_MISMATCH");

      const createRes = await handleContentMessage(
        backend,
        {
          type: "PASSKEY_CREATE",
          rpId: "github.com",
          userHandleB64Url: "dXNlci0x",
          challengeB64Url: "Y2hhbGxlbmdl",
        },
        sender,
      );
      expect(createRes.ok).toBe(false);
      if (!createRes.ok) expect(createRes.code).toBe("RP_ID_MISMATCH");

      const getRes = await handleContentMessage(
        backend,
        {
          type: "PASSKEY_GET",
          itemId: "item-github-1",
          credentialId: "cred-gh-1",
          rpId: "github.com",
          challengeB64Url: "Y2hhbGxlbmdl",
        },
        sender,
      );
      expect(getRes.ok).toBe(false);
      if (!getRes.ok) expect(getRes.code).toBe("RP_ID_MISMATCH");
    }
  });

  test("Locked vault refuses all Passkey operations", async () => {
    const backend = createLeakyMockBackend(false);
    const sender: MessageSenderContext = {
      url: "https://github.com/login",
      tab: { id: 13, url: "https://github.com/login" },
    };

    const listRes = await handleContentMessage(
      backend,
      { type: "PASSKEY_LIST_FOR_RP", rpId: "github.com" },
      sender,
    );
    expect(listRes.ok).toBe(false);
    if (!listRes.ok) expect(listRes.code).toBe("VAULT_LOCKED");

    const createRes = await handleContentMessage(
      backend,
      {
        type: "PASSKEY_CREATE",
        rpId: "github.com",
        userHandleB64Url: "dXNlci0x",
        challengeB64Url: "Y2hhbGxlbmdl",
      },
      sender,
    );
    expect(createRes.ok).toBe(false);
    if (!createRes.ok) expect(createRes.code).toBe("VAULT_LOCKED");

    const getRes = await handleContentMessage(
      backend,
      {
        type: "PASSKEY_GET",
        itemId: "item-github-1",
        credentialId: "cred-gh-1",
        rpId: "github.com",
        challengeB64Url: "Y2hhbGxlbmdl",
      },
      sender,
    );
    expect(getRes.ok).toBe(false);
    if (!getRes.ok) expect(getRes.code).toBe("VAULT_LOCKED");
  });
});

describe("Static architecture isolation checks", () => {
  const walkFiles = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (statSync(full).isDirectory()) {
        out.push(...walkFiles(full));
      } else if (full.endsWith(".ts") || full.endsWith(".tsx")) {
        out.push(full);
      }
    }
    return out;
  };

  test("Content scripts and Popup UI never import WASM, background, or indexedDB", () => {
    const contentDir = join(import.meta.dir, "../src/content");
    const popupDir = join(import.meta.dir, "../entrypoints/popup");
    const files = [...walkFiles(contentDir), ...walkFiles(popupDir)];
    files.push(join(import.meta.dir, "../entrypoints/content.ts"));
    files.push(join(import.meta.dir, "../entrypoints/webauthn-hook.content.ts"));

    for (const file of files) {
      const src = readFileSync(file, "utf8");
      expect(src).not.toContain("@passwowld/wasm");
      expect(src).not.toContain("../wasm");
      expect(src).not.toContain("../background");
      expect(src).not.toContain("indexedDB");
    }
  });

  test("All content UI overlays use Closed Shadow DOM (mode: 'closed')", () => {
    const uiFiles = [
      "../src/content/inlineAutofill.ts",
      "../src/content/saveBanner.ts",
      "../src/content/commandPalette.ts",
      "../src/content/passkeyPrompt.ts",
    ];
    for (const rel of uiFiles) {
      const src = readFileSync(join(import.meta.dir, rel), "utf8");
      expect(src).toContain('attachShadow({ mode: "closed" })');
      expect(src).not.toContain('mode: "open"');
      if (rel.endsWith("passkeyPrompt.ts")) {
        expect(src).not.toMatch(/\.innerHTML\s*=/);
      }
    }
  });
});
