
export interface DevicePairClaimResponse {
  account_id: string;
  email: string;
  account_salt_b64: string;
  kdf_version: number;
  account_key_version: number;
  envelope_json: string;
  access_token: string;
  refresh_token: string;
  access_token_expires_at: string;
  refresh_token_expires_at: string;
}

/**
 * Background-only HTTP client for the Passwowld server API (/v1/...).
 *
 * SECURITY: Access and refresh tokens live exclusively in memory — NEVER in
 * localStorage, chrome.storage, or IndexedDB. On 401 the client attempts one
 * token rotation via POST /v1/auth/refresh and retries the original request.
 */
import type {
  ApiErrorBody,
  AuthenticatedLoginResponse,
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  LoginFinishResponse,
  LoginPrepareResponse,
  LoginStartResponse,
  RefreshResponse,
  SyncPullResponse,
} from "../shared/types";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly body: ApiErrorBody | null;

  constructor(status: number, body: ApiErrorBody | null, fallback: string) {
    super(body?.message ?? fallback);
    this.name = "ApiError";
    this.status = status;
    this.code = body?.code ?? "unknown_error";
    this.body = body;
  }
}

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

export class ExtensionApiClient {
  readonly baseUrl: string;
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private refreshInFlight: Promise<boolean> | null = null;
  onTokensRotated?: (accessToken: string, refreshToken: string) => void;

  constructor(baseUrl: string) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
  }

  setTokens(accessToken: string, refreshToken: string): void {
    this.accessToken = accessToken;
    this.refreshToken = refreshToken;
  }

  setRefreshToken(refreshToken: string): void {
    this.refreshToken = refreshToken;
  }

  getRefreshToken(): string | null {
    return this.refreshToken;
  }

  clearTokens(): void {
    this.accessToken = null;
    this.refreshToken = null;
  }

  get hasTokens(): boolean {
    return this.accessToken !== null;
  }

  private async rawRequest(
    path: string,
    init: RequestInit,
    authenticated: boolean,
  ): Promise<Response> {
    const headers = new Headers(init.headers);
    if (init.body !== undefined) {
      headers.set("Content-Type", "application/json");
    }
    headers.set("Accept", "application/json");
    if (authenticated && this.accessToken) {
      headers.set("Authorization", `Bearer ${this.accessToken}`);
    }
    try {
      return await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    } catch (err) {
      throw new ApiError(
        0,
        null,
        `Cannot reach server at ${this.baseUrl} (${String(err)})`,
      );
    }
  }

  private async parse<T>(response: Response): Promise<T> {
    const text = await response.text();
    let body: unknown = null;
    if (text.length > 0) {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }
    if (!response.ok) {
      throw new ApiError(
        response.status,
        body as ApiErrorBody | null,
        `Request failed with status ${response.status}`,
      );
    }
    return body as T;
  }

  async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    let response = await this.rawRequest(path, init, true);
    if (response.status === 401 && this.refreshToken) {
      const refreshed = await this.refresh();
      if (refreshed) {
        response = await this.rawRequest(path, init, true);
      }
    }
    return this.parse<T>(response);
  }

  async publicRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
    const response = await this.rawRequest(path, init, false);
    return this.parse<T>(response);
  }

  private post<T>(
    path: string,
    body: unknown,
    authenticated: boolean,
  ): Promise<T> {
    const init: RequestInit = { method: "POST", body: JSON.stringify(body) };
    return authenticated
      ? this.request<T>(path, init)
      : this.publicRequest<T>(path, init);
  }

  refresh(): Promise<boolean> {
    if (!this.refreshToken) return Promise.resolve(false);
    if (!this.refreshInFlight) {
      const token = this.refreshToken;
      this.refreshInFlight = (async () => {
        try {
          const res = await this.publicRequest<RefreshResponse>(
            "/v1/auth/refresh",
            { method: "POST", body: JSON.stringify({ refresh_token: token }) },
          );
          this.setTokens(res.access_token, res.refresh_token);
          this.onTokensRotated?.(res.access_token, res.refresh_token);
          return true;
        } catch {
          this.clearTokens();
          return false;
        } finally {
          this.refreshInFlight = null;
        }
      })();
    }
    return this.refreshInFlight;
  }

  loginPrepare(email: string): Promise<LoginPrepareResponse> {
    return this.post("/v1/auth/login/prepare", { email }, false);
  }

  loginStart(
    email: string,
    credentialRequestB64: string,
  ): Promise<LoginStartResponse> {
    return this.post(
      "/v1/auth/login/start",
      { email, credential_request_b64: credentialRequestB64 },
      false,
    );
  }

  loginFinish(
    loginId: string,
    credentialFinalizationB64: string,
    deviceName: string,
  ): Promise<LoginFinishResponse> {
    return this.post(
      "/v1/auth/login/finish",
      {
        login_id: loginId,
        credential_finalization_b64: credentialFinalizationB64,
        device_name: deviceName,
      },
      false,
    );
  }

  login2fa(
    challengeId: string,
    code: string,
  ): Promise<AuthenticatedLoginResponse> {
    return this.post(
      "/v1/auth/login/2fa",
      { challenge_id: challengeId, code },
      false,
    );
  }

  claimDevicePair(
    pairId: string,
    deviceName: string,
  ): Promise<DevicePairClaimResponse> {
    return this.post(
      "/v1/auth/pair/claim",
      { pair_id: pairId, device_name: deviceName },
      false,
    );
  }

  async logout(): Promise<void> {
    const refreshToken = this.refreshToken;
    try {
      await this.request<unknown>("/v1/auth/logout", {
        method: "POST",
        body: JSON.stringify(
          refreshToken ? { refresh_token: refreshToken } : {},
        ),
      });
    } finally {
      this.clearTokens();
    }
  }

  sync(since: number, limit = 500): Promise<SyncPullResponse> {
    return this.request<SyncPullResponse>(
      `/v1/sync?since=${encodeURIComponent(since)}&limit=${encodeURIComponent(limit)}`,
    );
  }

  createItem(
    vaultId: string,
    body: Record<string, unknown>,
  ): Promise<EncryptedItemEnvelope> {
    return this.post(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items`,
      body,
      true,
    );
  }

  updateItem(
    vaultId: string,
    itemId: string,
    body: Record<string, unknown>,
  ): Promise<EncryptedItemEnvelope> {
    return this.request<EncryptedItemEnvelope>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  }

  createVault(body: Record<string, unknown>): Promise<EncryptedVaultEnvelope> {
    return this.post("/v1/vaults", body, true);
  }

  async subscribeEvents(
    onSyncAvailable: (syncSeq: number) => void,
    signal: AbortSignal,
  ): Promise<void> {
    let backoffMs = 1000;
    while (!signal.aborted) {
      try {
        await this.streamEvents(onSyncAvailable, signal);
        backoffMs = 1000;
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          const refreshed = await this.refresh();
          if (!refreshed) return;
        }
      }
      if (signal.aborted) return;
      await sleep(backoffMs, signal);
      backoffMs = Math.min(backoffMs * 2, 30_000);
    }
  }

  private async streamEvents(
    onSyncAvailable: (syncSeq: number) => void,
    signal: AbortSignal,
  ): Promise<void> {
    const headers = new Headers({ Accept: "text/event-stream" });
    if (this.accessToken) {
      headers.set("Authorization", `Bearer ${this.accessToken}`);
    }
    const response = await fetch(`${this.baseUrl}/v1/events`, {
      headers,
      signal,
    });
    if (!response.ok || !response.body) {
      throw new ApiError(
        response.status,
        null,
        `Event stream failed with status ${response.status}`,
      );
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return;
        buffer += decoder.decode(value, { stream: true });
        let boundary = buffer.indexOf("\n\n");
        while (boundary !== -1) {
          const rawEvent = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          parseSseEvent(rawEvent, onSyncAvailable);
          boundary = buffer.indexOf("\n\n");
        }
      }
    } finally {
      reader.releaseLock();
    }
  }
}

function parseSseEvent(
  rawEvent: string,
  onSyncAvailable: (syncSeq: number) => void,
): void {
  let eventName = "message";
  const dataLines: string[] = [];
  for (const line of rawEvent.split("\n")) {
    const trimmed = line.replace(/\r$/, "");
    if (trimmed.startsWith("event:")) {
      eventName = trimmed.slice("event:".length).trim();
    } else if (trimmed.startsWith("data:")) {
      dataLines.push(trimmed.slice("data:".length).trim());
    }
  }
  if (eventName !== "sync_available" || dataLines.length === 0) return;
  try {
    const parsed = JSON.parse(dataLines.join("\n")) as { sync_seq?: unknown };
    if (typeof parsed.sync_seq === "number") {
      onSyncAvailable(parsed.sync_seq);
    }
  } catch {
    // Ignore malformed SSE payloads; next periodic sync will reconcile.
  }
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        resolve();
      },
      { once: true },
    );
  });
}
