/**
 * HTTP client for the Passwowld server API (/v1/...).
 *
 * Tokens are held in memory only — never in localStorage/IndexedDB.
 * On a 401 the client refreshes once (POST /v1/auth/refresh, rotating
 * refresh token) and retries the original request once.
 */
import type {
  AccountPublicKeyResponse,
  AddVaultMemberRequest,
  ApiErrorBody,
  AttachmentDownloadResponse,
  AttachmentListResponse,
  AttachmentMetadataResponse,
  AttachmentUploadRequest,
  AuthenticatedLoginResponse,
  DevicePairCreateResponse,
  EncryptedItemEnvelope,
  EncryptedVaultEnvelope,
  ItemRevisionsResponse,
  LoginFinishResponse,
  LoginPrepareResponse,
  LoginStartResponse,
  PasswordChangeFinishRequest,
  PasswordChangeFinishResponse,
  PasswordChangePrepareResponse,
  PasswordChangeStartResponse,
  RecoverFinishRequest,
  RecoverFinishResponse,
  RecoverPrepareResponse,
  RecoverStartResponse,
  RecoveryKeyStatusResponse,
  RefreshResponse,
  SetRecoveryKeyRequest,
  RegisterFinishResponse,
  RegisterPrepareResponse,
  RegisterStartResponse,
  RevokeSessionsResponse,
  RotateVaultKeyRequest,
  SessionsListResponse,
  SyncPullResponse,
  TotpConfirmResponse,
  TotpSetupResponse,
  TrashListResponse,
  TwoFactorStatusResponse,
  UpdateVaultMemberRoleRequest,
  VaultMemberInfo,
  VaultMembersResponse,
} from "./types";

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

  get isConflict(): boolean {
    return this.status === 409;
  }
}

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

export class ApiClient {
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

  // -------------------------------------------------------------------------
  // Core request plumbing
  // -------------------------------------------------------------------------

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
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    } catch (err) {
      throw new ApiError(
        0,
        null,
        `Cannot reach the server at ${this.baseUrl}. Is it running? (${String(err)})`,
      );
    }
    return response;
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

  /** Authenticated request with a single refresh-and-retry on 401. */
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

  /** Unauthenticated request (auth prepare/start/finish, refresh). */
  async publicRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
    const response = await this.rawRequest(path, init, false);
    return this.parse<T>(response);
  }

  private post<T>(path: string, body: unknown, authenticated: boolean): Promise<T> {
    const init: RequestInit = { method: "POST", body: JSON.stringify(body) };
    return authenticated
      ? this.request<T>(path, init)
      : this.publicRequest<T>(path, init);
  }

  /** Rotate tokens. Concurrent callers share one in-flight refresh. */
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

  // -------------------------------------------------------------------------
  // Auth endpoints
  // -------------------------------------------------------------------------

  registerPrepare(email: string): Promise<RegisterPrepareResponse> {
    return this.post("/v1/auth/register/prepare", { email }, false);
  }

  registerStart(
    registrationId: string,
    registrationRequestB64: string,
  ): Promise<RegisterStartResponse> {
    return this.post(
      "/v1/auth/register/start",
      {
        registration_id: registrationId,
        registration_request_b64: registrationRequestB64,
      },
      false,
    );
  }

  registerFinish(
    registrationId: string,
    finishFields: Record<string, unknown>,
  ): Promise<RegisterFinishResponse> {
    return this.post(
      "/v1/auth/register/finish",
      { registration_id: registrationId, ...finishFields },
      false,
    );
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

  createDevicePair(envelopeJson: string): Promise<DevicePairCreateResponse> {
    return this.post(
      "/v1/auth/pair/create",
      { envelope_json: envelopeJson },
      true,
    );
  }

  // -------------------------------------------------------------------------
  // Account 2FA endpoints
  // -------------------------------------------------------------------------

  get2faStatus(): Promise<TwoFactorStatusResponse> {
    return this.request<TwoFactorStatusResponse>("/v1/auth/2fa/status");
  }

  setupTotp2fa(): Promise<TotpSetupResponse> {
    return this.request<TotpSetupResponse>("/v1/auth/2fa/totp/setup", {
      method: "POST",
    });
  }

  confirmTotp2fa(
    setupId: string,
    totpCode: string,
  ): Promise<TotpConfirmResponse> {
    return this.post(
      "/v1/auth/2fa/totp/confirm",
      { setup_id: setupId, totp_code: totpCode },
      true,
    );
  }

  disableTotp2fa(code: string): Promise<void> {
    return this.post("/v1/auth/2fa/totp/disable", { code }, true);
  }

  // -------------------------------------------------------------------------
  // Master Password change endpoints (zero-knowledge)
  // -------------------------------------------------------------------------

  passwordChangePrepare(): Promise<PasswordChangePrepareResponse> {
    return this.request<PasswordChangePrepareResponse>(
      "/v1/auth/password/prepare",
      { method: "POST" },
    );
  }

  passwordChangeStart(
    passwordChangeId: string,
    currentCredentialRequestB64: string,
    newRegistrationRequestB64: string,
  ): Promise<PasswordChangeStartResponse> {
    return this.post(
      "/v1/auth/password/start",
      {
        password_change_id: passwordChangeId,
        current_credential_request_b64: currentCredentialRequestB64,
        new_registration_request_b64: newRegistrationRequestB64,
      },
      true,
    );
  }

  passwordChangeFinish(
    body: PasswordChangeFinishRequest,
  ): Promise<PasswordChangeFinishResponse> {
    return this.post("/v1/auth/password/finish", body, true);
  }

  // -------------------------------------------------------------------------
  // Recovery Key & Zero-Knowledge Account Recovery endpoints (v2)
  // -------------------------------------------------------------------------

  getRecoveryKeyStatus(): Promise<RecoveryKeyStatusResponse> {
    return this.request<RecoveryKeyStatusResponse>(
      "/v1/auth/recovery-key/status",
    );
  }

  setRecoveryKey(
    body: SetRecoveryKeyRequest,
  ): Promise<RecoveryKeyStatusResponse> {
    return this.request<RecoveryKeyStatusResponse>("/v1/auth/recovery-key", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  }

  recoverPrepare(email: string): Promise<RecoverPrepareResponse> {
    return this.post("/v1/auth/recover/prepare", { email }, false);
  }

  recoverStart(
    email: string,
    recoveryKeyVerifierB64: string,
    registrationRequestB64: string,
  ): Promise<RecoverStartResponse> {
    return this.post(
      "/v1/auth/recover/start",
      {
        email,
        recovery_key_verifier_b64: recoveryKeyVerifierB64,
        registration_request_b64: registrationRequestB64,
      },
      false,
    );
  }

  recoverFinish(
    body: RecoverFinishRequest,
  ): Promise<RecoverFinishResponse> {
    return this.post("/v1/auth/recover/finish", body, false);
  }

  // -------------------------------------------------------------------------
  // Sessions endpoints
  // -------------------------------------------------------------------------

  listSessions(): Promise<SessionsListResponse> {
    return this.request<SessionsListResponse>("/v1/sessions");
  }

  revokeSession(sessionId: string): Promise<void> {
    return this.request<void>(
      `/v1/sessions/${encodeURIComponent(sessionId)}`,
      { method: "DELETE" },
    );
  }

  revokeOtherSessions(): Promise<RevokeSessionsResponse> {
    return this.request<RevokeSessionsResponse>("/v1/sessions", {
      method: "DELETE",
    });
  }

  // -------------------------------------------------------------------------
  // Vault / item / trash / revisions / sync endpoints
  // -------------------------------------------------------------------------

  sync(since: number, limit = 500): Promise<SyncPullResponse> {
    return this.request<SyncPullResponse>(
      `/v1/sync?since=${encodeURIComponent(since)}&limit=${encodeURIComponent(limit)}`,
    );
  }

  createVault(body: Record<string, unknown>): Promise<EncryptedVaultEnvelope> {
    return this.post("/v1/vaults", body, true);
  }

  updateVault(
    vaultId: string,
    body: Record<string, unknown>,
  ): Promise<EncryptedVaultEnvelope> {
    return this.request<EncryptedVaultEnvelope>(
      `/v1/vaults/${encodeURIComponent(vaultId)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  }

  deleteVault(vaultId: string): Promise<EncryptedVaultEnvelope> {
    return this.request<EncryptedVaultEnvelope>(
      `/v1/vaults/${encodeURIComponent(vaultId)}`,
      { method: "DELETE" },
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

  deleteItem(
    vaultId: string,
    itemId: string,
  ): Promise<EncryptedItemEnvelope> {
    return this.request<EncryptedItemEnvelope>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}`,
      { method: "DELETE" },
    );
  }

  deleteItemPermanently(vaultId: string, itemId: string): Promise<void> {
    return this.request<void>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}?permanent=true`,
      { method: "DELETE" },
    );
  }

  restoreItem(
    vaultId: string,
    itemId: string,
  ): Promise<EncryptedItemEnvelope> {
    return this.request<EncryptedItemEnvelope>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}/restore`,
      { method: "POST" },
    );
  }

  listTrash(): Promise<TrashListResponse> {
    return this.request<TrashListResponse>("/v1/trash");
  }

  listItemRevisions(
    vaultId: string,
    itemId: string,
  ): Promise<ItemRevisionsResponse> {
    return this.request<ItemRevisionsResponse>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}/revisions`,
    );
  }

  // -------------------------------------------------------------------------
  // Phase 3: Vault sharing & key rotation endpoints
  // -------------------------------------------------------------------------

  lookupAccountPublicKey(email: string): Promise<AccountPublicKeyResponse> {
    return this.request<AccountPublicKeyResponse>(
      `/v1/accounts/public-key?email=${encodeURIComponent(email)}`,
    );
  }

  listVaultMembers(vaultId: string): Promise<VaultMembersResponse> {
    return this.request<VaultMembersResponse>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/members`,
    );
  }

  addVaultMember(
    vaultId: string,
    body: AddVaultMemberRequest,
  ): Promise<VaultMemberInfo> {
    return this.post(
      `/v1/vaults/${encodeURIComponent(vaultId)}/members`,
      body,
      true,
    );
  }

  updateVaultMemberRole(
    vaultId: string,
    accountId: string,
    body: UpdateVaultMemberRoleRequest,
  ): Promise<VaultMemberInfo> {
    return this.request<VaultMemberInfo>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/members/${encodeURIComponent(accountId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    );
  }

  removeVaultMember(vaultId: string, accountId: string): Promise<void> {
    return this.request<void>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/members/${encodeURIComponent(accountId)}`,
      { method: "DELETE" },
    );
  }

  rotateVaultKey(
    vaultId: string,
    body: RotateVaultKeyRequest,
  ): Promise<EncryptedVaultEnvelope> {
    return this.post(
      `/v1/vaults/${encodeURIComponent(vaultId)}/rotate-key`,
      body,
      true,
    );
  }

  // -------------------------------------------------------------------------
  // Phase 3: Encrypted file attachment endpoints
  // -------------------------------------------------------------------------

  listAttachments(
    vaultId: string,
    itemId: string,
  ): Promise<AttachmentListResponse> {
    return this.request<AttachmentListResponse>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}/attachments`,
    );
  }

  uploadAttachment(
    vaultId: string,
    itemId: string,
    body: AttachmentUploadRequest,
  ): Promise<AttachmentMetadataResponse> {
    return this.post(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}/attachments`,
      body,
      true,
    );
  }

  downloadAttachment(
    vaultId: string,
    itemId: string,
    attachmentId: string,
  ): Promise<AttachmentDownloadResponse> {
    return this.request<AttachmentDownloadResponse>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}/attachments/${encodeURIComponent(attachmentId)}`,
    );
  }

  deleteAttachment(
    vaultId: string,
    itemId: string,
    attachmentId: string,
  ): Promise<void> {
    return this.request<void>(
      `/v1/vaults/${encodeURIComponent(vaultId)}/items/${encodeURIComponent(itemId)}/attachments/${encodeURIComponent(attachmentId)}`,
      { method: "DELETE" },
    );
  }

  // -------------------------------------------------------------------------
  // SSE: GET /v1/events (fetch-based so we can send the Authorization header)
  // -------------------------------------------------------------------------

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
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}/v1/events`, { headers, signal });
    } catch (err) {
      if (signal.aborted) return;
      throw new ApiError(0, null, `Event stream connection failed (${String(err)})`);
    }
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
          handleSseEvent(rawEvent, onSyncAvailable);
          boundary = buffer.indexOf("\n\n");
        }
      }
    } finally {
      reader.releaseLock();
    }
  }
}

function handleSseEvent(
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
    // Ignore malformed events; the next sync will reconcile state.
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
