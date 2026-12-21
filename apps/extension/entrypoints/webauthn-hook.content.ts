/**
 * Passwowld WebAuthn MAIN-world hook (`world: "MAIN"`, `allFrames: true`).
 *
 * SECURITY BOUNDARY:
 * - Intercepts ONLY `navigator.credentials.create({ publicKey })` and
 *   `navigator.credentials.get({ publicKey })`.
 * - Contains ZERO cryptography, ZERO WASM, ZERO keys, and ZERO vault access.
 * - Communicates exclusively with the isolated Content Script via origin-scoped
 *   `window.postMessage` tagged with a 128-bit CSPRNG per-request nonce.
 * - User approval happens inside a Closed Shadow DOM owned by the isolated
 *   Content Script (`src/content/passkeyPrompt.ts`).
 */
import { defineContentScript } from "wxt/utils/define-content-script";

const CHANNEL = "passwowld:webauthn";
const ACK_TIMEOUT_MS = 1_500;

interface HookCreateResult {
  credentialIdB64Url: string;
  clientDataJsonB64Url: string;
  attestationObjectB64Url: string;
  publicKeySpkiB64Url: string;
  coseAlgorithm: number;
}

interface HookGetResult {
  credentialIdB64Url: string;
  clientDataJsonB64Url: string;
  authenticatorDataB64Url: string;
  signatureB64Url: string;
  userHandleB64Url: string;
}

interface BridgeResponseMessage {
  channel: typeof CHANNEL;
  direction: "ack" | "response";
  requestId: string;
  status?: "handled" | "fallback" | "error";
  result?: HookCreateResult | HookGetResult;
  error?: string;
}

interface PendingRequest {
  resolve: (msg: BridgeResponseMessage) => void;
  ackTimer: ReturnType<typeof setTimeout> | null;
  cleanupAbort?: () => void;
}

function bytesToBase64Url(source: BufferSource): string {
  const bytes =
    source instanceof ArrayBuffer
      ? new Uint8Array(source)
      : new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToArrayBuffer(b64url: string): ArrayBuffer {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const mod = padded.length % 4;
  const full = mod === 0 ? padded : padded + "=".repeat(4 - mod);
  const binary = atob(full);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out.buffer;
}

function randomRequestId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

function isBufferSource(value: unknown): value is BufferSource {
  return value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

function pickSupportedAlgorithm(
  params: PublicKeyCredentialParameters[] | undefined,
): "ES256" | "EdDSA" | null {
  if (!params || params.length === 0) return "ES256";
  if (params.some((p) => p.type === "public-key" && p.alg === -7)) {
    return "ES256";
  }
  if (params.some((p) => p.type === "public-key" && p.alg === -8)) {
    return "EdDSA";
  }
  return null;
}

function buildCreateCredential(result: HookCreateResult): PublicKeyCredential {
  const rawId = base64UrlToArrayBuffer(result.credentialIdB64Url);
  const clientDataJSON = base64UrlToArrayBuffer(result.clientDataJsonB64Url);
  const attestationObject = base64UrlToArrayBuffer(
    result.attestationObjectB64Url,
  );
  const publicKeySpki = base64UrlToArrayBuffer(result.publicKeySpkiB64Url);

  const response = {
    clientDataJSON,
    attestationObject,
    getTransports: () => ["internal"] as AuthenticatorTransport[],
    getPublicKey: () => publicKeySpki.slice(0),
    getPublicKeyAlgorithm: () => result.coseAlgorithm,
    getAuthenticatorData: () => new ArrayBuffer(0),
  };

  return {
    id: result.credentialIdB64Url,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    getClientExtensionResults: () => ({}),
    toJSON: () => ({
      id: result.credentialIdB64Url,
      rawId: result.credentialIdB64Url,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: result.clientDataJsonB64Url,
        attestationObject: result.attestationObjectB64Url,
        transports: ["internal"],
        publicKey: result.publicKeySpkiB64Url,
        publicKeyAlgorithm: result.coseAlgorithm,
      },
      clientExtensionResults: {},
    }),
  } as unknown as PublicKeyCredential;
}

function buildAssertionCredential(result: HookGetResult): PublicKeyCredential {
  const rawId = base64UrlToArrayBuffer(result.credentialIdB64Url);
  const clientDataJSON = base64UrlToArrayBuffer(result.clientDataJsonB64Url);
  const authenticatorData = base64UrlToArrayBuffer(
    result.authenticatorDataB64Url,
  );
  const signature = base64UrlToArrayBuffer(result.signatureB64Url);
  const userHandle =
    result.userHandleB64Url && result.userHandleB64Url.length > 0
      ? base64UrlToArrayBuffer(result.userHandleB64Url)
      : null;

  const response = {
    clientDataJSON,
    authenticatorData,
    signature,
    userHandle,
  };

  return {
    id: result.credentialIdB64Url,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    getClientExtensionResults: () => ({}),
    toJSON: () => ({
      id: result.credentialIdB64Url,
      rawId: result.credentialIdB64Url,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: result.clientDataJsonB64Url,
        authenticatorData: result.authenticatorDataB64Url,
        signature: result.signatureB64Url,
        ...(result.userHandleB64Url
          ? { userHandle: result.userHandleB64Url }
          : {}),
      },
      clientExtensionResults: {},
    }),
  } as unknown as PublicKeyCredential;
}

function installWebAuthnHook(): void {
  const win = window as unknown as { __passwowldWebAuthnHooked?: boolean };
  if (win.__passwowldWebAuthnHooked) return;
  if (
    typeof navigator === "undefined" ||
    !navigator.credentials ||
    typeof navigator.credentials.create !== "function" ||
    typeof navigator.credentials.get !== "function"
  ) {
    return;
  }
  win.__passwowldWebAuthnHooked = true;

  const credentials = navigator.credentials;
  const nativeCreate = credentials.create.bind(credentials);
  const nativeGet = credentials.get.bind(credentials);
  const pending = new Map<string, PendingRequest>();

  window.addEventListener("message", (event: MessageEvent) => {
    if (event.source !== window || event.origin !== window.location.origin) {
      return;
    }
    const data = event.data as BridgeResponseMessage | null;
    if (
      !data ||
      typeof data !== "object" ||
      data.channel !== CHANNEL ||
      typeof data.requestId !== "string"
    ) {
      return;
    }
    const entry = pending.get(data.requestId);
    if (!entry) return;

    if (data.direction === "ack") {
      if (entry.ackTimer !== null) {
        clearTimeout(entry.ackTimer);
        entry.ackTimer = null;
      }
      return;
    }

    if (data.direction === "response") {
      if (entry.ackTimer !== null) {
        clearTimeout(entry.ackTimer);
        entry.ackTimer = null;
      }
      entry.cleanupAbort?.();
      pending.delete(data.requestId);
      entry.resolve(data);
    }
  });

  const dispatchToBridge = (
    op: "create" | "get",
    payload: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<BridgeResponseMessage> => {
    if (signal?.aborted) {
      return Promise.reject(
        new DOMException("The operation was aborted.", "AbortError"),
      );
    }

    const requestId = randomRequestId();
    return new Promise((resolve, reject) => {
      const entry: PendingRequest = {
        resolve,
        ackTimer: setTimeout(() => {
          // Isolated Content Script did not ack in time -> fall back cleanly.
          entry.cleanupAbort?.();
          pending.delete(requestId);
          resolve({
            channel: CHANNEL,
            direction: "response",
            requestId,
            status: "fallback",
          });
        }, ACK_TIMEOUT_MS),
      };

      if (signal) {
        const onAbort = () => {
          if (entry.ackTimer !== null) {
            clearTimeout(entry.ackTimer);
            entry.ackTimer = null;
          }
          pending.delete(requestId);
          reject(new DOMException("The operation was aborted.", "AbortError"));
        };
        signal.addEventListener("abort", onAbort, { once: true });
        entry.cleanupAbort = () => signal.removeEventListener("abort", onAbort);
      }

      pending.set(requestId, entry);
      window.postMessage(
        {
          channel: CHANNEL,
          direction: "request",
          requestId,
          op,
          payload,
        },
        window.location.origin,
      );
    });
  };

  credentials.create = async function passwowldCreate(
    options?: CredentialCreationOptions,
  ): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk || !isBufferSource(pk.challenge) || !isBufferSource(pk.user?.id)) {
      return nativeCreate(options);
    }

    const algorithm = pickSupportedAlgorithm(pk.pubKeyCredParams);
    if (!algorithm) {
      return nativeCreate(options);
    }

    const rpId = pk.rp?.id || window.location.hostname;
    const reply = await dispatchToBridge(
      "create",
      {
        rpId,
        rpName: pk.rp?.name ?? "",
        userHandleB64Url: bytesToBase64Url(pk.user.id),
        userName: pk.user?.name || pk.user?.displayName || "",
        challengeB64Url: bytesToBase64Url(pk.challenge),
        algorithm,
        userVerified:
          pk.authenticatorSelection?.userVerification !== "discouraged",
      },
      options?.signal,
    );

    if (reply.status === "handled" && reply.result) {
      return buildCreateCredential(reply.result as HookCreateResult);
    }
    if (reply.status === "error") {
      throw new DOMException(
        reply.error || "Passkey creation rejected by Passwowld.",
        "NotAllowedError",
      );
    }
    return nativeCreate(options);
  };

  credentials.get = async function passwowldGet(
    options?: CredentialRequestOptions,
  ): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk || !isBufferSource(pk.challenge)) {
      return nativeGet(options);
    }

    const allowCredentialIds = Array.isArray(pk.allowCredentials)
      ? pk.allowCredentials
          .filter((cred) => isBufferSource(cred.id))
          .map((cred) => bytesToBase64Url(cred.id))
      : undefined;

    const rpId = pk.rpId || window.location.hostname;
    const reply = await dispatchToBridge(
      "get",
      {
        rpId,
        challengeB64Url: bytesToBase64Url(pk.challenge),
        allowCredentialIds,
        userVerified: pk.userVerification !== "discouraged",
      },
      options?.signal,
    );

    if (reply.status === "handled" && reply.result) {
      return buildAssertionCredential(reply.result as HookGetResult);
    }
    if (reply.status === "error") {
      throw new DOMException(
        reply.error || "Passkey sign-in rejected by Passwowld.",
        "NotAllowedError",
      );
    }
    return nativeGet(options);
  };
}

export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: true,
  runAt: "document_start",
  world: "MAIN",
  main() {
    installWebAuthnHook();
  },
});
