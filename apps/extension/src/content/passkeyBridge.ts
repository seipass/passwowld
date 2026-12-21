/**
 * Isolated Content Script bridge between the MAIN-world WebAuthn hook
 * (`entrypoints/webauthn-hook.content.ts`) and the Background Service Worker.
 *
 * SECURITY:
 * - Validates `event.source === window` and `event.origin === window.location.origin`.
 * - NEVER receives or stores `private_key_pkcs8`, master keys, or vault keys.
 * - Requires explicit user interaction inside a Closed Shadow DOM dialog before
 *   asking Background to create or sign a Passkey.
 * - Background re-validates origin/RP ID and vault lock state authoritatively.
 */
import type { PasskeyAlgorithm } from "../shared/types";
import { PasskeyPromptController } from "./passkeyPrompt";
import { sendContentMessage } from "./runtime";

const CHANNEL = "passwowld:webauthn";

interface BridgeRequestMessage {
  channel: typeof CHANNEL;
  direction: "request";
  requestId: string;
  op: "create" | "get";
  payload: Record<string, unknown>;
}

export class PasskeyBridgeController {
  private readonly prompt = new PasskeyPromptController();
  private started = false;
  private listener: ((event: MessageEvent) => void) | null = null;

  start(): void {
    if (this.started) return;
    this.started = true;

    const listener = (event: MessageEvent) => {
      if (event.source !== window || event.origin !== window.location.origin) {
        return;
      }
      const data = event.data as BridgeRequestMessage | null;
      if (
        !data ||
        typeof data !== "object" ||
        data.channel !== CHANNEL ||
        data.direction !== "request" ||
        typeof data.requestId !== "string" ||
        data.requestId.length < 16 ||
        (data.op !== "create" && data.op !== "get") ||
        !data.payload ||
        typeof data.payload !== "object"
      ) {
        return;
      }

      // Ack immediately so the MAIN-world hook waits for user confirmation.
      window.postMessage(
        {
          channel: CHANNEL,
          direction: "ack",
          requestId: data.requestId,
        },
        window.location.origin,
      );

      void this.handleRequest(data);
    };

    this.listener = listener;
    window.addEventListener("message", listener);
  }

  dismiss(): void {
    this.prompt.dismiss();
  }

  dispose(): void {
    this.prompt.dismiss();
    if (this.listener) {
      window.removeEventListener("message", this.listener);
      this.listener = null;
    }
    this.started = false;
  }

  private postResponse(
    requestId: string,
    body: {
      status: "handled" | "fallback" | "error";
      result?: unknown;
      error?: string;
    },
  ): void {
    window.postMessage(
      {
        channel: CHANNEL,
        direction: "response",
        requestId,
        ...body,
      },
      window.location.origin,
    );
  }

  private async handleRequest(msg: BridgeRequestMessage): Promise<void> {
    if (msg.op === "create") {
      await this.handleCreate(msg.requestId, msg.payload);
    } else {
      await this.handleGet(msg.requestId, msg.payload);
    }
  }

  private async handleCreate(
    requestId: string,
    payload: Record<string, unknown>,
  ): Promise<void> {
    const rpId =
      typeof payload.rpId === "string" && payload.rpId.trim()
        ? payload.rpId.trim()
        : window.location.hostname;
    const rpName =
      typeof payload.rpName === "string" ? payload.rpName : undefined;
    const userName =
      typeof payload.userName === "string" ? payload.userName : undefined;
    const userHandleB64Url =
      typeof payload.userHandleB64Url === "string"
        ? payload.userHandleB64Url
        : "";
    const challengeB64Url =
      typeof payload.challengeB64Url === "string"
        ? payload.challengeB64Url
        : "";
    const algorithm: PasskeyAlgorithm =
      payload.algorithm === "EdDSA" ? "EdDSA" : "ES256";
    const userVerified =
      typeof payload.userVerified === "boolean" ? payload.userVerified : true;

    if (!challengeB64Url || !userHandleB64Url) {
      this.postResponse(requestId, { status: "fallback" });
      return;
    }

    const approved = await this.prompt.confirmCreate({
      rpId,
      rpName,
      userName,
    });
    if (!approved) {
      this.postResponse(requestId, { status: "fallback" });
      return;
    }

    const res = await sendContentMessage({
      type: "PASSKEY_CREATE",
      rpId,
      rpName,
      userHandleB64Url,
      userName,
      challengeB64Url,
      algorithm,
      userVerified,
      origin: window.location.origin,
    });

    if (res.ok && "created" in res) {
      this.postResponse(requestId, { status: "handled", result: res.created });
      return;
    }

    if (!res.ok) {
      this.postResponse(requestId, { status: "error", error: res.error });
      return;
    }
    this.postResponse(requestId, { status: "fallback" });
  }

  private async handleGet(
    requestId: string,
    payload: Record<string, unknown>,
  ): Promise<void> {
    const rpId =
      typeof payload.rpId === "string" && payload.rpId.trim()
        ? payload.rpId.trim()
        : window.location.hostname;
    const challengeB64Url =
      typeof payload.challengeB64Url === "string"
        ? payload.challengeB64Url
        : "";
    const allowCredentialIds = Array.isArray(payload.allowCredentialIds)
      ? payload.allowCredentialIds.filter(
          (id): id is string => typeof id === "string" && id.length > 0,
        )
      : undefined;
    const userVerified =
      typeof payload.userVerified === "boolean" ? payload.userVerified : true;

    if (!challengeB64Url) {
      this.postResponse(requestId, { status: "fallback" });
      return;
    }

    const listRes = await sendContentMessage({
      type: "PASSKEY_LIST_FOR_RP",
      rpId,
      allowCredentialIds,
      origin: window.location.origin,
    });

    if (!listRes.ok) {
      if (listRes.code === "RP_ID_MISMATCH") {
        this.postResponse(requestId, {
          status: "error",
          error: listRes.error,
        });
        return;
      }
      // Locked vault or backend unavailable: fall back cleanly to native authenticator.
      this.postResponse(requestId, { status: "fallback" });
      return;
    }

    if (!("passkeys" in listRes) || listRes.passkeys.length === 0) {
      this.postResponse(requestId, { status: "fallback" });
      return;
    }

    const selected = await this.prompt.chooseAssertion({
      rpId,
      passkeys: listRes.passkeys,
    });
    if (!selected) {
      this.postResponse(requestId, { status: "fallback" });
      return;
    }

    const getRes = await sendContentMessage({
      type: "PASSKEY_GET",
      itemId: selected.itemId,
      credentialId: selected.credentialId,
      rpId,
      challengeB64Url,
      userVerified,
      origin: window.location.origin,
    });

    if (getRes.ok && "assertion" in getRes) {
      this.postResponse(requestId, {
        status: "handled",
        result: getRes.assertion,
      });
      return;
    }

    if (!getRes.ok) {
      this.postResponse(requestId, { status: "error", error: getRes.error });
      return;
    }
    this.postResponse(requestId, { status: "fallback" });
  }
}
