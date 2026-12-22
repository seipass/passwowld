import { useCallback, useEffect, useState } from "react";
import QRCode from "qrcode";
import type { ApiClient } from "../api";
import type { PasswowldClient } from "../wasm/passwowld_wasm";
import { errorMessage, primaryButtonClass, secondaryButtonClass } from "../utils";
import { ErrorBanner, Modal } from "./ui";

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function PairExtensionModal(props: {
  api: ApiClient;
  client: PasswowldClient;
  serverUrl: string;
  onClose: () => void;
}) {
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [expiresAt, setExpiresAt] = useState<number | null>(null);
  const [remainingSec, setRemainingSec] = useState<number>(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const generateQr = useCallback(async () => {
    setBusy(true);
    setError(null);
    setQrDataUrl(null);
    try {
      const rawKey = crypto.getRandomValues(new Uint8Array(32));
      const keyB64 = bytesToBase64(rawKey);
      const keyB64Url = bytesToBase64Url(rawKey);
      rawKey.fill(0);

      const envelopeJson = props.client.export_session_envelope(keyB64);
      const res = await props.api.createDevicePair(envelopeJson);
      const base = props.serverUrl.replace(/\/+$/, "");
      const uri = `passwowld-pair://v1?s=${encodeURIComponent(base)}&id=${encodeURIComponent(res.pair_id)}&k=${encodeURIComponent(keyB64Url)}`;
      const dataUrl = await QRCode.toDataURL(uri, {
        width: 264,
        margin: 2,
        errorCorrectionLevel: "M",
        color: {
          dark: "#0f172a",
          light: "#ffffff",
        },
      });
      const exp = Date.now() + res.expires_in_seconds * 1000;
      setQrDataUrl(dataUrl);
      setExpiresAt(exp);
      setRemainingSec(res.expires_in_seconds);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }, [props.api, props.client, props.serverUrl]);

  useEffect(() => {
    void generateQr();
  }, [generateQr]);

  useEffect(() => {
    if (!expiresAt) return;
    const tick = () => {
      const sec = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
      setRemainingSec(sec);
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, [expiresAt]);

  const expired = expiresAt !== null && remainingSec === 0;
  const mm = Math.floor(remainingSec / 60);
  const ss = String(remainingSec % 60).padStart(2, "0");

  return (
    <Modal
      title="Pair Browser Extension (QR)"
      onClose={props.onClose}
      maxWidthClass="max-w-md"
    >
      <div className="space-y-4">
        <p className="text-xs leading-relaxed text-muted">
          Open the Passwowld browser extension, click{" "}
          <strong className="font-semibold text-ink">
            Scan QR on this page
          </strong>
          , and drag to select the QR code below to sign in instantly without
          typing your password.
        </p>

        {error ? <ErrorBanner message={error} /> : null}

        <div className="flex flex-col items-center justify-center rounded-xl border border-hairline bg-white p-5">
          {busy ? (
            <div className="flex h-[264px] w-[264px] items-center justify-center text-xs text-muted">
              Generating encrypted QR…
            </div>
          ) : qrDataUrl ? (
            <div className="relative">
              <img
                src={qrDataUrl}
                alt="Passwowld device pairing QR code"
                width={264}
                height={264}
                className={`block rounded-lg ${expired ? "opacity-25 blur-[2px]" : ""}`}
              />
              {expired ? (
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-2">
                  <span className="rounded-md bg-canvas/95 px-2.5 py-1 text-xs font-semibold text-danger shadow">
                    QR code expired
                  </span>
                  <button
                    type="button"
                    className={primaryButtonClass}
                    onClick={() => void generateQr()}
                  >
                    Generate new QR
                  </button>
                </div>
              ) : null}
            </div>
          ) : (
            <div className="flex h-[264px] w-[264px] items-center justify-center text-xs text-muted">
              No QR generated
            </div>
          )}
        </div>

        <div className="flex items-center justify-between gap-2 text-xs text-muted">
          <span>
            {expired
              ? "Expired — single-use code invalidated."
              : expiresAt
                ? `Single-use · expires in ${mm}:${ss}`
                : "Zero-knowledge encrypted pairing"}
          </span>
          <button
            type="button"
            disabled={busy}
            className={secondaryButtonClass}
            onClick={() => void generateQr()}
          >
            Refresh QR
          </button>
        </div>
      </div>
    </Modal>
  );
}
