import jsQR from "jsqr";
import type { QrSelectionRect } from "../shared/messages";

function scanCanvas(
  bitmap: ImageBitmap,
  sx: number,
  sy: number,
  sw: number,
  sh: number,
): string | null {
  const w = Math.max(1, Math.round(sw));
  const h = Math.max(1, Math.round(sh));
  const canvas = new OffscreenCanvas(w, h);
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;
  ctx.drawImage(bitmap, sx, sy, sw, sh, 0, 0, w, h);
  const imageData = ctx.getImageData(0, 0, w, h);
  const decoded = jsQR(imageData.data, w, h, {
    inversionAttempts: "attemptBoth",
  });
  return decoded?.data ?? null;
}

/**
 * Decodes a QR code from a `captureVisibleTab` PNG data URL.
 * When `rect` is provided, scans the user-selected region first (with a small
 * margin for tolerance), and falls back to scanning the full screenshot if
 * needed.
 */
export async function decodeQrFromDataUrl(
  dataUrl: string,
  rect?: QrSelectionRect | null,
): Promise<string | null> {
  const res = await fetch(dataUrl);
  const blob = await res.blob();
  const bitmap = await createImageBitmap(blob);
  try {
    if (
      rect &&
      rect.width >= 16 &&
      rect.height >= 16 &&
      rect.viewportWidth > 0 &&
      rect.viewportHeight > 0
    ) {
      const scaleX = bitmap.width / rect.viewportWidth;
      const scaleY = bitmap.height / rect.viewportHeight;
      const pad = 20;
      const sx = Math.max(0, Math.floor(rect.x * scaleX) - pad);
      const sy = Math.max(0, Math.floor(rect.y * scaleY) - pad);
      const sw = Math.min(
        bitmap.width - sx,
        Math.ceil(rect.width * scaleX) + pad * 2,
      );
      const sh = Math.min(
        bitmap.height - sy,
        Math.ceil(rect.height * scaleY) + pad * 2,
      );
      const cropped = scanCanvas(bitmap, sx, sy, sw, sh);
      if (cropped) return cropped;
    }
    return scanCanvas(bitmap, 0, 0, bitmap.width, bitmap.height);
  } finally {
    bitmap.close();
  }
}
