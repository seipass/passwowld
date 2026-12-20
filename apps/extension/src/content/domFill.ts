/**
 * Framework-safe DOM input filling and clipboard auto-clear helpers.
 *
 * Uses the native `HTMLInputElement.prototype.value` setter so React, Vue,
 * Angular, and Svelte controlled inputs observe the updated value, then
 * dispatches bubbling/composed `input` and `change` events.
 */

const nativeValueSetter = Object.getOwnPropertyDescriptor(
  HTMLInputElement.prototype,
  "value",
)?.set;

export function fillInputElement(input: HTMLInputElement, value: string): void {
  input.focus({ preventScroll: true });
  if (nativeValueSetter) {
    nativeValueSetter.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(
    new InputEvent("input", {
      bubbles: true,
      composed: true,
      inputType: "insertText",
      data: value,
    }),
  );
  input.dispatchEvent(
    new Event("change", {
      bubbles: true,
      composed: true,
    }),
  );
}

let clipboardClearTimer: ReturnType<typeof setTimeout> | null = null;
let lastCopiedValue: string | null = null;

/**
 * Copy a secret value to the clipboard and schedule automatic clearing after
 * `clearAfterMs` (default 30s) if the clipboard still contains that value.
 */
export async function copyWithAutoClear(
  value: string,
  clearAfterMs: number,
): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    return false;
  }

  if (clipboardClearTimer !== null) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
  lastCopiedValue = value;

  if (clearAfterMs > 0) {
    clipboardClearTimer = setTimeout(() => {
      clipboardClearTimer = null;
      const expected = lastCopiedValue;
      lastCopiedValue = null;
      void clearClipboardIfMatches(expected);
    }, clearAfterMs);
  }
  return true;
}

async function clearClipboardIfMatches(expected: string | null): Promise<void> {
  if (!expected) return;
  try {
    const current = await navigator.clipboard.readText();
    if (current === expected) {
      await navigator.clipboard.writeText("");
    }
  } catch {
    // Fallback when read permission is denied: clear best-effort.
    try {
      await navigator.clipboard.writeText("");
    } catch {
      // Ignore browser focus restrictions.
    }
  }
}
