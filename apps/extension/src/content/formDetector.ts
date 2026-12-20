/**
 * 1Password-grade DOM login form & field detector.
 *
 * Capabilities:
 * - Standard username/email + password forms
 * - 2-step login flows (step 1 username/email input -> step 2 password input)
 * - Open Shadow DOM traversal (recursive)
 * - `iframe` login forms (when content script runs with `allFrames: true`)
 * - Strict false-positive rejection: ignores search bars, newsletter/subscribe
 *   forms, promo/coupon inputs, checkout/credit-card/CVV/postal/address fields,
 *   OTP/captcha fields, and hidden/disabled/readonly/zero-size inputs.
 */

export type DetectedFormKind =
  | "standard-login"
  | "password-only"
  | "two-step-username";

export interface DetectedLoginForm {
  id: string;
  kind: DetectedFormKind;
  container: HTMLElement;
  usernameInput: HTMLInputElement | null;
  passwordInput: HTMLInputElement | null;
  /** The primary field to attach the inline autofill trigger icon to. */
  anchorInput: HTMLInputElement;
  submitButtons: HTMLElement[];
}

const DISALLOWED_INPUT_TYPES = new Set([
  "hidden",
  "search",
  "checkbox",
  "radio",
  "submit",
  "button",
  "reset",
  "image",
  "file",
  "color",
  "date",
  "datetime-local",
  "month",
  "week",
  "time",
  "number",
  "range",
  "url",
  "tel",
]);

const USERNAME_AUTOCOMPLETE = new Set(["username", "email"]);
const PASSWORD_AUTOCOMPLETE = new Set(["current-password", "new-password"]);

const NEGATIVE_FIELD_PATTERN =
  /\b(search|query|keyword|find|filter|newsletter|subscribe|unsubscribe|promo|coupon|discount|voucher|gift|credit|card|cc-|cc_|cardnumber|cvv|cvc|csc|expir|exp_month|exp_year|billing|shipping|address|street|city|state|province|postal|zip|zipcode|country|phone|mobile|fax|ssn|tax|otp|totp|2fa|mfa|captcha|recaptcha|turnstile|comment|message|subject|feedback|bio|notes|title|amount|price|quantity|qty|first_?name|last_?name|full_?name|given|family|company|org)\b/i;

const NEGATIVE_FORM_PATTERN =
  /\b(search|newsletter|subscribe|mailing|checkout|payment|billing|shipping|cart|coupon|promo|comment|contact|feedback|survey|support)\b/i;

const POSITIVE_LOGIN_PATTERN =
  /\b(login|log[-_\s]?in|signin|sign[-_\s]?in|auth|account|session|credential|user[-_\s]?id|user[-_\s]?name|username|email|e[-_\s]?mail|member|identifier|handle)\b/i;

const POSITIVE_NEXT_BUTTON_PATTERN =
  /\b(next|continue|proceed|sign\s*in|log\s*in|login|submit|verify|enter|次へ|進む|ログイン|サインイン)\b/i;

const NEGATIVE_BUTTON_PATTERN =
  /\b(search|subscribe|sign\s*up\s+for\s+news|join\s+list|apply|redeem|pay|checkout|place\s+order|buy|purchase|add\s+to\s+cart|send\s+message|filter|検索|登録する|購読|購入|決済|適用)\b/i;

const USERNAME_NAME_PATTERN =
  /\b(user|username|userid|user_id|login|loginfmt|email|e-mail|mail|account|identifier|handle|member|id)\b/i;

const PASSWORD_NAME_PATTERN = /\b(pass|password|passwd|pwd|secret)\b/i;

const SEARCH_PLACEHOLDER_PATTERN =
  /(search|find|filter|lookup|検索|探す|キーワード)/i;

const NEWSLETTER_PATTERN =
  /(newsletter|subscribe|mailing|updates|promotions|ニュースレター|メルマガ|購読|配信)/i;

function getFieldSignals(input: HTMLInputElement): string {
  const labelText = getAssociatedLabelText(input);
  return [
    input.name,
    input.id,
    input.placeholder,
    input.getAttribute("aria-label") ?? "",
    input.getAttribute("autocomplete") ?? "",
    input.getAttribute("data-testid") ?? "",
    labelText,
  ]
    .filter(Boolean)
    .join(" ");
}

function getFormSignals(container: Element | null): string {
  if (!container) return "";
  const form =
    container instanceof HTMLFormElement
      ? container
      : container.closest("form");
  if (!form) return "";
  return [
    form.id,
    form.name,
    form.className,
    form.getAttribute("action") ?? "",
    form.getAttribute("role") ?? "",
    form.getAttribute("aria-label") ?? "",
    form.getAttribute("data-testid") ?? "",
  ]
    .filter(Boolean)
    .join(" ");
}

function getAssociatedLabelText(input: HTMLInputElement): string {
  const parts: string[] = [];
  if (input.labels) {
    for (const label of Array.from(input.labels)) {
      if (label.textContent) parts.push(label.textContent.trim());
    }
  }
  const ariaLabelledBy = input.getAttribute("aria-labelledby");
  if (ariaLabelledBy) {
    const root = input.getRootNode() as Document | ShadowRoot;
    for (const id of ariaLabelledBy.split(/\s+/)) {
      const el = root.getElementById?.(id);
      if (el?.textContent) parts.push(el.textContent.trim());
    }
  }
  return parts.join(" ");
}

function getButtonText(el: HTMLElement): string {
  if (el instanceof HTMLInputElement) {
    return el.value || el.getAttribute("aria-label") || "";
  }
  return (el.textContent || el.getAttribute("aria-label") || "").trim();
}

function isVisibleAndInteractive(input: HTMLInputElement): boolean {
  if (input.disabled || input.readOnly) return false;
  if (input.type === "hidden") return false;
  if (input.getAttribute("aria-hidden") === "true") return false;
  if (input.tabIndex < -1) return false;

  const view = input.ownerDocument.defaultView;
  if (view) {
    const style = view.getComputedStyle(input);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      parseFloat(style.opacity) === 0
    ) {
      return false;
    }
  }

  const rect = input.getBoundingClientRect();
  if (rect.width < 20 || rect.height < 14) {
    return false;
  }
  return true;
}

function isExcludedByContext(input: HTMLInputElement): boolean {
  const type = (input.type || "text").toLowerCase();
  if (DISALLOWED_INPUT_TYPES.has(type)) return true;

  const role = (input.getAttribute("role") ?? "").toLowerCase();
  if (role === "searchbox" || role === "combobox" || role === "spinbutton") {
    return true;
  }

  const form = input.closest("form");
  if (form) {
    const formRole = (form.getAttribute("role") ?? "").toLowerCase();
    if (formRole === "search") return true;
    const formSignals = getFormSignals(form);
    // Reject explicitly search/newsletter/checkout forms unless they contain a real password input.
    if (
      NEGATIVE_FORM_PATTERN.test(formSignals) &&
      !form.querySelector('input[type="password"]')
    ) {
      return true;
    }
    const formText = (form.textContent ?? "").slice(0, 400);
    if (
      NEWSLETTER_PATTERN.test(formText) &&
      !form.querySelector('input[type="password"]')
    ) {
      return true;
    }
  }

  const autocomplete = (input.getAttribute("autocomplete") ?? "")
    .trim()
    .toLowerCase();
  if (
    autocomplete === "one-time-code" ||
    autocomplete.startsWith("cc-") ||
    autocomplete.startsWith("shipping") ||
    autocomplete.startsWith("billing") ||
    autocomplete === "street-address" ||
    autocomplete === "address-line1" ||
    autocomplete === "address-line2" ||
    autocomplete === "postal-code" ||
    autocomplete === "country" ||
    autocomplete === "tel" ||
    autocomplete === "given-name" ||
    autocomplete === "family-name" ||
    autocomplete === "name" ||
    autocomplete === "organization"
  ) {
    return true;
  }

  const fieldSignals = getFieldSignals(input);
  if (SEARCH_PLACEHOLDER_PATTERN.test(fieldSignals)) return true;
  if (NEGATIVE_FIELD_PATTERN.test(fieldSignals)) {
    // Allow explicit `autocomplete="username"` or `autocomplete="email"` only
    // when not a billing/newsletter field.
    const isExplicitLoginAc = USERNAME_AUTOCOMPLETE.has(autocomplete);
    if (!isExplicitLoginAc || NEWSLETTER_PATTERN.test(fieldSignals)) {
      return true;
    }
  }

  // Also check if wrapped in a `<search>` or `[role="search"]` landmark.
  if (input.closest('search, [role="search"]')) {
    return true;
  }

  return false;
}

function isPasswordField(input: HTMLInputElement): boolean {
  if (!isVisibleAndInteractive(input)) return false;
  const type = (input.type || "text").toLowerCase();
  const ac = (input.getAttribute("autocomplete") ?? "").trim().toLowerCase();
  if (type === "password") {
    const signals = getFieldSignals(input);
    // Reject obvious one-time-code / CVV / PIN masquerading as password inputs.
    if (
      ac === "one-time-code" ||
      ac === "cc-csc" ||
      /\b(cvv|cvc|csc|otp|verification|captcha|card\s*code)\b/i.test(signals)
    ) {
      return false;
    }
    return true;
  }
  if (PASSWORD_AUTOCOMPLETE.has(ac)) return true;
  return false;
}

function isUsernameCandidate(
  input: HTMLInputElement,
  hasCompanionPassword: boolean,
): boolean {
  if (!isVisibleAndInteractive(input)) return false;
  if (isPasswordField(input)) return false;
  if (isExcludedByContext(input)) return false;

  const type = (input.type || "text").toLowerCase();
  if (type !== "text" && type !== "email") return false;

  const ac = (input.getAttribute("autocomplete") ?? "").trim().toLowerCase();
  const signals = getFieldSignals(input);

  if (USERNAME_AUTOCOMPLETE.has(ac)) {
    // Even for `type="email"` with `autocomplete="email"`, require login signal
    // if there is no password field yet (prevents newsletter false positives).
    if (hasCompanionPassword) return true;
    if (ac === "username") return true;
    return hasStrongTwoStepLoginSignal(input, signals);
  }

  if (hasCompanionPassword) {
    // With a companion password input, accept email/text fields that look like
    // username/email or plain text inputs that were not excluded above.
    if (type === "email") return true;
    if (USERNAME_NAME_PATTERN.test(signals)) return true;
    if (!PASSWORD_NAME_PATTERN.test(signals)) return true;
    return false;
  }

  // Standalone (no password field yet): require STRONG 2-step login signals.
  return hasStrongTwoStepLoginSignal(input, signals);
}

function hasStrongTwoStepLoginSignal(
  input: HTMLInputElement,
  fieldSignals: string,
): boolean {
  const form = input.closest("form");
  const formSignals = getFormSignals(form);
  const buttons = findSubmitButtons(form ?? input.parentElement);
  const buttonTexts = buttons.map(getButtonText).join(" ");

  if (NEGATIVE_BUTTON_PATTERN.test(buttonTexts)) return false;
  if (NEGATIVE_FORM_PATTERN.test(formSignals)) return false;
  if (NEWSLETTER_PATTERN.test(fieldSignals)) return false;

  const hasLoginFormContext = POSITIVE_LOGIN_PATTERN.test(formSignals);
  const hasLoginHeading = hasNearbyLoginHeading(form ?? input.parentElement);
  const hasNextOrLoginButton = POSITIVE_NEXT_BUTTON_PATTERN.test(buttonTexts);
  const hasUserFieldSignal =
    input.type.toLowerCase() === "email" ||
    USERNAME_NAME_PATTERN.test(fieldSignals);

  if (!hasUserFieldSignal) return false;
  if (hasLoginFormContext) return true;
  if (hasLoginHeading && (hasNextOrLoginButton || form !== null)) return true;
  if (
    form !== null &&
    hasNextOrLoginButton &&
    (input.getAttribute("autocomplete") ?? "").toLowerCase() === "username"
  ) {
    return true;
  }
  return false;
}

function hasNearbyLoginHeading(container: Element | null): boolean {
  if (!container) return false;
  const headings = container.querySelectorAll(
    "h1, h2, h3, legend, [role='heading']",
  );
  for (const h of Array.from(headings)) {
    const text = (h.textContent ?? "").trim();
    if (POSITIVE_LOGIN_PATTERN.test(text) || /ログイン|サインイン/.test(text)) {
      return true;
    }
  }
  // Check immediate parent heading if container is tight around inputs.
  const parent = container.parentElement;
  if (parent) {
    const siblingHeading = parent.querySelector("h1, h2, h3");
    if (siblingHeading) {
      const text = (siblingHeading.textContent ?? "").trim();
      if (
        POSITIVE_LOGIN_PATTERN.test(text) ||
        /ログイン|サインイン/.test(text)
      ) {
        return true;
      }
    }
  }
  return false;
}

function findSubmitButtons(container: Element | null): HTMLElement[] {
  if (!container) return [];
  const candidates = container.querySelectorAll<HTMLElement>(
    'button[type="submit"], input[type="submit"], button:not([type]), [role="button"]',
  );
  return Array.from(candidates);
}

/**
 * Recursively collect all `<input>` elements across the document AND any
 * open Shadow DOM trees (skipping Passwowld's own Closed Shadow DOM hosts).
 */
export function collectAllInputs(
  root: Document | ShadowRoot | Element = document,
): HTMLInputElement[] {
  const results: HTMLInputElement[] = [];

  const walk = (node: ParentNode): void => {
    const elements = node.querySelectorAll("*");
    for (const el of Array.from(elements)) {
      if (el instanceof HTMLElement && el.hasAttribute("data-passwowld-ui")) {
        continue;
      }
      if (el instanceof HTMLInputElement) {
        results.push(el);
      }
      if (el.shadowRoot) {
        walk(el.shadowRoot);
      }
    }
  };

  walk(root);
  return results;
}

/**
 * Group a password input with its nearest logical form container (respecting
 * open Shadow DOM roots where a custom element may omit `<form>`).
 */
function findLogicalContainer(input: HTMLInputElement): HTMLElement {
  const form = input.closest("form");
  if (form) return form;
  const root = input.getRootNode();
  if (root instanceof ShadowRoot && root.host instanceof HTMLElement) {
    return root.host;
  }
  return input.parentElement?.parentElement ?? input.parentElement ?? document.body;
}

const formIds = new WeakMap<Element, string>();
let nextFormId = 1;

function getStableContainerId(el: Element): string {
  let existing = formIds.get(el);
  if (!existing) {
    existing = `pwld-form-${nextFormId++}`;
    formIds.set(el, existing);
  }
  return existing;
}

/**
 * Detect all actionable login forms on the current page/frame, including
 * standard forms, 2-step login forms, and forms inside open Shadow DOM trees.
 */
export function detectLoginForms(
  root: Document | ShadowRoot | Element = document,
): DetectedLoginForm[] {
  const allInputs = collectAllInputs(root);
  const detected: DetectedLoginForm[] = [];
  const handledContainers = new Set<Element>();
  const usedInputs = new Set<HTMLInputElement>();

  // Pass 1: Forms/containers with at least one visible password input.
  for (const input of allInputs) {
    if (!isPasswordField(input)) continue;

    const container = findLogicalContainer(input);
    if (handledContainers.has(container)) continue;
    handledContainers.add(container);

    // Search inputs inside the same root/form so open Shadow DOM works even
    // when the password lives inside a shadowRoot without a <form>.
    const scopeInputs =
      container instanceof HTMLFormElement
        ? allInputs.filter((i) => i.closest("form") === container)
        : allInputs.filter(
            (i) => i.getRootNode() === input.getRootNode(),
          );

    const passwordInput = input;
    usedInputs.add(passwordInput);

    // Find best matching username/email input preceding the password input.
    let usernameInput: HTMLInputElement | null = null;
    const pwIndex = scopeInputs.indexOf(passwordInput);
    const orderedCandidates =
      pwIndex > 0 ? scopeInputs.slice(0, pwIndex).reverse() : scopeInputs;

    for (const candidate of orderedCandidates) {
      if (candidate === passwordInput) continue;
      if (isUsernameCandidate(candidate, true)) {
        usernameInput = candidate;
        usedInputs.add(candidate);
        break;
      }
    }

    const submitRoot =
      container instanceof HTMLFormElement
        ? container
        : (input.getRootNode() as unknown as Element);
    const submitButtons =
      submitRoot instanceof ShadowRoot
        ? Array.from(
            submitRoot.querySelectorAll<HTMLElement>(
              'button[type="submit"], input[type="submit"], button:not([type])',
            ),
          )
        : findSubmitButtons(submitRoot);

    detected.push({
      id: getStableContainerId(container),
      kind: usernameInput ? "standard-login" : "password-only",
      container,
      usernameInput,
      passwordInput,
      anchorInput: usernameInput ?? passwordInput,
      submitButtons,
    });
  }

  // Pass 2: Standalone 2-step username/email inputs (no password field yet).
  for (const input of allInputs) {
    if (usedInputs.has(input)) continue;
    if (!isUsernameCandidate(input, false)) continue;

    const container = findLogicalContainer(input);
    if (handledContainers.has(container)) continue;
    handledContainers.add(container);
    usedInputs.add(input);

    const submitRoot =
      container instanceof HTMLFormElement
        ? container
        : (input.getRootNode() as unknown as Element);
    const submitButtons =
      submitRoot instanceof ShadowRoot
        ? Array.from(
            submitRoot.querySelectorAll<HTMLElement>(
              'button[type="submit"], input[type="submit"], button:not([type])',
            ),
          )
        : findSubmitButtons(submitRoot);

    detected.push({
      id: getStableContainerId(container),
      kind: "two-step-username",
      container,
      usernameInput: input,
      passwordInput: null,
      anchorInput: input,
      submitButtons,
    });
  }

  return detected;
}
