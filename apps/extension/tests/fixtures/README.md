# Form Detection DOM Fixtures

Anonymized HTML login/non-login snapshots used by Playwright (`tests/e2e/autofill.spec.ts`) to verify Passwowld's form detection, Closed Shadow DOM isolation, autofill event dispatch, and false-positive rejection.

Fixtures:
- `standard-login.html` — Standard email/username + password login form
- `two-step-login.html` — 2-step flow (step 1 email → click Next → dynamically rendered step 2 password)
- `shadow-dom-login.html` — Login form rendered inside a custom element's open Shadow DOM
- `iframe-login.html` + `iframe-login-inner.html` — Login form embedded inside an `<iframe>`
- `false-positives.html` — Site search bar, newsletter signup, promo code, and checkout/credit-card/address form (must trigger ZERO autofill UI)
