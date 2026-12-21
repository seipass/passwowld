# Passwowld Design System & Brand Guidelines (`SPEC/DESIGN_SYSTEM.md`)

> **Single Source of Truth** for visual identity, brand assets, color tokens, typography, shapes, and UI patterns across **Web Vault (`apps/web`)**, **Browser Extension (`apps/extension`)**, and **Android (`apps/android`)**.

---

## 1. Brand Personality & Visual Philosophy

Passwowld embodies **"Clean, Airy, Watchful Trust"** (記憶はフクロウに。あなたは仕事へ。):

- **Clean Light-First Canvas**: Pure crisp white (`#FFFFFF`) elevated cards over airy ice-blue surfaces (`#F7FBFF` / `#F2FAFE` / `#EAF6FD`), avoiding heavy monochrome black buttons or dark-hacker visual clutter.
- **Friendly Precision**: Friendly rounded squircle geometry (`16px–20px` cards, `rounded-full` pill primary CTAs) paired with razor-sharp hairline cool borders (`#E5ECF4` / `#C7DCFF`) and generous whitespace.
- **Watchful Owl Presence**: The vibrant Periwinkle Cobalt Owl Mark (`#5068FC`) serves as both the standalone emblem and the **`o`** inside the `Passw[🦉]wld` wordmark, and appears subtly inside browser autofill controls (`[🦉 Autofill]`).
- **Clear Security Signaling**: Verified/safe states use crisp emerald green (`#16A34A` on `#ECFDF5`); warnings use warm amber (`#D97706` on `#FFFBEB`); breaches/phishing/destructive actions use clean coral red (`#DC2626` on `#FEF2F2`).

---

## 2. Canonical Brand Marks

### 2.1 Owl Mark (Standalone Emblem)

All clients MUST render the exact same canonical Owl Mark geometry (`viewBox="0 0 88 80"`):

```svg
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 88 80" fill="none">
  <path
    d="M27.5 2 C34 1 54 1 60.5 2 L59.5 11.2 L67.2 3.8 C78.5 8.5 85.5 20.5 85.5 39.5 C85.5 68 75.5 78.2 44 78.2 C12.5 78.2 2.5 68 2.5 39.5 C2.5 20.5 9.5 8.5 20.8 3.8 L28.5 11.2 Z"
    fill="#5068FC"
  />
  <circle cx="26.5" cy="36" r="13.4" fill="#FFFFFF" />
  <circle cx="32.2" cy="35" r="6.3" fill="#5068FC" />
  <circle cx="61.5" cy="36" r="13.4" fill="#FFFFFF" />
  <circle cx="67.2" cy="35" r="6.3" fill="#5068FC" />
  <path d="M44 48.2 L48.8 53.6 L44 61.5 L39.2 53.6 Z" fill="#FFFFFF" />
</svg>
```

- **Default brand fill**: `#5068FC` (eyes & beak `#FFFFFF`).
- **On vivid blue backgrounds** (e.g., inside a `#2345E6` button): invert fill to `#FFFFFF` with `#2345E6` eyes/beak cutouts.
- **Minimum clear size**: `16px` (extension badge / inline pill), `24px–32px` (headers), `48px–64px` (auth / lock screens).

### 2.2 `Passw[🦉]wld` Wordmark

- Text: `Passw` + `<OwlMark />` + `wld`
- Weight: Bold / ExtraBold (`700`–`800`), tight tracking (`-0.03em`), color `#1A1B24` (light mode) / `#F4F7FF` (dark mode).
- The Owl Mark replaces the `o` at roughly `0.86em` width × `0.78em` height, optically aligned to the x-height baseline (`margin-bottom: -0.05em`, horizontal gap `0.04em`).

---

## 3. Color Tokens

### 3.1 Light Theme (Canonical Default — Web, Extension, Android Light)

| Token | Hex | Usage |
| :--- | :--- | :--- |
| `bg.canvas` | `#FFFFFF` | Cards, inputs, modals, primary header, popup main body |
| `bg.page` | `#F7FBFF` | App shell background (Web Vault page backdrop, Android screen background) |
| `bg.ice` | `#F2FAFE` | Ice-blue feature containers, sidebar tint, Watchtower score card, autofill header/footer |
| `bg.sky` | `#EAF6FD` | Subtle hover surfaces, secondary chips, inactive pill backgrounds |
| `brand.owl` | `#5068FC` | Owl logo mark, focus rings, icon accents, TOTP countdown ring |
| `brand.primary` | `#2345E6` | Primary CTA pill buttons, active navigation state, links |
| `brand.primaryHover` | `#1C38C4` | Hover state for primary CTA buttons |
| `brand.primaryActive` | `#172FA6` | Pressed state for primary CTA buttons |
| `brand.soft` | `#EEF2FF` | Soft brand pill fills (e.g., inline `[🦉 Autofill]` badge, active sidebar tint, selected row) |
| `brand.glow` | `#6F8BFF` | Subtle decorative gradient / secondary accents |
| `text.ink` | `#1A1B24` | Wordmark, headings, item titles |
| `text.body` | `#202124` | Primary body copy, input values |
| `text.muted` | `#5B6478` | Secondary metadata, subtitles, section labels |
| `text.subtle` | `#8A94A6` | Placeholders, timestamps, keyboard hints |
| `border.hairline` | `#E5ECF4` | Default cool hairline borders on cards, dividers, inputs |
| `border.blue` | `#C7DCFF` | Highlighted borders (inline autofill card, active focus, ice-blue containers) |
| `status.safe` | `#16A34A` | Verified domain, strong password, Live SSE dot (bg `#ECFDF5`, border `#BBF7D0`) |
| `status.warn` | `#D97706` | Fair score, expiring card, reused/weak warning (bg `#FFFBEB`, border `#FDE68A`) |
| `status.danger` | `#DC2626` | Breached password, phishing alert, destructive button (bg `#FEF2F2`, border `#FECACA`) |

### 3.2 Dark Theme (Android System Dark Mode)

| Token | Hex | Usage |
| :--- | :--- | :--- |
| `bg.page` | `#0E1322` | Deep cool-navy canvas |
| `bg.surface` | `#151C2F` | Elevated cards, top bar, bottom sheets |
| `bg.surfaceVariant` | `#1E2842` | Chips, search bar, subtle containers |
| `brand.owl` | `#6B82FF` | Owl mark accent (or `#5068FC` for mark fill) |
| `brand.primary` | `#6F8BFF` | Primary CTA fill (`onPrimary: #0E1322`) |
| `brand.secondary` | `#34D399` | Safe / verified / TOTP accent |
| `text.ink` | `#F4F7FF` | Primary text |
| `text.muted` | `#9BA8C4` | Secondary text |
| `border.hairline` | `#263352` | Dividers & outlines |
| `status.danger` | `#F87171` | Error / destructive text (`errorContainer: #3B1820`) |

---

## 4. Typography, Radii & Elevation

- **Font Stack**:
  - Sans: `"Inter", "Hiragino Sans", "Noto Sans JP", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`
  - Mono (passwords, TOTP codes, Secret Key `PW1-...`, URLs): `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`
- **Border Radii**:
  - Primary CTA & status pills: `9999px` (`rounded-full` / `CircleShape`)
  - Modals, feature cards, main panels: `16px–20px` (`rounded-2xl` / `RoundedCornerShape(16.dp)`)
  - Inputs, list rows, secondary buttons: `12px` (`rounded-xl` / `RoundedCornerShape(12.dp)`)
  - Small tags & keyboard badges: `8px` (`rounded-lg`)
- **Elevation (Light Mode)**:
  - Card subtle shadow: `0 1px 2px rgba(26, 27, 36, 0.04), 0 6px 20px rgba(35, 69, 230, 0.04)`
  - Floating overlay (dropdown, palette, modal): `0 18px 44px rgba(26, 27, 36, 0.12), 0 4px 12px rgba(35, 69, 230, 0.08)`
  - Primary CTA shadow: `0 4px 14px rgba(35, 69, 230, 0.24)`

---

## 5. Cross-Client Component Alignment

1. **Web Vault (`apps/web`)**:
   - Crisp white header bar with `<PasswowldWordmark />` and emerald `Live SSE` pill.
   - `#F7FBFF` app canvas with pure `#FFFFFF` rounded-2xl panels (`#E5ECF4` border), active navigation pill in `#2345E6` (white text) or soft `#EEF2FF` (`#2345E6` text), primary actions as `#2345E6` rounded-full pill buttons.
   - Auth / Lock screens sit on a soft `#F2FAFE` → `#FFFFFF` airy backdrop with centered `<PasswowldWordmark />`.
2. **Browser Extension (`apps/extension`)**:
   - Toolbar icon: Passwowld Owl Mark (`#5068FC`) in `16 / 32 / 48 / 128px` PNGs.
   - Popup (`380×580`): Clean Light theme matching Web Vault (`#FFFFFF` + `#F2FAFE` ice-blue cards, `<PasswowldWordmark />`, `#2345E6` pill CTAs, emerald sync badge).
   - Closed Shadow DOM Overlays:
     - **Inline Trigger**: Clean soft-blue pill `[🦉 Autofill]` (`#EEF4FF` fill, `#C7DCFF` border, `#5068FC` owl, `#2345E6` label) anchored neatly inside the right edge of login inputs.
     - **Inline Dropdown / `Ctrl+K` Palette / Passkey Prompt**: Crisp `#FFFFFF` surface, `#F2FAFE` header/footer, `#C7DCFF` border, `#1A1B24` text, `#EEF2FF` active item highlight, `#2345E6` primary pill buttons, `#16A34A` emerald verified/TOTP pills.
3. **Android (`apps/android`)**:
   - `PasswowldOwlIcon` & `PasswowldWordmark` composables + `ic_passwowld_owl.xml` vector drawable.
   - `PasswowldTheme` defaults to crisp Material 3 Light (`#F7FBFF` background, `#FFFFFF` cards, `#F2FAFE` ice-blue containers, `#2345E6` primary, `#5068FC` owl accent) and smoothly adapts to harmonious Deep Navy Dark when system dark mode is active.
   - Primary buttons use `CircleShape` (pill), cards use `RoundedCornerShape(16.dp)` with subtle `1.dp` `#E5ECF4` outline.

---

## 6. Cross-Platform Layout Architecture (Proton Pass-Inspired)

All three clients adopt a cohesive **Proton Pass-inspired structural layout** (without Email Alias UI, which is explicitly out of scope per `AGENTS.md` §1.5), styled exclusively with Passwowld Clean Light tokens and Owl branding:

### 6.1 Web Vault (`apps/web`) — Full-Viewport Master-Detail App Shell
- **Viewport Frame**: Edge-to-edge `h-screen overflow-hidden flex` desktop workspace (responsive collapse on mobile) — no floating outer boxed container.
- **Left Navigation Sidebar (`248px` fixed, full viewport height, `#F2FAFE` ice-blue surface, right border `#E5ECF4`)**:
  - Top brand bar: `<PasswowldWordmark />` + compact `Live SSE` emerald indicator.
  - `VAULTS` section with inline `+` vault-create icon button, `All items` (with total count), individual vaults (colored icon pill + name + count + hover share/rename/delete actions), and `Trash`.
  - `TOOLS` / `SECURITY` section: `Watchtower`, `Password generator`, `Import / Export`.
  - Pinned bottom account footer: user avatar initial + email, `Settings`, `Lock`, and `Sign out`.
- **Right Workspace Column (`flex-1 flex flex-col min-w-0`)**:
  - **Top Action Header (`56px` height, `#FFFFFF`, bottom border `#E5ECF4`)**:
    - Prominent pill Global Search bar (`Search in <current vault>… ⌘K`) occupying the main horizontal span.
    - Primary `#2345E6` rounded-full **`+ Create item ▾`** button with dropdown for item kinds (`Login`, `Secure note`, `Card`, `Identity`, `SSH key`, `API credential`).
  - **Pinned / Favorites Strip** (rendered below header when favorite items exist): compact horizontal scrollable pill buttons (item icon + title) for one-click jump to starred items.
  - **Split Master-Detail Body (`flex-1 flex min-h-0`)**:
    - **Middle Item List Pane (`340px`, `#FFFFFF`, right border `#E5ECF4`, scrollable)**: compact top toolbar showing item type filter chips/selector + sort/count, followed by dense icon-led item rows (36px rounded-xl category/initial icon badge, title, subtitle, subtle `2FA` / `★` indicators, `#EEF2FF` selected highlight).
    - **Right Item Detail Panel (`flex-1`, `#F7FBFF` / `#FFFFFF`, scrollable)**:
      - Sticky header with 44px rounded-xl item icon, large title, vault pill badge, star toggle, `Edit` pill CTA, `History`, and `Trash`.
      - **Grouped Field Cards**: related fields grouped inside crisp white `rounded-2xl` cards (`1px solid #E5ECF4`) separated by internal `#E5ECF4` hairline dividers (Credentials card: Username / Email / Password + strength bar / Ice-blue TOTP block; Websites & Passkeys card; Custom Fields card; Notes card; Encrypted Attachments card).

### 6.2 Browser Extension Popup (`apps/extension`) — Unified Search Header + Drawer + Suggestions/All List
- **Compact `380px × 580px` Viewport** (`#F7FBFF` / `#FFFFFF`, flex column):
  - **Unified Top Header**:
    - Left: Menu button (`☰`, toggles slide-over Vault & Account Drawer with `Passw[🦉]wld` header, vault filter list, Sync, Change PIN, Lock, Sign out).
    - Center: Always-accessible pill Search bar (`Search in Passwowld…`) — no separate Search tab needed.
    - Right: Vivid `#2345E6` circular quick-action button (Generator / quick tools).
  - **Compact Type Filter Strip**: horizontal pill chips (`All`, `Login`, `Card`, `Note`, `SSH`, `API`) + subtle sync status pill (`Synced`).
  - **Main Scrollable Body**:
    - **Section 1 — Suggestions for `<current-host>`** (when matches exist for active tab): prominent ice-blue/white grouped card with icon-led rows and quick `Fill` / `User` / `Pass` / `2FA` pill buttons.
    - **Section 2 — All Items**: scrollable list of remaining vault items with 34px rounded-xl icon badges; clicking any row opens an in-popup **Item Detail View** (back arrow + grouped credential card + one-tap copy + live TOTP).
  - **Slim Bottom Utility Bar**: `Vault` / `Generator` switcher + sync cursor (`seq … • N items`) + `Lock`.

### 6.3 Android App (`apps/android`) — Modal Vault Drawer + Collapsible Search Top Bar + 3-Tab Bottom Bar
- **`ModalNavigationDrawer`** (Proton Pass Vault Drawer):
  - Header with `<PasswowldWordmark />` and account email/sync pill.
  - `All items` (count), individual vaults with colored icon badges and counts, `Lock vault`, and `Settings`.
- **`Scaffold` with 3-Tab `NavigationBar` (Bottom Bar)**:
  - `Vault` (Home list), `Generator` (inline/sheet password & passphrase generator), `Profile` (Settings, Sync status, Biometric Quick Unlock, Lock/Sign out).
- **Home (`VaultListScreen.kt`)**:
  - **Search Top Bar**: leading Vault Drawer icon button (Owl/Vault badge), central pill search input (`Search in All items…`), trailing Sync icon button.
  - **Horizontal `ItemTypeFilterList`**: scrollable pill chips with per-type counts (`All`, `Logins`, `Notes`, `Cards`, `Identities`, `SSH`, `API`).
  - **Pinned Carousel (`PinCarousel`)**: compact horizontal row of starred items when favorites exist.
  - **Icon-Led Item Rows**: 40dp rounded-xl category/monogram icon badge, bold title, muted subtitle, trailing `2FA` / `Passkey` pills.
  - **Circular Primary FAB** (`#2345E6`, white icon) for quick Generator/action access.
- **Detail (`ItemDetailScreen.kt`)**:
  - Top bar with back arrow, title, favorite star, and vault badge.
  - **Grouped Rounded-2xl Field Cards** with subtle `HorizontalDivider` between Username / Email / Password / Ice-blue TOTP card / Passkeys / Websites / Notes.

---

## 7. Anti-Slop, Typography & Visual Restraint Rules (MANDATORY)

To keep Passwowld genuinely calm, low-cognitive-load, and free of "AI Slop", EVERY client MUST follow these strict craft rules:

1. **Real Bundled Typography (Zero OS-Fallback Soup)**:
   - `apps/web` and `apps/extension` MUST import `@fontsource-variable/inter` (`"Inter Variable"`) and `@fontsource-variable/jetbrains-mono` (`"JetBrains Mono Variable"`) locally so typography renders crisply on Linux, macOS, and Windows with zero external CDN requests.
   - Enable `font-feature-settings: "cv02", "cv03", "cv04", "cv11"` on Inter and `font-variant-numeric: tabular-nums` on counts, TOTP codes, and timers.
   - Weight restraint: Body `400`, Nav/List titles/Buttons `500`, Headings/Wordmark `600`–`700`. Never apply `font-bold` to secondary buttons, labels, or small chips.
   - Android (`apps/android`) MUST define an explicit, refined Material 3 `Typography` object in `Theme.kt` with restrained weights (`Normal`, `Medium`, `SemiBold`) and optical letter-spacing.
2. **Zero Pill Spam & Zero Boxes-Inside-Boxes**:
   - **Never wrap plain counts, section headers, or secondary actions in bordered pills.**
     - Sidebar counts: plain muted text (`5`, `2`), never pills.
     - Section headings (`SUGGESTIONS FOR GITHUB.COM`, `VAULTS`): plain muted `11px` uppercase text, never bordered blue pills.
     - Secondary actions (`Copy`, `Reveal`, `History`, `Star`, `Trash`, `Lock`, `Settings`): borderless ghost text/icon buttons (`hover:bg-[#F3F6FA]`), never bordered pill stacks.
   - **Never nest bordered boxes inside bordered cards** (e.g., no bordered TOTP box or Passkey box inside a field card). Prefer clean pure-white surfaces (`#FFFFFF`) with single `1px solid #EAEEF4` hairline dividers and generous whitespace.
   - **Maximum ONE flat solid `#2345E6` primary CTA per view** — **zero glowing colored drop shadows** (`no shadow-[0_4px_14px_rgba(35,69,230,0.24)]`).
3. **Calm 3-Level Surface Hierarchy (Structured Depth, Zero Slop)**:
   - **Level 0 — Backdrop Canvas (`#F6F8FB`)**: Used for the Left Sidebar, Web Detail Panel backdrop, Extension Popup body backdrop, and Android screen background so grouped white cards stand out immediately at a glance.
   - **Level 1 — Elevated Section Cards (`#FFFFFF`, `rounded-xl` / `14px`, `1px solid #E6EBF2`, whisper-soft elevation `0 1px 2px rgba(15, 23, 42, 0.04)`)**: Logical groups (Credentials, Websites & Passkeys, Custom Fields, Notes, Attachments, Suggested vs All Items) live in separate crisp white cards with `1px solid #EFF3F8` internal dividers and clear `11px` uppercase section kickers (`#64748B`) right above each card.
   - **Level 2 — Focused TOTP / Suggested Highlight (`#F4F8FF` with `1px solid #D8E4FF`)**: Live TOTP codes and current-site Suggestions get their own dedicated subtle ice-blue card surface (never nested inside another bordered card!).
   - Active list selection uses a clean `#F0F4FF` wash with subtle `1px solid #D9E4FF` border and `#2345E6` text.
   - Item icons remain cohesive neutral-slate squircles (`#F3F5F8` / `#4B5565`, active `#EEF2FF` / `#2345E6`) — **no rainbow pastel badge clutter**.
4. **Zero Technical Noise in Primary Views**:
   - Do NOT display `seq 51`, `rev 4`, `Live SSE`, `SHA1`, `base_domain`, or raw ISO timestamps in primary headers or item list rows. Keep sync status as a quiet tiny `6px` dot (with hover tooltip) and show technical metadata only in Settings / Revision History.
   - Web Vault: Remove redundant horizontal `PINNED` strips and overflowing horizontal 7-pill filter bars; use one compact type dropdown (`All types ▾`) + plain sort toggle.
   - Extension Popup: Remove overflowing filter-chip strips and 4-button action stacks (`⚡ Fill` / `User` / `Pass` / `2FA`) under every row; show clean single-line rows with ONE quiet `Fill` trigger on hover/right (click row for clean Detail view), and a minimal borderless bottom nav (`Vault` / `Generator` + quiet `Lock` icon).
5. **Tactile Restraint**:
   - Pressable buttons use `transition: transform 150ms cubic-bezier(0.23, 1, 0.32, 1), background-color 150ms ease, color 150ms ease` and `:active { transform: scale(0.97); }` (never `transition: all`). Zero animation on keyboard-triggered actions (`⌘K`, arrow keys).


