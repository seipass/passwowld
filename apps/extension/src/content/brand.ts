/**
 * Canonical Passwowld brand mark & design tokens for Closed Shadow DOM overlays.
 *
 * Source of truth: SPEC/DESIGN_SYSTEM.md
 * SECURITY: Uses ONLY `document.createElementNS` (zero `innerHTML`).
 */

const SVG_NS = "http://www.w3.org/2000/svg";

export const OWL_BODY_PATH =
  "M27.5 2 C34 1 54 1 60.5 2 L59.5 11.2 L67.2 3.8 C78.5 8.5 85.5 20.5 85.5 39.5 C85.5 68 75.5 78.2 44 78.2 C12.5 78.2 2.5 68 2.5 39.5 C2.5 20.5 9.5 8.5 20.8 3.8 L28.5 11.2 Z";
export const OWL_BEAK_PATH = "M44 48.2 L48.8 53.6 L44 61.5 L39.2 53.6 Z";

export const DESIGN_FONT_SANS =
  '"Inter", "Hiragino Sans", "Noto Sans JP", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';

export const DESIGN_FONT_MONO =
  '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

export interface OwlSvgOptions {
  /** Height in CSS pixels (width scales by canonical 88:80 aspect ratio). */
  size?: number;
  /** Primary owl silhouette color. Default: `#5068FC` (brand.owl). */
  fill?: string;
  /** Eye sclera & beak cutout color. Default: `#FFFFFF`. */
  cutout?: string;
}

export function createOwlSvgElement(options: OwlSvgOptions = {}): SVGSVGElement {
  const height = options.size ?? 16;
  const width = Math.round((height * 88) / 80 * 10) / 10;
  const fill = options.fill ?? "#5068FC";
  const cutout = options.cutout ?? "#FFFFFF";

  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 88 80");
  svg.setAttribute("width", String(width));
  svg.setAttribute("height", String(height));
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");
  svg.style.display = "block";
  svg.style.flexShrink = "0";

  const body = document.createElementNS(SVG_NS, "path");
  body.setAttribute("d", OWL_BODY_PATH);
  body.setAttribute("fill", fill);
  svg.append(body);

  const circles: Array<[string, string, string, string]> = [
    ["26.5", "36", "13.4", cutout],
    ["32.2", "35", "6.3", fill],
    ["61.5", "36", "13.4", cutout],
    ["67.2", "35", "6.3", fill],
  ];
  for (const [cx, cy, r, color] of circles) {
    const circle = document.createElementNS(SVG_NS, "circle");
    circle.setAttribute("cx", cx);
    circle.setAttribute("cy", cy);
    circle.setAttribute("r", r);
    circle.setAttribute("fill", color);
    svg.append(circle);
  }

  const beak = document.createElementNS(SVG_NS, "path");
  beak.setAttribute("d", OWL_BEAK_PATH);
  beak.setAttribute("fill", cutout);
  svg.append(beak);

  return svg;
}

const BADGE_PALETTES: ReadonlyArray<{ bg: string; fg: string; border: string }> = [
  { bg: "#EEF2FF", fg: "#2345E6", border: "#C7DCFF" },
  { bg: "#EAF6FD", fg: "#0369A1", border: "#BAE6FD" },
  { bg: "#ECFDF5", fg: "#15803D", border: "#BBF7D0" },
  { bg: "#F5F3FF", fg: "#6D28D9", border: "#DDD6FE" },
  { bg: "#FFFBEB", fg: "#B45309", border: "#FDE68A" },
  { bg: "#FDF2F8", fg: "#BE185D", border: "#FBCFE8" },
];

export function getBadgeColors(seed: string): {
  bg: string;
  fg: string;
  border: string;
} {
  let hash = 0;
  for (let i = 0; i < seed.length; i += 1) {
    hash = (hash * 31 + seed.charCodeAt(i)) | 0;
  }
  const idx = Math.abs(hash) % BADGE_PALETTES.length;
  return BADGE_PALETTES[idx]!;
}

export function getBadgeInitial(title: string): string {
  const trimmed = title.trim();
  if (!trimmed) return "P";
  return trimmed.slice(0, 1).toUpperCase();
}
