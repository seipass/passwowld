/**
 * Canonical Passwowld Brand Marks (`SPEC/DESIGN_SYSTEM.md`).
 * Exact SVG geometry: viewBox="0 0 88 80".
 */

export function PasswowldOwlIcon({
  size = 28,
  inverted = false,
  className = "",
  label,
}: {
  size?: number;
  inverted?: boolean;
  className?: string;
  label?: string;
}) {
  const fill = inverted ? "#FFFFFF" : "#5068FC";
  const cutout = inverted ? "#2345E6" : "#FFFFFF";
  const width = Math.round(size * 1.1);

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 88 80"
      width={width}
      height={size}
      fill="none"
      className={`shrink-0 ${className}`.trim()}
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      <path
        d="M27.5 2 C34 1 54 1 60.5 2 L59.5 11.2 L67.2 3.8 C78.5 8.5 85.5 20.5 85.5 39.5 C85.5 68 75.5 78.2 44 78.2 C12.5 78.2 2.5 68 2.5 39.5 C2.5 20.5 9.5 8.5 20.8 3.8 L28.5 11.2 Z"
        fill={fill}
      />
      <circle cx="26.5" cy="36" r="13.4" fill={cutout} />
      <circle cx="32.2" cy="35" r="6.3" fill={fill} />
      <circle cx="61.5" cy="36" r="13.4" fill={cutout} />
      <circle cx="67.2" cy="35" r="6.3" fill={fill} />
      <path d="M44 48.2 L48.8 53.6 L44 61.5 L39.2 53.6 Z" fill={cutout} />
    </svg>
  );
}

/**
 * Canonical `Passw[🦉]wld` wordmark replacing the `o` with the Owl Mark.
 * Exposes `"Passwowld"` cleanly to assistive tech and test selectors.
 */
export function PasswowldWordmark({
  className = "",
  inverted = false,
}: {
  className?: string;
  inverted?: boolean;
}) {
  const fill = inverted ? "#FFFFFF" : "#5068FC";
  const cutout = inverted ? "#2345E6" : "#FFFFFF";

  return (
    <span
      className={`inline-flex items-baseline font-extrabold leading-none tracking-[-0.03em] ${
        inverted ? "text-white" : "text-ink"
      } ${className}`.trim()}
    >
      <span className="sr-only">Passwowld</span>
      <span aria-hidden="true" className="inline-flex items-baseline">
        <span>Passw</span>
        <svg
          xmlns="http://www.w3.org/2000/svg"
          viewBox="0 0 88 80"
          fill="none"
          aria-hidden="true"
          className="inline-block shrink-0"
          style={{
            width: "0.86em",
            height: "0.78em",
            marginBottom: "-0.05em",
            marginLeft: "0.04em",
            marginRight: "0.04em",
            verticalAlign: "baseline",
          }}
        >
          <path
            d="M27.5 2 C34 1 54 1 60.5 2 L59.5 11.2 L67.2 3.8 C78.5 8.5 85.5 20.5 85.5 39.5 C85.5 68 75.5 78.2 44 78.2 C12.5 78.2 2.5 68 2.5 39.5 C2.5 20.5 9.5 8.5 20.8 3.8 L28.5 11.2 Z"
            fill={fill}
          />
          <circle cx="26.5" cy="36" r="13.4" fill={cutout} />
          <circle cx="32.2" cy="35" r="6.3" fill={fill} />
          <circle cx="61.5" cy="36" r="13.4" fill={cutout} />
          <circle cx="67.2" cy="35" r="6.3" fill={fill} />
          <path d="M44 48.2 L48.8 53.6 L44 61.5 L39.2 53.6 Z" fill={cutout} />
        </svg>
        <span>wld</span>
      </span>
    </span>
  );
}
