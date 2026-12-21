import React from "react";

const OWL_BODY_PATH =
  "M27.5 2 C34 1 54 1 60.5 2 L59.5 11.2 L67.2 3.8 C78.5 8.5 85.5 20.5 85.5 39.5 C85.5 68 75.5 78.2 44 78.2 C12.5 78.2 2.5 68 2.5 39.5 C2.5 20.5 9.5 8.5 20.8 3.8 L28.5 11.2 Z";
const OWL_BEAK_PATH = "M44 48.2 L48.8 53.6 L44 61.5 L39.2 53.6 Z";

export interface OwlMarkProps {
  className?: string;
  size?: number;
  inverted?: boolean;
}

export function OwlMark({
  className,
  size,
  inverted = false,
}: OwlMarkProps): React.ReactElement {
  const fill = inverted ? "#FFFFFF" : "#5068FC";
  const cutout = inverted ? "#2345E6" : "#FFFFFF";
  const style = size
    ? { width: `${(size * 88) / 80}px`, height: `${size}px` }
    : undefined;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 88 80"
      fill="none"
      aria-hidden="true"
      className={className}
      style={style}
    >
      <path d={OWL_BODY_PATH} fill={fill} />
      <circle cx="26.5" cy="36" r="13.4" fill={cutout} />
      <circle cx="32.2" cy="35" r="6.3" fill={fill} />
      <circle cx="61.5" cy="36" r="13.4" fill={cutout} />
      <circle cx="67.2" cy="35" r="6.3" fill={fill} />
      <path d={OWL_BEAK_PATH} fill={cutout} />
    </svg>
  );
}

export interface PasswowldWordmarkProps {
  className?: string;
}

export function PasswowldWordmark({
  className,
}: PasswowldWordmarkProps): React.ReactElement {
  return (
    <span
      className={className ? `wordmark ${className}` : "wordmark"}
      aria-label="Passwowld"
    >
      <span>Passw</span>
      <OwlMark className="wordmark-owl" />
      <span>wld</span>
    </span>
  );
}
