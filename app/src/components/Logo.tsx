import React from "react";

export const SeparLogo: React.FC<{ size?: number; className?: string }> = ({
  size = 32,
  className = "",
}) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 128 128"
    width={size}
    height={size}
    role="img"
    aria-label="Separ Fire Shield Logo"
    className={className}
  >
    <path
      d="M64 8 L108 24 C112.4 25.6 115 29.8 115 34.5 V62 C115 90.5 93.2 111.8 64 121 C34.8 111.8 13 90.5 13 62 V34.5 C13 29.8 15.6 25.6 20 24 L64 8 Z"
      fill="var(--primary)"
    />
    <path
      d="M64 28 C76 42 87 53.5 87 69.5 C87 83.6 76.7 94 64 94 C51.3 94 41 83.6 41 69.5 C41 58.2 47.2 49.4 54.5 41.5 C53.8 47.8 56.2 52.5 60.5 55.2 C58.6 46.2 60.2 36.6 64 28 Z"
      fill="var(--surface)"
    />
    <path
      d="M65.5 36 C74.2 47.4 81 56.8 81 69.5 C81 80.3 73.4 88 64 88 C54.6 88 47 80.3 47 69.5 C47 61.2 51.4 54.5 56.8 48.6 C56.6 54.4 59.8 58.8 64.2 60.5 C61.8 52.4 62.6 43.8 65.5 36 Z"
      fill="var(--brand-ember)"
    />
  </svg>
);
