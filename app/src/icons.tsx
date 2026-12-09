// Line icons from the Trishool app set (trishool-design-system/project/assets/icons/app-icons.svg):
// 24 x 24, 1.5 px stroke, square ends, currentColor. A few new ones (agents, receipt, box, eye, rotate,
// external, check, cross, minus, download, trash) are drawn in the same style.
import type { JSX } from "preact";

type P = { size?: number; class?: string };

function I({ size = 16, class: c, children }: P & { children: JSX.Element | JSX.Element[] }) {
  return (
    <svg
      class={c}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.5"
      stroke-linecap="square"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

export const Overview = (p: P) => (
  <I {...p}>
    <rect x="4" y="4" width="6.5" height="6.5" />
    <rect x="13.5" y="4" width="6.5" height="6.5" />
    <rect x="4" y="13.5" width="6.5" height="6.5" />
    <rect x="13.5" y="13.5" width="6.5" height="6.5" />
  </I>
);
export const Agents = (p: P) => (
  <I {...p}>
    <path d="M8.5 7.5L4 12l4.5 4.5M15.5 7.5L20 12l-4.5 4.5M13.5 5l-3 14" />
  </I>
);
export const Usage = (p: P) => (
  <I {...p}>
    <path d="M3.75 20.25h16.5" />
    <path d="M6.5 16.5v-4M11 16.5V7M15.5 16.5v-6.5M20 16.5V4.5" />
  </I>
);
export const Boxes = (p: P) => (
  <I {...p}>
    <path d="M12 3.5l7 2.75v5.5c0 4.2-2.9 7.4-7 8.75-4.1-1.35-7-4.55-7-8.75v-5.5z" />
    <path d="M9.25 12.25l2 2 3.5-3.75" />
  </I>
);
export const Settings = (p: P) => (
  <I {...p}>
    <path d="M4 7h9M17 7h3M4 17h3M11 17h9" />
    <rect x="13" y="5" width="4" height="4" />
    <rect x="7" y="15" width="4" height="4" />
  </I>
);
export const Copy = (p: P) => (
  <I {...p}>
    <rect x="8" y="8" width="12" height="12" rx="1.5" />
    <path d="M16 8V5.5A1.5 1.5 0 0 0 14.5 4h-9A1.5 1.5 0 0 0 4 5.5v9A1.5 1.5 0 0 0 5.5 16H8" />
  </I>
);
export const Eye = (p: P) => (
  <I {...p}>
    <path d="M2.75 12S6 5.75 12 5.75 21.25 12 21.25 12 18 18.25 12 18.25 2.75 12 2.75 12z" />
    <circle cx="12" cy="12" r="3" />
  </I>
);
export const EyeOff = (p: P) => (
  <I {...p}>
    <path d="M2.75 12S6 5.75 12 5.75 21.25 12 21.25 12 18 18.25 12 18.25 2.75 12 2.75 12z" />
    <path d="M4 20L20 4" />
  </I>
);
export const Rotate = (p: P) => (
  <I {...p}>
    <path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3" />
    <path d="M19.5 4v4.5H15" />
  </I>
);
export const Key = (p: P) => (
  <I {...p}>
    <circle cx="8" cy="12" r="3.75" />
    <path d="M11.75 12H20.5M17.5 12v3.5M20.5 12v2.5" />
  </I>
);
export const External = (p: P) => (
  <I {...p}>
    <path d="M13.5 4.5h6v6M19.5 4.5l-8 8" />
    <path d="M17 14v5.5H4.5V7H10" />
  </I>
);
export const Check = (p: P) => (
  <I {...p}>
    <path d="M5 12.5l4.5 4.5L19 7.5" />
  </I>
);
export const Cross = (p: P) => (
  <I {...p}>
    <path d="M6 6l12 12M18 6L6 18" />
  </I>
);
export const Minus = (p: P) => (
  <I {...p}>
    <path d="M6 12h12" />
  </I>
);
export const Download = (p: P) => (
  <I {...p}>
    <path d="M12 4v11M7.5 10.5L12 15l4.5-4.5M4.5 19.5h15" />
  </I>
);
export const Trash = (p: P) => (
  <I {...p}>
    <path d="M4.5 6.5h15M9.5 6.5V4h5v2.5M6.5 6.5l1 13.5h9l1-13.5" />
  </I>
);
export const Logs = (p: P) => (
  <I {...p}>
    <path d="M8.5 6h11.75M8.5 12h11.75M8.5 18h11.75" />
    <path d="M4 6h.75M4 12h.75M4 18h.75" />
  </I>
);
export const Alert = (p: P) => (
  <I {...p}>
    <path d="M12 4l9 16H3z" />
    <path d="M12 10v4.5M12 17v.5" />
  </I>
);
export const Lock = (p: P) => (
  <I {...p}>
    <rect x="5" y="11" width="14" height="9" rx="1.5" />
    <path d="M8 11V8a4 4 0 0 1 8 0v3" />
  </I>
);

/** The Weave's solid cut (assets/logo/trishool-mark-small-*.svg): the drawn Psi, never the typed glyph. */
export function Mark({ size = 22, class: c }: P) {
  return (
    <svg
      class={c}
      width={size}
      height={(size * 304) / 340}
      viewBox="130 148 340 304"
      aria-hidden="true"
    >
      <path
        d="M130 180 H148 C174 180 182.3 195.2 185.6 225 L194 301 C198.4 340.8 224 370 260 370 H340 C376 370 401.6 340.8 406 301 L414.4 225 C417.7 195.2 426 180 452 180 H470M300 148 V452"
        fill="none"
        stroke="currentColor"
        stroke-width="30"
      />
      <path
        d="M285 190C285 172 284.2 161 281.4 148H318.6C315.8 161 315 172 315 190ZM285 410C285 428 284.2 439 281.4 452H318.6C315.8 439 315 428 315 410Z"
        fill="currentColor"
      />
    </svg>
  );
}

export const ShieldCheck = (p: P) => (
  <I {...p}>
    <path d="M12 3.5l7 2.6v5.4c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6.1z" />
    <path d="M8.8 12.2l2.2 2.2 4.2-4.4" />
  </I>
);
export const ShieldOff = (p: P) => (
  <I {...p}>
    <path d="M12 3.5l7 2.6v5.4c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6.1z" />
    <path d="M9.5 9.5l5 5M14.5 9.5l-5 5" />
  </I>
);
export const Spinner = (p: P) => (
  <I {...p}>
    <path d="M12 4a8 8 0 1 1-8 8" />
  </I>
);
export const Info = (p: P) => (
  <I {...p}>
    <circle cx="12" cy="12" r="8.5" />
    <path d="M12 11v5.5M12 7.5v1" />
  </I>
);
export const Help = (p: P) => (
  <I {...p}>
    <circle cx="12" cy="12" r="8.5" />
    <path d="M9.6 9.6a2.4 2.4 0 1 1 3.4 2.2c-.7.3-1 .8-1 1.5v.4M12 16.5v1" />
  </I>
);
export const Chevron = (p: P) => (
  <I {...p}>
    <path d="M7 10l5 5 5-5" />
  </I>
);
export const Plus = (p: P) => (
  <I {...p}>
    <path d="M12 5v14M5 12h14" />
  </I>
);
export const Wifi = (p: P) => (
  <I {...p}>
    <path d="M4 9.5a12 12 0 0 1 16 0M7 13a7.5 7.5 0 0 1 10 0M10 16.5a3 3 0 0 1 4 0M12 19.5v.5" />
  </I>
);
