// Mac-feel line icons for the proxy window: 24 x 24, 1.7 px rounded strokes and joins, soft corners,
// in the manner of SF Symbols (drawn here, not copied: SF Symbols may only be used on Apple platforms,
// and this app also ships on Windows and Linux). currentColor throughout.
import type { JSX } from "preact";

type P = { size?: number; class?: string };

function S({ size = 18, class: c, children }: P & { children: JSX.Element | JSX.Element[] }) {
  return (
    <svg class={c} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"
      stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      {children}
    </svg>
  );
}

export const Grid = (p: P) => (
  <S {...p}>
    <rect x="3.5" y="3.5" width="7" height="7" rx="2" />
    <rect x="13.5" y="3.5" width="7" height="7" rx="2" />
    <rect x="3.5" y="13.5" width="7" height="7" rx="2" />
    <rect x="13.5" y="13.5" width="7" height="7" rx="2" />
  </S>
);
export const Terminal = (p: P) => (
  <S {...p}>
    <rect x="2.75" y="4" width="18.5" height="16" rx="3.5" />
    <path d="M7 9.5l3 2.5-3 2.5M12.5 15h4.5" />
  </S>
);
export const Chart = (p: P) => (
  <S {...p}>
    <rect x="4" y="12" width="3.6" height="8" rx="1.2" />
    <rect x="10.2" y="7" width="3.6" height="13" rx="1.2" />
    <rect x="16.4" y="3.5" width="3.6" height="16.5" rx="1.2" />
  </S>
);
export const Gear = (p: P) => (
  <S {...p}>
    <path d="M10.3 3.2h3.4l.5 2.4 1.6.9 2.3-.8 1.7 2.9-1.8 1.6v1.6l1.8 1.6-1.7 2.9-2.3-.8-1.6.9-.5 2.4h-3.4l-.5-2.4-1.6-.9-2.3.8-1.7-2.9 1.8-1.6v-1.6L4.2 8.6l1.7-2.9 2.3.8 1.6-.9z" />
    <circle cx="12" cy="12" r="2.8" />
  </S>
);
export const ShieldCheck = (p: P) => (
  <S {...p}>
    <path d="M12 3.2c2.4 1.6 4.8 2.4 7.3 2.6.2 6.6-2.2 11.2-7.3 14-5.1-2.8-7.5-7.4-7.3-14 2.5-.2 4.9-1 7.3-2.6z" />
    <path d="M8.8 12.1l2.2 2.2 4.3-4.5" />
  </S>
);
export const ShieldSlash = (p: P) => (
  <S {...p}>
    <path d="M12 3.2c2.4 1.6 4.8 2.4 7.3 2.6.2 6.6-2.2 11.2-7.3 14-5.1-2.8-7.5-7.4-7.3-14 2.5-.2 4.9-1 7.3-2.6z" />
    <path d="M4 4l16 16" />
  </S>
);
export const ShieldAlert = (p: P) => (
  <S {...p}>
    <path d="M12 3.2c2.4 1.6 4.8 2.4 7.3 2.6.2 6.6-2.2 11.2-7.3 14-5.1-2.8-7.5-7.4-7.3-14 2.5-.2 4.9-1 7.3-2.6z" />
    <path d="M12 8.3v4.4M12 15.6v.1" />
  </S>
);
export const WifiSlash = (p: P) => (
  <S {...p}>
    <path d="M2.8 9.2a13.5 13.5 0 0 1 4.5-2.7M11 5.6a13.5 13.5 0 0 1 10.2 3.6M6 12.6a8.6 8.6 0 0 1 3.3-2M14.6 10.6a8.6 8.6 0 0 1 3.4 2M9.4 16a3.8 3.8 0 0 1 5.2 0M12 19.3v.1M4 4l16 16" />
  </S>
);
export const Progress = (p: P) => (
  <S {...p}>
    <path d="M12 3.5a8.5 8.5 0 1 1-8.5 8.5" />
  </S>
);
export const Info = (p: P) => (
  <S {...p}>
    <circle cx="12" cy="12" r="8.75" />
    <path d="M12 11v5.2M12 7.8v.1" />
  </S>
);
export const Question = (p: P) => (
  <S {...p}>
    <circle cx="12" cy="12" r="8.75" />
    <path d="M9.7 9.6a2.4 2.4 0 1 1 3.3 2.2c-.6.3-1 .8-1 1.5v.3M12 16.4v.1" />
  </S>
);
export const Copy = (p: P) => (
  <S {...p}>
    <rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2.5" />
    <path d="M15.5 8.5V6.5A2.5 2.5 0 0 0 13 4H6.5A2.5 2.5 0 0 0 4 6.5V13a2.5 2.5 0 0 0 2.5 2.5h2" />
  </S>
);
export const Eye = (p: P) => (
  <S {...p}>
    <path d="M2.8 12S6 5.8 12 5.8 21.2 12 21.2 12 18 18.2 12 18.2 2.8 12 2.8 12z" />
    <circle cx="12" cy="12" r="2.9" />
  </S>
);
export const EyeSlash = (p: P) => (
  <S {...p}>
    <path d="M9.6 6.2A9.6 9.6 0 0 1 12 5.8c6 0 9.2 6.2 9.2 6.2a16 16 0 0 1-2.4 3.2M14.1 14.2A2.9 2.9 0 0 1 9.8 10M6.4 7.6A15.4 15.4 0 0 0 2.8 12S6 18.2 12 18.2c1.6 0 3-.4 4.2-1.1M4 4l16 16" />
  </S>
);
export const Sliders = (p: P) => (
  <S {...p}>
    <path d="M4 7h9M17.5 7H20M4 17h2.5M11 17h9" />
    <circle cx="15.2" cy="7" r="2.2" />
    <circle cx="8.8" cy="17" r="2.2" />
  </S>
);
export const ChevronDown = (p: P) => (
  <S {...p}>
    <path d="M7 9.8l5 5 5-5" />
  </S>
);
export const ChevronRight = (p: P) => (
  <S {...p}>
    <path d="M9.8 7l5 5-5 5" />
  </S>
);
export const ChevronLeft = (p: P) => (
  <S {...p}>
    <path d="M14.2 7l-5 5 5 5" />
  </S>
);
export const Plus = (p: P) => (
  <S {...p}>
    <path d="M12 5v14M5 12h14" />
  </S>
);
export const External = (p: P) => (
  <S {...p}>
    <path d="M13.5 4.5H19.5V10.5M19.2 4.8L11 13" />
    <path d="M17 13.5v3.5a2.5 2.5 0 0 1-2.5 2.5H7a2.5 2.5 0 0 1-2.5-2.5V9.5A2.5 2.5 0 0 1 7 7h3.5" />
  </S>
);
export const Download = (p: P) => (
  <S {...p}>
    <path d="M12 3.8v11M7.8 10.8l4.2 4.2 4.2-4.2" />
    <path d="M4.5 15.5v1.5a2.5 2.5 0 0 0 2.5 2.5h10a2.5 2.5 0 0 0 2.5-2.5v-1.5" />
  </S>
);
export const Rotate = (p: P) => (
  <S {...p}>
    <path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 4.5v4.2h-4.2" />
  </S>
);
export const CheckCircle = (p: P) => (
  <S {...p}>
    <circle cx="12" cy="12" r="8.75" />
    <path d="M8.4 12.2l2.5 2.5 4.8-5" />
  </S>
);
export const Key = (p: P) => (
  <S {...p}>
    <circle cx="8" cy="15.5" r="4" />
    <path d="M10.9 12.7l8.6-8.6M16.6 7l2.4 2.4M14.3 9.3l1.8 1.8" />
  </S>
);
export const Search = (p: P) => (
  <S {...p}>
    <circle cx="10.8" cy="10.8" r="6.3" />
    <path d="M15.4 15.4l4.6 4.6" />
  </S>
);
export const XCircle = (p: P) => (
  <S {...p}>
    <circle cx="12" cy="12" r="8.75" />
    <path d="M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6" />
  </S>
);
export const MinusCircle = (p: P) => (
  <S {...p}>
    <circle cx="12" cy="12" r="8.75" />
    <path d="M8.5 12h7" />
  </S>
);
