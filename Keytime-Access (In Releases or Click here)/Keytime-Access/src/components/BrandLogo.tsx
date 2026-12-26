import type { LogoMarkId } from '../types';

interface BrandLogoProps {
  mark: LogoMarkId;
  logoDataUrl?: string | null;
  accentColor: string;
  size?: number;
  inverted?: boolean;
  alt?: string;
}

export function BrandLogo({
  mark,
  logoDataUrl,
  accentColor,
  size = 36,
  inverted = false,
  alt = 'Brand logo',
}: BrandLogoProps) {
  if (logoDataUrl) {
    return (
      <div
        className="shrink-0 overflow-hidden rounded-lg flex items-center justify-center bg-white/95 border border-slate-200/70"
        style={{ width: size, height: size }}
      >
        <img
          src={logoDataUrl}
          alt={alt}
          referrerPolicy="no-referrer"
          className="w-full h-full object-contain p-1"
        />
      </div>
    );
  }

  const fg = inverted ? '#FFFFFF' : '#FFFFFF';
  const bg = inverted ? 'rgba(255,255,255,0.14)' : accentColor;
  const border = inverted ? 'rgba(255,255,255,0.28)' : 'transparent';

  return (
    <div
      className="shrink-0 rounded-lg flex items-center justify-center"
      style={{
        width: size,
        height: size,
        backgroundColor: bg,
        border: `1px solid ${border}`,
      }}
    >
      <svg
        width={Math.round(size * 0.58)}
        height={Math.round(size * 0.58)}
        viewBox="0 0 24 24"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
      >
        {mark === 'lattice' && (
          <>
            <rect x="3" y="3" width="8" height="8" rx="1.8" stroke={fg} strokeWidth="2" />
            <rect x="13" y="3" width="8" height="8" rx="1.8" fill={fg} fillOpacity="0.92" />
            <rect x="3" y="13" width="8" height="8" rx="1.8" fill={fg} fillOpacity="0.92" />
            <rect x="13" y="13" width="8" height="8" rx="1.8" stroke={fg} strokeWidth="2" />
          </>
        )}
        {mark === 'shield' && (
          <>
            <path
              d="M12 2.8L4.5 6v5.8c0 4.6 3.2 8.8 7.5 9.9 4.3-1.1 7.5-5.3 7.5-9.9V6L12 2.8z"
              stroke={fg}
              strokeWidth="2"
              strokeLinejoin="round"
            />
            <path d="M9 12.2l2 2 4.2-4.4" stroke={fg} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
          </>
        )}
        {mark === 'cube' && (
          <>
            <path
              d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z"
              stroke={fg}
              strokeWidth="2"
              strokeLinejoin="round"
            />
            <path d="M12 12l8-4.5M12 12v9M12 12L4 7.5" stroke={fg} strokeWidth="1.8" strokeLinejoin="round" />
          </>
        )}
        {mark === 'layers' && (
          <>
            <path d="M12 4L3.5 8.5 12 13l8.5-4.5L12 4z" fill={fg} fillOpacity="0.9" />
            <path d="M3.5 12.5L12 17l8.5-4.5" stroke={fg} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            <path d="M3.5 16.5L12 21l8.5-4.5" stroke={fg} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
          </>
        )}
        {mark === 'terminal' && (
          <>
            <rect x="3" y="4.5" width="18" height="15" rx="2.5" stroke={fg} strokeWidth="2" />
            <path d="M7.5 9.5l3 2.5-3 2.5M12.5 14.5h4" stroke={fg} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
          </>
        )}
        {mark === 'globe' && (
          <>
            <circle cx="12" cy="12" r="8.5" stroke={fg} strokeWidth="2" />
            <ellipse cx="12" cy="12" rx="3.8" ry="8.5" stroke={fg} strokeWidth="1.8" />
            <path d="M4 9.5h16M4 14.5h16" stroke={fg} strokeWidth="1.6" strokeLinecap="round" />
          </>
        )}
      </svg>
    </div>
  );
}
