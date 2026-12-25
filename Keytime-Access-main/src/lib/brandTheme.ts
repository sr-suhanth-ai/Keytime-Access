export const ASSETS = {
  loginSideBanner: '/src/assets/images/login_side_banner_1797919092814.jpg',
  wallpaperWin: '/src/assets/images/desktop_wallpaper_win_1797919093457.jpg',
  wallpaperLinux: '/src/assets/images/desktop_wallpaper_linux_1797919096726.jpg',
};

export const ACCENT_PRESETS = [
  { name: 'Enterprise Teal', hex: '#0D7377' },
  { name: 'Deep Navy', hex: '#1E3A5F' },
  { name: 'Slate Cobalt', hex: '#2563EB' },
  { name: 'Forest', hex: '#166534' },
  { name: 'Graphite', hex: '#334155' },
  { name: 'Burgundy', hex: '#881337' },
];

export function hexToRgb(hex: string): { r: number; g: number; b: number } {
  const clean = /^#[0-9a-fA-F]{6}$/.test(hex) ? hex.slice(1) : '0D7377';
  return {
    r: parseInt(clean.slice(0, 2), 16),
    g: parseInt(clean.slice(2, 4), 16),
    b: parseInt(clean.slice(4, 6), 16),
  };
}

export function darkenHex(hex: string, amount = 0.16): string {
  const { r, g, b } = hexToRgb(hex);
  const f = 1 - amount;
  const toHex = (n: number) => Math.max(0, Math.min(255, Math.round(n * f))).toString(16).padStart(2, '0');
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

export function getSoftAccent(hex: string, alpha = 0.1): string {
  const { r, g, b } = hexToRgb(hex);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

export function applyBrandCssVars(accentHex: string): void {
  const root = document.documentElement;
  root.style.setProperty('--brand-accent', accentHex);
  root.style.setProperty('--brand-accent-hover', darkenHex(accentHex, 0.16));
  root.style.setProperty('--brand-accent-soft', getSoftAccent(accentHex, 0.1));
}

export function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'Never';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return 'Unknown';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatDuration(startedIso: string): string {
  const ts = Date.parse(startedIso);
  if (Number.isNaN(ts)) return '00:00';
  const totalSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  return hrs > 0 ? `${pad(hrs)}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}
