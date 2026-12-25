import { useRef, useState, type ChangeEvent } from 'react';
import { RotateCcw, Upload, Trash2, Check } from 'lucide-react';
import type { AuthStatus, BrandingConfig, LoginLayoutStyle, LogoMarkId } from '../types';
import { ACCENT_PRESETS } from '../lib/brandTheme';
import { BrandLogo } from './BrandLogo';
import { LoginScreen } from './LoginScreen';

interface BrandingStudioProps {
  branding: BrandingConfig;
  authStatus: AuthStatus;
  onSave: (next: BrandingConfig) => Promise<void>;
  onReset: () => Promise<BrandingConfig>;
}

const LOGO_MARKS: { id: LogoMarkId; label: string }[] = [
  { id: 'lattice', label: 'Lattice' },
  { id: 'shield', label: 'Shield' },
  { id: 'cube', label: 'Cube' },
  { id: 'layers', label: 'Layers' },
  { id: 'terminal', label: 'Terminal' },
  { id: 'globe', label: 'Globe' },
];

const LAYOUTS: { id: LoginLayoutStyle; label: string; hint: string }[] = [
  { id: 'left-split', label: 'Logo Left', hint: 'Citrix-style side panel' },
  { id: 'right-split', label: 'Logo Right', hint: 'Reversed side panel' },
  { id: 'centered', label: 'Centered', hint: 'Compact backdrop card' },
];

export function BrandingStudio({ branding, authStatus, onSave, onReset }: BrandingStudioProps) {
  const [draft, setDraft] = useState<BrandingConfig>(branding);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  function update<K extends keyof BrandingConfig>(key: K, value: BrandingConfig[K]) {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setFeedback(null);
  }

  function handleLogoUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      setFeedback({ type: 'err', text: 'Upload a PNG, JPEG, or WebP logo image.' });
      return;
    }
    if (file.size > 500 * 1024) {
      setFeedback({ type: 'err', text: 'Logo image must be smaller than 500 KB.' });
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        update('logoDataUrl', reader.result);
      }
    };
    reader.readAsDataURL(file);
    e.target.value = '';
  }

  async function handleSave() {
    setSaving(true);
    setFeedback(null);
    try {
      await onSave(draft);
      setFeedback({ type: 'ok', text: 'Branding saved and applied to login screen and client.' });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to save branding.',
      });
    } finally {
      setSaving(false);
    }
  }

  async function handleReset() {
    setSaving(true);
    setFeedback(null);
    try {
      const reset = await onReset();
      setDraft(reset);
      setFeedback({ type: 'ok', text: 'Branding reset to defaults.' });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to reset branding.',
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Custom branding layout
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Customize the login screen side panel, logo mark, colors, and portal copy.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={handleReset}
            disabled={saving}
            className="h-9 px-3.5 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset defaults</span>
          </button>
          <button
            type="button"
            onClick={handleSave}
            disabled={saving}
            className="h-9 px-4 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60 whitespace-nowrap"
            style={{ backgroundColor: draft.accentColor }}
          >
            <Check className="w-3.5 h-3.5" />
            <span>{saving ? 'Saving...' : 'Save branding'}</span>
          </button>
        </div>
      </div>

      {feedback && (
        <div
          className={`text-xs font-medium px-3.5 py-2.5 rounded-md border ${
            feedback.type === 'ok'
              ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
              : 'bg-red-50 text-red-700 border-red-200'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-[420px_1fr] gap-6 items-start">
        {/* Controls Column */}
        <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
          {/* Identity */}
          <div className="p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">Identity and logo</h2>
            <div className="grid grid-cols-1 gap-3.5">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Brand name</label>
                <input
                  type="text"
                  value={draft.brandName}
                  onChange={(e) => update('brandName', e.target.value)}
                  className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Organization</label>
                <input
                  type="text"
                  value={draft.organizationName}
                  onChange={(e) => update('organizationName', e.target.value)}
                  className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Side logo mark
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {LOGO_MARKS.map((m) => {
                    const active = !draft.logoDataUrl && draft.logoMark === m.id;
                    return (
                      <button
                        key={m.id}
                        type="button"
                        onClick={() => {
                          update('logoDataUrl', null);
                          update('logoMark', m.id);
                        }}
                        className={`flex items-center gap-2 px-2.5 py-2 rounded-md border text-xs font-medium transition-colors cursor-pointer ${
                          active
                            ? 'border-slate-900 bg-slate-50 text-slate-900'
                            : 'border-slate-200 text-slate-600 hover:bg-slate-50'
                        }`}
                      >
                        <BrandLogo
                          mark={m.id}
                          accentColor={draft.accentColor}
                          size={22}
                        />
                        <span className="truncate">{m.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex items-center gap-2 pt-1">
                <input
                  ref={fileRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  onChange={handleLogoUpload}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileRef.current?.click()}
                  className="h-9 px-3 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                >
                  <Upload className="w-3.5 h-3.5" />
                  <span>Upload custom logo</span>
                </button>
                {draft.logoDataUrl && (
                  <button
                    type="button"
                    onClick={() => update('logoDataUrl', null)}
                    className="h-9 px-3 rounded-md text-xs font-medium text-red-700 hover:bg-red-50 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Remove</span>
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Layout & Color */}
          <div className="p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">Layout and accent</h2>
            <div className="grid grid-cols-3 gap-2">
              {LAYOUTS.map((layout) => {
                const active = draft.loginLayout === layout.id;
                return (
                  <button
                    key={layout.id}
                    type="button"
                    onClick={() => update('loginLayout', layout.id)}
                    className={`p-2.5 rounded-md border text-left transition-colors cursor-pointer ${
                      active
                        ? 'border-slate-900 bg-slate-50'
                        : 'border-slate-200 hover:bg-slate-50'
                    }`}
                  >
                    <div className="text-xs font-semibold text-slate-900">{layout.label}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5 leading-tight">{layout.hint}</div>
                  </button>
                );
              })}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Accent color</label>
              <div className="flex flex-wrap items-center gap-2">
                {ACCENT_PRESETS.map((preset) => (
                  <button
                    key={preset.hex}
                    type="button"
                    title={preset.name}
                    aria-label={preset.name}
                    onClick={() => update('accentColor', preset.hex)}
                    className={`w-7 h-7 rounded-md cursor-pointer transition-transform ${
                      draft.accentColor.toUpperCase() === preset.hex.toUpperCase()
                        ? 'ring-2 ring-offset-2 ring-slate-900 scale-105'
                        : 'border border-black/10'
                    }`}
                    style={{ backgroundColor: preset.hex }}
                  />
                ))}
                <input
                  type="color"
                  aria-label="Custom accent color"
                  value={draft.accentColor}
                  onChange={(e) => update('accentColor', e.target.value.toUpperCase())}
                  className="w-8 h-7 rounded border border-slate-300 cursor-pointer p-0.5 bg-white"
                />
                <span className="text-xs font-mono text-slate-600">{draft.accentColor}</span>
              </div>
            </div>

            <div className="space-y-2 text-xs text-slate-700 pt-1">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={draft.showBackdropPhoto}
                  onChange={(e) => update('showBackdropPhoto', e.target.checked)}
                />
                <span>Show architectural backdrop image</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={draft.showDomainField}
                  onChange={(e) => update('showDomainField', e.target.checked)}
                />
                <span>Show domain field on login form</span>
              </label>
              {draft.showDomainField && (
                <div className="pl-5 pt-1">
                  <label className="block text-[11px] font-medium text-slate-600 mb-1">
                    Default login domain
                  </label>
                  <input
                    type="text"
                    value={draft.defaultDomain ?? ''}
                    onChange={(e) => update('defaultDomain', e.target.value)}
                    placeholder="Optional"
                    className="w-full h-9 px-3 text-xs font-mono border border-slate-300 rounded-md focus:outline-none"
                  />
                </div>
              )}
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={draft.showSecurityNote}
                  onChange={(e) => update('showSecurityNote', e.target.checked)}
                />
                <span>Show security notice in footer</span>
              </label>
            </div>
          </div>

          {/* Copy */}
          <div className="p-5 space-y-3.5">
            <h2 className="text-sm font-semibold text-slate-900">Login messaging</h2>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Portal tagline</label>
              <input
                type="text"
                value={draft.portalTagline}
                onChange={(e) => update('portalTagline', e.target.value)}
                className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Side headline</label>
              <input
                type="text"
                value={draft.loginHeadline}
                onChange={(e) => update('loginHeadline', e.target.value)}
                className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Side description</label>
              <textarea
                rows={2}
                value={draft.loginSubtitle}
                onChange={(e) => update('loginSubtitle', e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Security footer notice</label>
              <input
                type="text"
                value={draft.footerNotice}
                onChange={(e) => update('footerNotice', e.target.value)}
                className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md focus:outline-none"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Support label</label>
                <input
                  type="text"
                  value={draft.supportLabel}
                  onChange={(e) => update('supportLabel', e.target.value)}
                  className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Support URL</label>
                <input
                  type="url"
                  placeholder="https://..."
                  value={draft.supportUrl}
                  onChange={(e) => update('supportUrl', e.target.value)}
                  className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md focus:outline-none"
                />
              </div>
            </div>
          </div>
        </div>

        {/* Live Preview Column */}
        <div className="space-y-3 xl:sticky xl:top-20">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span className="font-medium text-slate-700">Live login preview</span>
            <span>Changes apply after saving</span>
          </div>
          <LoginScreen
            branding={draft}
            authStatus={authStatus}
            onAuthenticated={() => {}}
            previewMode
          />
        </div>
      </div>
    </div>
  );
}
