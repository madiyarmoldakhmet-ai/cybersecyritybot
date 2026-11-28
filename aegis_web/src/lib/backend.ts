/**
 * Unified 3-mode backend transport & verified-repo storage for Commit Guardian.
 *
 * Supports all 3 deployment modes directly from the UI:
 *  1. `local`  — Local Mac / Air-Gapped Ollama (`http://127.0.0.1:8000` or same-origin localhost)
 *  2. `server` — Custom Self-Hosted Docker / VPS server (`https://aegis.company.kz`)
 *  3. `cloud`  — Zero-Retention Cloud Sandbox (`https://commit-guardian.onrender.com` / same-origin)
 */

export type DeploymentMode = 'local' | 'server' | 'cloud';

export interface DeploymentProfile {
  mode: DeploymentMode;
  localUrl: string;
  serverUrl: string;
}

export interface StoredVerifiedProof {
  target: string;
  proofToken: string;
  method: string;
  actor: string;
  role: string;
  canCreatePr: boolean;
  message: string;
  savedAt: number;
}

const PROFILE_KEY = 'cg_deploy_profile_v1';
const PROOFS_KEY = 'cg_verified_proofs_v1';
const DEFAULT_CLOUD_URL = 'https://commit-guardian.onrender.com';
const DEFAULT_LOCAL_URL = 'http://127.0.0.1:8000';
const PROOF_STORAGE_TTL_MS = 24 * 60 * 60 * 1000;

export function isBrowserOnLocalhost(): boolean {
  if (typeof window === 'undefined') return false;
  const host = window.location.hostname.toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

export function normalizeBaseUrl(raw: string): string {
  const clean = (raw || '').trim().replace(/\/+$/, '');
  if (!clean) return '';
  if (/^https?:\/\//i.test(clean)) return clean;
  if (clean.startsWith('localhost') || clean.startsWith('127.0.0.1') || /^192\.168\.|^10\./.test(clean)) {
    return `http://${clean}`;
  }
  return `https://${clean}`;
}

export function loadDeploymentProfile(): DeploymentProfile {
  const defaultMode: DeploymentMode = isBrowserOnLocalhost() ? 'local' : 'cloud';
  const fallback: DeploymentProfile = {
    mode: defaultMode,
    localUrl: DEFAULT_LOCAL_URL,
    serverUrl: '',
  };
  if (typeof window === 'undefined') return fallback;
  try {
    const raw = window.localStorage.getItem(PROFILE_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<DeploymentProfile>;
    const mode: DeploymentMode =
      parsed.mode === 'local' || parsed.mode === 'server' || parsed.mode === 'cloud'
        ? parsed.mode
        : defaultMode;
    return {
      mode,
      localUrl: normalizeBaseUrl(parsed.localUrl || DEFAULT_LOCAL_URL) || DEFAULT_LOCAL_URL,
      serverUrl: normalizeBaseUrl(parsed.serverUrl || ''),
    };
  } catch {
    return fallback;
  }
}

export function saveDeploymentProfile(profile: DeploymentProfile): DeploymentProfile {
  const clean: DeploymentProfile = {
    mode: profile.mode,
    localUrl: normalizeBaseUrl(profile.localUrl || DEFAULT_LOCAL_URL) || DEFAULT_LOCAL_URL,
    serverUrl: normalizeBaseUrl(profile.serverUrl || ''),
  };
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(PROFILE_KEY, JSON.stringify(clean));
    } catch {
      // ignore storage quota errors
    }
  }
  return clean;
}

export function getActiveBackendBase(profile?: DeploymentProfile): string {
  const active = profile ?? loadDeploymentProfile();
  const onLocal = isBrowserOnLocalhost();
  if (active.mode === 'local') {
    if (onLocal) return '';
    return active.localUrl || DEFAULT_LOCAL_URL;
  }
  if (active.mode === 'server') {
    return active.serverUrl || '';
  }
  // Cloud mode: same-origin when hosted on Render/cloud, explicit cloud URL if opened locally
  if (!onLocal) return '';
  return DEFAULT_CLOUD_URL;
}

export function apiUrl(path: string, profile?: DeploymentProfile): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const base = getActiveBackendBase(profile);
  return base ? `${base}${normalizedPath}` : normalizedPath;
}

export function wsUrl(path: string, profile?: DeploymentProfile): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const base = getActiveBackendBase(profile);
  if (base) {
    const wsBase = base.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://');
    return `${wsBase}${normalizedPath}`;
  }
  if (typeof window === 'undefined') return normalizedPath;
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  return `${proto}://${window.location.host}${normalizedPath}`;
}

/**
 * Fetch wrapper with automatic retry on transient 502/503/504 cold-start responses.
 */
export async function apiFetch(
  path: string,
  init?: RequestInit,
  opts?: { retries?: number; profile?: DeploymentProfile }
): Promise<Response> {
  const url = apiUrl(path, opts?.profile);
  const retries = opts?.retries ?? 2;
  let lastResponse: Response | null = null;
  let lastError: unknown = null;

  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const res = await fetch(url, init);
      lastResponse = res;
      if (res.status !== 502 && res.status !== 503 && res.status !== 504) {
        return res;
      }
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 1100 * (attempt + 1)));
      }
    } catch (err) {
      lastError = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 900 * (attempt + 1)));
      }
    }
  }

  if (lastResponse) return lastResponse;
  throw lastError instanceof Error ? lastError : new Error('Сервер недоступен');
}

/**
 * Safely parse JSON even when an edge proxy returns an HTML 502/504 error page.
 */
export async function safeReadJson<T = Record<string, unknown>>(
  res: Response
): Promise<{ data: T | null; parseError: string | null }> {
  const contentType = res.headers.get('content-type') || '';
  const text = await res.text();
  if (!text.trim()) {
    return {
      data: null,
      parseError: res.ok ? null : `Сервер вернул пустой ответ (HTTP ${res.status}).`,
    };
  }
  if (contentType.includes('application/json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
    try {
      return { data: JSON.parse(text) as T, parseError: null };
    } catch {
      // fall through to human-readable error
    }
  }
  if (res.status === 502 || res.status === 503 || res.status === 504) {
    return {
      data: null,
      parseError: `Сервер просыпается или перезагружается (HTTP ${res.status}) — повторите запрос через 3–5 сек.`,
    };
  }
  return {
    data: null,
    parseError: `Неожиданный ответ сервера (HTTP ${res.status}).`,
  };
}

/**
 * Clipboard helper following modern-web-guidance `copy-button`: Async Clipboard API with
 * synchronous `execCommand('copy')` fallback and focus restoration.
 */
export async function copyTextWithFallback(text: string): Promise<boolean> {
  const clean = (text || '').trim();
  if (!clean || typeof window === 'undefined') return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(clean);
      return true;
    }
  } catch {
    // fall back below
  }
  const previousFocus = document.activeElement as HTMLElement | null;
  const field = Object.assign(document.createElement('textarea'), { value: clean });
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
  document.body.append(field);
  field.select();
  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    field.remove();
    previousFocus?.focus?.({ preventScroll: true });
  }
}

function normalizeRepoKey(repo: string): string {
  const clean = (repo || '').trim().replace(/\.git$/i, '');
  const m = clean.match(/github\.com\/([^/\s]+)\/([^/\s?#]+)/i);
  if (m) return `${m[1]}/${m[2]}`.toLowerCase();
  return clean.toLowerCase();
}

export function loadVerifiedProof(repo: string): StoredVerifiedProof | null {
  if (typeof window === 'undefined' || !repo.trim()) return null;
  const key = normalizeRepoKey(repo);
  try {
    const raw = window.localStorage.getItem(PROOFS_KEY);
    if (!raw) return null;
    const map = JSON.parse(raw) as Record<string, StoredVerifiedProof>;
    const entry = map[key];
    if (!entry || !entry.proofToken) return null;
    if (Date.now() - entry.savedAt > PROOF_STORAGE_TTL_MS) {
      delete map[key];
      window.localStorage.setItem(PROOFS_KEY, JSON.stringify(map));
      return null;
    }
    return entry;
  } catch {
    return null;
  }
}

export function saveVerifiedProof(entry: Omit<StoredVerifiedProof, 'savedAt'>): void {
  if (typeof window === 'undefined' || !entry.target || !entry.proofToken) return;
  const key = normalizeRepoKey(entry.target);
  try {
    const raw = window.localStorage.getItem(PROOFS_KEY);
    const map: Record<string, StoredVerifiedProof> = raw ? JSON.parse(raw) : {};
    map[key] = { ...entry, savedAt: Date.now() };
    window.localStorage.setItem(PROOFS_KEY, JSON.stringify(map));
  } catch {
    // ignore storage failures
  }
}

export function clearVerifiedProof(repo?: string): void {
  if (typeof window === 'undefined') return;
  try {
    if (!repo) {
      window.localStorage.removeItem(PROOFS_KEY);
      return;
    }
    const raw = window.localStorage.getItem(PROOFS_KEY);
    if (!raw) return;
    const map = JSON.parse(raw) as Record<string, StoredVerifiedProof>;
    delete map[normalizeRepoKey(repo)];
    window.localStorage.setItem(PROOFS_KEY, JSON.stringify(map));
  } catch {
    // ignore
  }
}
