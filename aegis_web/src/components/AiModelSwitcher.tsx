'use client';

import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import {
  Check,
  Cloud,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  Laptop,
  Lock,
  RefreshCw,
  Server,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  apiFetch,
  copyTextWithFallback,
  DeploymentMode,
  DeploymentProfile,
  isBrowserOnLocalhost,
  loadDeploymentProfile,
  normalizeBaseUrl,
  safeReadJson,
  saveDeploymentProfile,
} from '@/lib/backend';

export interface AiEngineConfigStatus {
  provider: string;
  model: string;
  last_used_model?: string | null;
  is_local: boolean;
  air_gapped: boolean;
  has_api_key: boolean;
  ollama_reachable: boolean;
  ollama_models: string[];
  gemini_models?: string[];
  recommended_local_model?: string;
  default_byok_models?: Record<string, string>;
  deployment_kind?: 'cloud' | 'mac' | 'server';
  host_platform?: string;
}

interface AiModelSwitcherProps {
  onStatusChange?: (status: AiEngineConfigStatus) => void;
  onBackendChange?: (profile: DeploymentProfile) => void;
}

const BYOK_PROVIDERS = [
  { id: 'gemini', label: 'Gemini', defaultModel: 'gemini-3.1-pro-preview', hint: 'AIza... / AQ...' },
  { id: 'openrouter', label: 'OpenRouter', defaultModel: 'anthropic/claude-3.5-sonnet', hint: 'sk-or-v1-...' },
  { id: 'anthropic', label: 'Claude', defaultModel: 'claude-sonnet-4-20250514', hint: 'sk-ant-...' },
  { id: 'openai', label: 'OpenAI', defaultModel: 'gpt-4o-mini', hint: 'sk-...' },
] as const;

const MAC_CMD = 'git clone https://github.com/madiyarmoldakhmet-ai/cybersecyritybot && cd cybersecyritybot && ./scripts/run_mac.sh';
const DOCKER_CMD = 'git clone https://github.com/madiyarmoldakhmet-ai/cybersecyritybot && cd cybersecyritybot && docker compose up -d';

export function AiModelSwitcher({ onStatusChange, onBackendChange }: AiModelSwitcherProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const onStatusChangeRef = useRef(onStatusChange);
  const onBackendChangeRef = useRef(onBackendChange);
  const baseId = useId();
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastCopyMsgRef = useRef('');

  useEffect(() => {
    onStatusChangeRef.current = onStatusChange;
    onBackendChangeRef.current = onBackendChange;
  }, [onStatusChange, onBackendChange]);

  const [profile, setProfile] = useState<DeploymentProfile>({
    mode: 'cloud',
    localUrl: 'http://127.0.0.1:8000',
    serverUrl: '',
  });
  const [activeTab, setActiveTab] = useState<DeploymentMode>('cloud');
  const [localUrlInput, setLocalUrlInput] = useState('http://127.0.0.1:8000');
  const [serverUrlInput, setServerUrlInput] = useState('');
  const [serverUrlError, setServerUrlError] = useState('');

  const [status, setStatus] = useState<AiEngineConfigStatus | null>(null);
  const [localModel, setLocalModel] = useState('qwen2.5-coder:7b');
  const [byokProvider, setByokProvider] = useState<string>('gemini');
  const [byokModel, setByokModel] = useState<string>('gemini-3.1-pro-preview');
  const [byokKey, setByokKey] = useState<string>('');
  const [showKey, setShowKey] = useState(false);

  const [saving, setSaving] = useState(false);
  const [probing, setProbing] = useState(false);
  const [probeMessage, setProbeMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [copiedTarget, setCopiedTarget] = useState<'mac' | 'docker' | null>(null);
  const [copyStatusText, setCopyStatusText] = useState('');

  const applyStatus = useCallback((data: AiEngineConfigStatus) => {
    setStatus(data);
    onStatusChangeRef.current?.(data);
    if (data.is_local) {
      if (data.model) setLocalModel(data.model);
    } else {
      setByokProvider(data.provider);
      if (data.model) setByokModel(data.model);
    }
  }, []);

  const loadStatus = useCallback(
    async (overrideProfile?: DeploymentProfile) => {
      try {
        const res = await apiFetch('/api/ai/config', { cache: 'no-store' }, { retries: 1, profile: overrideProfile });
        if (!res.ok) return;
        const { data } = await safeReadJson<AiEngineConfigStatus>(res);
        if (data) applyStatus(data);
      } catch {
        // Ignore transient network failures during boot or when local Mac is offline
      }
    },
    [applyStatus]
  );

  useEffect(() => {
    let active = true;
    const loaded = loadDeploymentProfile();
    Promise.resolve().then(() => {
      if (!active) return;
      setProfile(loaded);
      setActiveTab(loaded.mode);
      setLocalUrlInput(loaded.localUrl);
      setServerUrlInput(loaded.serverUrl);
      void loadStatus(loaded);
    });
    return () => {
      active = false;
    };
  }, [loadStatus]);

  const openModal = () => {
    setError(null);
    setSavedNotice(null);
    setProbeMessage(null);
    setServerUrlError('');
    setActiveTab(profile.mode);
    void loadStatus(profile);
    dialogRef.current?.showModal();
  };

  const closeModal = () => {
    dialogRef.current?.close();
    triggerRef.current?.focus();
  };

  const handleCopySnippet = async (kind: 'mac' | 'docker', text: string) => {
    const ok = await copyTextWithFallback(text);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    setCopiedTarget(ok ? kind : null);
    let msg = ok ? 'Команда скопирована' : 'Не удалось скопировать';
    if (msg === lastCopyMsgRef.current) msg += '\u00A0';
    lastCopyMsgRef.current = msg;
    setCopyStatusText(msg);
    copyTimerRef.current = setTimeout(() => {
      setCopiedTarget(null);
      setCopyStatusText('');
    }, 2000);
  };

  const probeEndpoint = async (candidateProfile: DeploymentProfile): Promise<boolean> => {
    setProbing(true);
    setProbeMessage(null);
    setError(null);
    try {
      const res = await apiFetch('/health', { cache: 'no-store' }, { retries: 0, profile: candidateProfile });
      const { data, parseError } = await safeReadJson<{
        status?: string;
        llm_provider?: string;
        ollama_model?: string;
        ollama_online?: boolean;
        air_gapped?: boolean;
      }>(res);
      if (!res.ok || !data) {
        setError(parseError || `Сервер ответил HTTP ${res.status}. Проверьте URL и CORS.`);
        return false;
      }
      const modeDesc = data.air_gapped
        ? `Air-Gapped Ollama (${data.ollama_model || 'local'})`
        : `AI: ${data.llm_provider || 'cloud'}`;
      setProbeMessage(`Подключение OK · ${modeDesc}`);
      return true;
    } catch {
      if (candidateProfile.mode === 'local') {
        setError(
          'Локальный сервер на Mac не отвечает. Запусти команду `./scripts/run_mac.sh` в терминале Mac и нажми «Проверить».'
        );
      } else {
        setError(
          'Не удалось подключиться к серверу. Проверьте адрес (https://...), порт и доступность `/health`.'
        );
      }
      return false;
    } finally {
      setProbing(false);
    }
  };

  const handleApply = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSavedNotice(null);
    setServerUrlError('');

    if (activeTab === 'server') {
      const normalized = normalizeBaseUrl(serverUrlInput);
      if (!normalized) {
        setServerUrlError('Укажите адрес вашего сервера, например https://aegis.company.kz');
        return;
      }
      const nextProfile = saveDeploymentProfile({
        mode: 'server',
        localUrl: localUrlInput,
        serverUrl: normalized,
      });
      setSaving(true);
      try {
        const ok = await probeEndpoint(nextProfile);
        if (!ok) return;
        setProfile(nextProfile);
        setServerUrlInput(nextProfile.serverUrl);
        await loadStatus(nextProfile);
        onBackendChangeRef.current?.(nextProfile);
        setSavedNotice(`Подключён ваш сервер: ${nextProfile.serverUrl}`);
      } finally {
        setSaving(false);
      }
      return;
    }

    if (activeTab === 'local') {
      const normalizedLocal = normalizeBaseUrl(localUrlInput) || 'http://127.0.0.1:8000';
      const nextProfile: DeploymentProfile = {
        mode: 'local',
        localUrl: normalizedLocal,
        serverUrl: serverUrlInput,
      };
      setSaving(true);
      try {
        // If browser is on Render HTTPS and user tries to reach localhost Mac, verify reachability first
        if (!isBrowserOnLocalhost()) {
          const ok = await probeEndpoint(nextProfile);
          if (!ok) return;
        }
        const saved = saveDeploymentProfile(nextProfile);
        setProfile(saved);
        setLocalUrlInput(saved.localUrl);

        // Switch backend AI engine to strict local Ollama
        const res = await apiFetch(
          '/api/ai/config',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ provider: 'ollama', model: localModel, reset: false }),
          },
          { retries: 1, profile: saved }
        );
        const { data } = await safeReadJson<AiEngineConfigStatus>(res);
        if (res.ok && data) {
          applyStatus(data);
        }
        onBackendChangeRef.current?.(saved);
        setSavedNotice(`Активен локальный режим Mac (Ollama · ${localModel} · 0 байт в облако).`);
      } catch {
        setError('Не удалось переключиться на локальный Mac. Убедитесь, что `./scripts/run_mac.sh` запущен.');
      } finally {
        setSaving(false);
      }
      return;
    }

    // Cloud (Zero-Retention SaaS / BYOK)
    const cloudProfile = saveDeploymentProfile({
      mode: 'cloud',
      localUrl: localUrlInput,
      serverUrl: serverUrlInput,
    });
    setProfile(cloudProfile);
    setSaving(true);
    try {
      // Only POST /api/ai/config if user explicitly entered a BYOK key or changed provider/model on cloud
      const wantsCustomByok = Boolean(byokKey.trim()) || (status && status.provider !== byokProvider);
      if (wantsCustomByok) {
        const res = await apiFetch(
          '/api/ai/config',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              provider: byokProvider,
              model: byokModel.trim() || undefined,
              api_key: byokKey.trim() || undefined,
            }),
          },
          { retries: 1, profile: cloudProfile }
        );
        const { data, parseError } = await safeReadJson<AiEngineConfigStatus & { error?: string }>(res);
        if (!res.ok) {
          setError(data?.error || parseError || 'Не удалось обновить облачный AI-движок.');
          return;
        }
        if (data) applyStatus(data);
        setByokKey('');
      } else {
        await loadStatus(cloudProfile);
      }
      onBackendChangeRef.current?.(cloudProfile);
      setSavedNotice('Активен облачный Zero-Retention режим (код удаляется сразу после скана).');
    } catch {
      setError('Ошибка сети при переключении в облачный режим.');
    } finally {
      setSaving(false);
    }
  };

  const activeModel = status?.last_used_model || status?.model || 'gemini-3.1-pro';
  const shortModel = activeModel.length > 18 ? `${activeModel.slice(0, 17)}…` : activeModel;
  const installedModels = status?.ollama_models?.length ? status.ollama_models : ['qwen2.5-coder:7b'];
  const activeByokMeta = BYOK_PROVIDERS.find((p) => p.id === byokProvider) || BYOK_PROVIDERS[0];

  const badgeMeta = (() => {
    if (profile.mode === 'local') {
      return {
        dot: status?.ollama_reachable === false ? 'bg-[#f0b541]' : 'bg-[#47d18c]',
        shortLabel: 'Mac',
        fullLabel: `Локально (Mac) · ${shortModel}`,
      };
    }
    if (profile.mode === 'server') {
      let host = 'Docker';
      try {
        if (profile.serverUrl) host = new URL(profile.serverUrl).host;
      } catch {
        host = 'Docker';
      }
      return {
        dot: 'bg-[#ffd866]',
        shortLabel: 'Сервер',
        fullLabel: `Свой сервер · ${host}`,
      };
    }
    return {
      dot: 'bg-[#56d4b2]',
      shortLabel: 'Облако',
      fullLabel: `Облако · ${shortModel}`,
    };
  })();

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const order: DeploymentMode[] = ['local', 'server', 'cloud'];
    const idx = order.indexOf(activeTab);
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setActiveTab(order[(idx + 1) % order.length]);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setActiveTab(order[(idx - 1 + order.length) % order.length]);
    }
  };

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        onClick={openModal}
        aria-haspopup="dialog"
        aria-label="Выбрать режим запуска: Локально на Mac, Свой сервер или Облако"
        className="pixel-btn inline-flex items-center gap-1.5 font-mono text-[11px] min-h-8 px-2.5 py-1 bg-[var(--color-panel)] text-[var(--color-muted-soft)] hover:text-[var(--color-ink)] cursor-pointer min-w-0 max-w-full overflow-hidden"
      >
        <span className={`w-2 h-2 shrink-0 ${badgeMeta.dot}`} aria-hidden="true" />
        <span className="xl:hidden truncate">{badgeMeta.shortLabel}</span>
        <span className="hidden xl:inline truncate">{badgeMeta.fullLabel}</span>
      </button>

      <dialog
        ref={dialogRef}
        {...({ closedby: 'any' } as Record<string, string>)}
        onClick={(e) => {
          if (e.target === dialogRef.current) closeModal();
        }}
        aria-labelledby={`${baseId}-title`}
        className="pixel-card m-auto w-[min(94vw,520px)] bg-[var(--color-paper)] text-[var(--color-ink)] p-0"
      >
        <div className="pixel-aurora-bar" aria-hidden="true" />
        <div className="px-4 py-3 border-b-2 border-[var(--color-line)] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Cpu className="w-4 h-4 text-[#e94a32] shrink-0" aria-hidden="true" />
            <h2 id={`${baseId}-title`} className="text-sm font-semibold truncate">
              Режим работы: Mac · Свой сервер · Облако
            </h2>
          </div>
          <button
            type="button"
            onClick={closeModal}
            aria-label="Закрыть настройки режима"
            className="pixel-btn w-8 h-8 bg-[var(--color-panel)] inline-flex items-center justify-center text-[var(--color-muted-soft)] hover:text-[var(--color-ink)] cursor-pointer"
          >
            <X className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={handleApply} className="p-4 space-y-4">
          {/* 3-Mode Tablist (modern-web-guidance: tabs — single row, aria-selected, border underline not color alone) */}
          <div
            role="tablist"
            aria-label="Режим запуска Commit Guardian"
            onKeyDown={handleTabKeyDown}
            className="grid grid-cols-3 gap-1 border-b-2 border-[var(--color-line)] pb-1"
          >
            {(
              [
                { id: 'local' as const, label: 'Локально (Mac)', Icon: Laptop },
                { id: 'server' as const, label: 'Свой сервер', Icon: Server },
                { id: 'cloud' as const, label: 'Облако', Icon: Cloud },
              ]
            ).map(({ id, label, Icon }) => {
              const selected = activeTab === id;
              return (
                <button
                  key={id}
                  id={`${baseId}-tab-${id}`}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => {
                    setActiveTab(id);
                    setError(null);
                    setProbeMessage(null);
                    setServerUrlError('');
                  }}
                  className={`relative min-h-10 px-2 py-2 text-xs font-mono inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
                    selected
                      ? 'text-[var(--color-ink)] font-semibold bg-[var(--color-raised)] border-b-[3px] border-[#47d18c]'
                      : 'text-[var(--color-muted-soft)] hover:text-[var(--color-ink)] bg-[var(--color-panel)] border-b-[3px] border-transparent'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span className="truncate">{label}</span>
                </button>
              );
            })}
          </div>

          {/* Copy confirmation live region outside buttons (modern-web-guidance: copy-button) */}
          <span role="status" className="visually-hidden">
            {copyStatusText}
          </span>

          {/* TAB 1: LOCAL MAC (Air-Gapped Ollama) */}
          <div
            role="tabpanel"
            aria-labelledby={`${baseId}-tab-local`}
            hidden={activeTab !== 'local'}
            className="space-y-3"
          >
            <div className="border-2 border-[#47d18c] bg-[#47d18c]/12 px-3 py-2.5 text-[12px] leading-relaxed flex items-start gap-2">
              <ShieldCheck className="w-4 h-4 text-[#47d18c] shrink-0 mt-0.5" aria-hidden="true" />
              <span>
                <strong className="text-[#47d18c]">0 байт в сеть (Air-Gapped на твоём Mac):</strong>{' '}
                весь анализ, Ollama и отчёты работают прямо на ноутбуке — даже без интернета на сцене.
              </span>
            </div>

            <div className="space-y-1.5">
              <label htmlFor={`${baseId}-mac-url`} className="block font-mono text-[11.5px] text-[var(--color-muted-soft)]">
                Адрес локального бэкенда на Mac
              </label>
              <div className="flex gap-2">
                <input
                  id={`${baseId}-mac-url`}
                  name="local_url"
                  type="url"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={localUrlInput}
                  onChange={(e) => setLocalUrlInput(e.target.value)}
                  placeholder="http://127.0.0.1:8000"
                  className="pixel-input flex-1 min-h-10 bg-[var(--color-panel)] px-3 py-2 font-mono text-xs text-[var(--color-ink)]"
                />
                <button
                  type="button"
                  disabled={probing}
                  onClick={() =>
                    void probeEndpoint({
                      mode: 'local',
                      localUrl: normalizeBaseUrl(localUrlInput) || 'http://127.0.0.1:8000',
                      serverUrl: serverUrlInput,
                    })
                  }
                  className="pixel-btn min-h-10 px-3 bg-[var(--color-panel)] font-mono text-xs text-[var(--color-ink)] cursor-pointer shrink-0"
                >
                  {probing ? '…' : 'Проверить'}
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label htmlFor={`${baseId}-local-model`} className="font-mono text-[11.5px] text-[var(--color-muted-soft)]">
                  Локальная модель Ollama
                </label>
                <button
                  type="button"
                  onClick={() => void loadStatus({ mode: 'local', localUrl: localUrlInput, serverUrl: serverUrlInput })}
                  className="font-mono text-[11px] text-[var(--color-muted-soft)] hover:text-[var(--color-ink)] inline-flex items-center gap-1 cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" aria-hidden="true" />
                  <span>Обновить</span>
                </button>
              </div>
              <select
                id={`${baseId}-local-model`}
                name="local_model"
                value={localModel}
                onChange={(e) => setLocalModel(e.target.value)}
                className="pixel-input w-full min-h-10 bg-[var(--color-panel)] px-3 py-2 font-mono text-xs text-[var(--color-ink)]"
              >
                {installedModels.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>

            <div className="pixel-panel bg-[var(--color-panel)] p-2.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-[var(--color-muted-soft)]">
                  Safari или без Wi-Fi? Открой локальный Mac напрямую:
                </span>
                <a
                  href={normalizeBaseUrl(localUrlInput) || 'http://127.0.0.1:8000'}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="pixel-btn min-h-7 px-2.5 py-0.5 bg-[#47d18c]/15 border-[#47d18c] text-[#5ee8a7] font-mono text-[11px] inline-flex items-center gap-1 shrink-0"
                >
                  <span>Открыть Mac ↗</span>
                </a>
              </div>
              <div className="flex items-center justify-between gap-2 pt-1 border-t border-[var(--color-edge)]">
                <span className="font-mono text-[11px] text-[var(--color-muted-soft)]">
                  Запуск на Mac в 1 команду:
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopySnippet('mac', MAC_CMD)}
                  className="pixel-btn min-h-7 px-2 py-0.5 bg-[var(--color-paper)] font-mono text-[11px] inline-flex items-center gap-1 cursor-pointer text-[var(--color-ink)]"
                >
                  {copiedTarget === 'mac' ? (
                    <Check className="w-3 h-3 text-[#47d18c]" aria-hidden="true" />
                  ) : (
                    <Copy className="w-3 h-3" aria-hidden="true" />
                  )}
                  <span>{copiedTarget === 'mac' ? 'Скопировано' : 'Копия'}</span>
                </button>
              </div>
              <pre className="text-[11px] font-mono text-[#5ee8a7] overflow-x-auto whitespace-pre-wrap break-all">
                <code>./scripts/run_mac.sh</code>
              </pre>
            </div>
          </div>

          {/* TAB 2: OWN SERVER (Docker / VPS / Self-Hosted) */}
          <div
            role="tabpanel"
            aria-labelledby={`${baseId}-tab-server`}
            hidden={activeTab !== 'server'}
            className="space-y-3"
          >
            <div className="border-2 border-[#ffd866] bg-[#ffd866]/10 px-3 py-2.5 text-[12px] leading-relaxed flex items-start gap-2">
              <Server className="w-4 h-4 text-[#ffd866] shrink-0 mt-0.5" aria-hidden="true" />
              <span>
                <strong className="text-[#ffd866]">Свой сервер (Docker On-Premise):</strong>{' '}
                поднимите контейнер внутри периметра компании за 15 мин и вставьте его URL сюда — все сканы,
                чат и отчёты пойдут строго на ваш сервер.
              </span>
            </div>

            <div className="space-y-1.5">
              <label htmlFor={`${baseId}-server-url`} className="block font-mono text-[11.5px] text-[var(--color-muted-soft)]">
                URL вашего Commit Guardian сервера *
              </label>
              <div className="flex gap-2">
                <input
                  id={`${baseId}-server-url`}
                  name="server_url"
                  type="url"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-invalid={serverUrlError ? 'true' : undefined}
                  aria-describedby={`${baseId}-server-help`}
                  value={serverUrlInput}
                  onChange={(e) => {
                    setServerUrlInput(e.target.value);
                    if (serverUrlError) setServerUrlError('');
                  }}
                  placeholder="https://aegis.company.kz"
                  className="pixel-input flex-1 min-h-10 bg-[var(--color-panel)] px-3 py-2 font-mono text-xs text-[var(--color-ink)]"
                />
                <button
                  type="button"
                  disabled={probing || !serverUrlInput.trim()}
                  onClick={() =>
                    void probeEndpoint({
                      mode: 'server',
                      localUrl: localUrlInput,
                      serverUrl: normalizeBaseUrl(serverUrlInput),
                    })
                  }
                  className="pixel-btn min-h-10 px-3 bg-[var(--color-panel)] font-mono text-xs text-[var(--color-ink)] cursor-pointer disabled:opacity-45 shrink-0"
                >
                  {probing ? '…' : 'Проверить'}
                </button>
              </div>
              <p id={`${baseId}-server-help`} className="font-mono text-[11px] text-[var(--color-muted-soft)]">
                {serverUrlError ? (
                  <span className="text-[#ff7b66]">{serverUrlError}</span>
                ) : (
                  'Поддерживается любой Docker-хост, корпоративный VPS или Cloudflare/ngrok туннель.'
                )}
              </p>
            </div>

            <div className="pixel-panel bg-[var(--color-panel)] p-2.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-[var(--color-muted-soft)]">
                  Развёртывание в Docker на своём сервере:
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopySnippet('docker', DOCKER_CMD)}
                  className="pixel-btn min-h-7 px-2 py-0.5 bg-[var(--color-paper)] font-mono text-[11px] inline-flex items-center gap-1 cursor-pointer text-[var(--color-ink)]"
                >
                  {copiedTarget === 'docker' ? (
                    <Check className="w-3 h-3 text-[#47d18c]" aria-hidden="true" />
                  ) : (
                    <Copy className="w-3 h-3" aria-hidden="true" />
                  )}
                  <span>{copiedTarget === 'docker' ? 'Скопировано' : 'Копия'}</span>
                </button>
              </div>
              <pre className="text-[11px] font-mono text-[#6ce4ff] overflow-x-auto whitespace-pre-wrap break-all">
                <code>docker compose up -d</code>
              </pre>
            </div>
          </div>

          {/* TAB 3: CLOUD (Zero-Retention SaaS / BYOK) */}
          <div
            role="tabpanel"
            aria-labelledby={`${baseId}-tab-cloud`}
            hidden={activeTab !== 'cloud'}
            className="space-y-3"
          >
            <div className="border-2 border-[#2da890] bg-[#2da890]/12 px-3 py-2.5 text-[12px] leading-relaxed flex items-start gap-2">
              <Lock className="w-3.5 h-3.5 text-[#56d4b2] shrink-0 mt-0.5" aria-hidden="true" />
              <span>
                <strong>Облако · Zero-Retention:</strong> работает прямо сейчас без установки, код удаляется с
                сервера сразу после скана. Можно использовать встроенный AI или подключить свой ключ (BYOK, только в RAM).
              </span>
            </div>

            <div className="grid grid-cols-4 gap-1.5" role="group" aria-label="Провайдер облачного AI">
              {BYOK_PROVIDERS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    setByokProvider(p.id);
                    setByokModel(p.defaultModel);
                  }}
                  aria-pressed={byokProvider === p.id}
                  className={`min-h-9 px-2 py-1.5 border-2 font-mono text-[11px] transition-colors cursor-pointer ${
                    byokProvider === p.id
                      ? 'border-[#e94a32] bg-[#e94a32]/20 text-[var(--color-ink)] font-semibold'
                      : 'border-[var(--color-line)] bg-[var(--color-panel)] text-[var(--color-muted-soft)] hover:text-[var(--color-ink)]'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="space-y-1">
              <label htmlFor={`${baseId}-byok-model`} className="block font-mono text-[11.5px] text-[var(--color-muted-soft)]">
                Модель
              </label>
              <input
                id={`${baseId}-byok-model`}
                name="byok_model"
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                list={byokProvider === 'gemini' && status?.gemini_models?.length ? `${baseId}-gemini-models` : undefined}
                value={byokModel}
                onChange={(e) => setByokModel(e.target.value)}
                placeholder={activeByokMeta.defaultModel}
                className="pixel-input w-full min-h-10 bg-[var(--color-panel)] px-3 py-2 font-mono text-xs text-[var(--color-ink)]"
              />
              {byokProvider === 'gemini' && status?.gemini_models && status.gemini_models.length > 0 && (
                <datalist id={`${baseId}-gemini-models`}>
                  {status.gemini_models.map((m) => (
                    <option key={m} value={m} />
                  ))}
                </datalist>
              )}
            </div>

            <div className="space-y-1">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor={`${baseId}-byok-key`} className="font-mono text-[11.5px] text-[var(--color-muted-soft)]">
                  Свой API-ключ ({activeByokMeta.label}, опционально)
                </label>
                <button
                  type="button"
                  aria-pressed={showKey}
                  aria-label={showKey ? 'Скрыть API-ключ' : 'Показать API-ключ'}
                  onClick={() => setShowKey((v) => !v)}
                  className="font-mono text-[11px] text-[var(--color-muted-soft)] hover:text-[var(--color-ink)] inline-flex items-center gap-1 cursor-pointer"
                >
                  {showKey ? <EyeOff className="w-3 h-3" aria-hidden="true" /> : <Eye className="w-3 h-3" aria-hidden="true" />}
                  <span>{showKey ? 'Скрыть' : 'Показать'}</span>
                </button>
              </div>
              <input
                id={`${baseId}-byok-key`}
                name="byok_key"
                type={showKey ? 'text' : 'password'}
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={byokKey}
                onChange={(e) => setByokKey(e.target.value)}
                placeholder={
                  status?.provider === byokProvider && status?.has_api_key
                    ? '•••••••• (ключ уже активен на сервере)'
                    : activeByokMeta.hint
                }
                className="pixel-input w-full min-h-10 bg-[var(--color-panel)] px-3 py-2 font-mono text-xs text-[var(--color-ink)]"
              />
            </div>
          </div>

          {probeMessage && (
            <p role="status" className="text-xs text-[#56d4b2] font-mono">
              ✓ {probeMessage}
            </p>
          )}
          {error && (
            <p role="alert" className="text-xs text-[#ff7b66] font-mono leading-relaxed">
              ⛔ {error}
            </p>
          )}
          {savedNotice && (
            <p role="status" className="text-xs text-[#47d18c] font-mono leading-relaxed">
              ✓ {savedNotice}
            </p>
          )}

          <div className="flex items-center justify-between gap-2 pt-1 border-t-2 border-[var(--color-line)]">
            <span className="font-mono text-[11px] text-[var(--color-muted-soft)]">
              14 сканеров · STRIDE · Self-Heal
            </span>
            <button
              type="submit"
              disabled={saving}
              className="pixel-btn-snow min-h-10 px-4 py-2 disabled:opacity-55 text-xs font-semibold cursor-pointer"
            >
              {saving
                ? 'Подключаю…'
                : activeTab === 'local'
                ? 'Включить Mac'
                : activeTab === 'server'
                ? 'Подключить сервер'
                : 'Включить Облако'}
            </button>
          </div>
        </form>
      </dialog>
    </>
  );
}
