'use client';

import { useEffect, useId, useRef, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  apiFetch,
  clearVerifiedProof,
  copyTextWithFallback,
  loadVerifiedProof,
  safeReadJson,
  saveVerifiedProof,
} from '@/lib/backend';

export interface AuthorshipState {
  verified: boolean;
  target: string;
  targetType: 'github' | 'domain';
  method: string;
  actor: string;
  role: string;
  canCreatePr: boolean;
  message: string;
  proofToken: string;
  githubToken: string;
}

export interface PendingVerifyChallenge {
  repoName: string;
  challengeCode: string;
  verifyUrl: string;
  verifyFilename?: string;
}

interface AuthorshipPanelProps {
  targetInput: string;
  onTargetInputChange: (val: string) => void;
  authorship: AuthorshipState;
  onAuthorshipChange: (next: AuthorshipState) => void;
  pendingVerify?: PendingVerifyChallenge | null;
  onChallengeIssued?: (challenge: PendingVerifyChallenge) => void;
  onVerifiedAutoScan?: (target: string, proofToken: string, githubToken?: string) => void;
  onAskAi?: (prompt: string) => void;
}

type VerifyMethod = 'challenge' | 'token' | 'dns_txt';

export function AuthorshipPanel({
  targetInput,
  onTargetInputChange,
  authorship,
  onAuthorshipChange,
  pendingVerify,
  onChallengeIssued,
  onVerifiedAutoScan,
  onAskAi,
}: AuthorshipPanelProps) {
  const baseId = useId();
  const [method, setMethod] = useState<VerifyMethod>('challenge');
  const [tokenInput, setTokenInput] = useState(() => {
    if (authorship.githubToken) return authorship.githubToken;
    if (typeof window === 'undefined') return '';
    try {
      return window.sessionStorage.getItem('cg_session_gh_token') || '';
    } catch {
      return '';
    }
  });
  const [showToken, setShowToken] = useState(false);
  const [localChallengeCode, setLocalChallengeCode] = useState('');
  const [localVerifyUrl, setLocalVerifyUrl] = useState('');
  const [localVerifyFilename, setLocalVerifyFilename] = useState('');
  const [instructions, setInstructions] = useState<string[]>([]);
  const [loadingChallenge, setLoadingChallenge] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [copied, setCopied] = useState(false);
  const [copyStatus, setCopyStatus] = useState('');
  const lastCopyRef = useRef('');

  const challengeCode = localChallengeCode || pendingVerify?.challengeCode || '';
  const verifyUrl = localVerifyUrl || pendingVerify?.verifyUrl || '';
  const verifyFilename = localVerifyFilename || pendingVerify?.verifyFilename || '';

  // Auto-hydrate previously verified proof token from localStorage when switching repos
  useEffect(() => {
    const clean = targetInput.trim();
    if (!clean || method === 'dns_txt') return;
    const saved = loadVerifiedProof(clean);
    if (saved && (!authorship.verified || authorship.proofToken !== saved.proofToken)) {
      onAuthorshipChange({
        verified: true,
        target: saved.target,
        targetType: 'github',
        method: saved.method,
        actor: saved.actor,
        role: saved.role,
        canCreatePr: saved.canCreatePr,
        message: `${saved.message} (сохранено в этой сессии)`,
        proofToken: saved.proofToken,
        githubToken: authorship.githubToken,
      });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetInput]);

  const handleIssueChallenge = async () => {
    const cleanTarget = targetInput.trim();
    if (!cleanTarget) {
      setErrorMsg('Укажите URL или owner/repo / домен.');
      return;
    }
    setErrorMsg('');
    setLoadingChallenge(true);
    try {
      const targetType = method === 'dns_txt' ? 'domain' : 'github';
      const res = await apiFetch('/api/v1/verify/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: cleanTarget, target_type: targetType }),
      });
      const { data, parseError } = await safeReadJson<{
        detail?: string;
        challenge_code?: string;
        verify_url?: string;
        verify_filename?: string;
        target?: string;
        instructions?: string[];
      }>(res);
      if (!res.ok || !data) {
        setErrorMsg(data?.detail || parseError || 'Не удалось сгенерировать код подтверждения.');
        return;
      }
      const nextCode = data.challenge_code || '';
      const nextUrl = data.verify_url || '';
      const nextFilename = data.verify_filename || `verify-${nextCode.split('-').pop()?.slice(0, 8) || 'cg'}.txt`;
      setLocalChallengeCode(nextCode);
      setLocalVerifyUrl(nextUrl);
      setLocalVerifyFilename(nextFilename);
      setInstructions(Array.isArray(data.instructions) ? data.instructions : []);
      if (targetType === 'github' && nextCode && nextUrl && onChallengeIssued) {
        onChallengeIssued({
          repoName: data.target || cleanTarget,
          challengeCode: nextCode,
          verifyUrl: nextUrl,
          verifyFilename: nextFilename,
        });
      }
    } catch (err) {
      setErrorMsg(`Ошибка сети: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoadingChallenge(false);
    }
  };

  const handleVerify = async () => {
    const cleanTarget = targetInput.trim();
    if (!cleanTarget) {
      setErrorMsg('Сначала укажите репозиторий или домен.');
      return;
    }
    if (method === 'token' && !tokenInput.trim()) {
      setErrorMsg('Вставьте GitHub Personal Access Token (или выберите 1-клик проверку без токена).');
      return;
    }
    if (method !== 'token' && !challengeCode.trim()) {
      setErrorMsg('Сначала нажмите «1. Получить кнопку», нажмите Commit на GitHub и затем проверьте.');
      return;
    }

    setErrorMsg('');
    setVerifying(true);
    try {
      const res = await apiFetch('/api/v1/verify/ownership', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: cleanTarget,
          method,
          github_token: method === 'token' ? tokenInput.trim() : undefined,
          challenge_code: method !== 'token' ? challengeCode.trim() : undefined,
        }),
      });
      const { data, parseError } = await safeReadJson<{
        detail?: string;
        verified?: boolean;
        target?: string;
        target_type?: string;
        method?: string;
        username?: string;
        repo_owner?: string;
        role?: string;
        can_create_pr?: boolean;
        message?: string;
        proof_token?: string;
      }>(res);
      if (!res.ok || !data) {
        setErrorMsg(data?.detail || parseError || 'Ошибка проверки авторства.');
        return;
      }
      const nextState: AuthorshipState = {
        verified: Boolean(data.verified),
        target: data.target || cleanTarget,
        targetType: data.target_type === 'domain' ? 'domain' : 'github',
        method: data.method || method,
        actor: data.username || data.repo_owner || '',
        role: data.role || 'None',
        canCreatePr: Boolean(data.can_create_pr),
        message: data.message || '',
        proofToken: data.proof_token || '',
        githubToken: method === 'token' ? tokenInput.trim() : authorship.githubToken,
      };
      if (nextState.verified && nextState.proofToken && nextState.targetType === 'github') {
        saveVerifiedProof({
          target: nextState.target,
          proofToken: nextState.proofToken,
          method: nextState.method,
          actor: nextState.actor,
          role: nextState.role,
          canCreatePr: nextState.canCreatePr,
          message: nextState.message,
        });
      }
      onAuthorshipChange(nextState);
      if (data.verified && nextState.targetType === 'github' && onVerifiedAutoScan) {
        onVerifiedAutoScan(nextState.target, nextState.proofToken, nextState.githubToken);
      }
      if (!data.verified && data.message) {
        setErrorMsg(data.message);
      }
    } catch (err) {
      setErrorMsg(`Ошибка сети: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setVerifying(false);
    }
  };

  const handleCopyCode = async () => {
    if (!challengeCode) return;
    const ok = await copyTextWithFallback(challengeCode);
    setCopied(ok);
    let msg = ok ? 'Код скопирован' : 'Ошибка копирования';
    if (msg === lastCopyRef.current) msg += '\u00A0';
    lastCopyRef.current = msg;
    setCopyStatus(msg);
    setTimeout(() => {
      setCopied(false);
      setCopyStatus('');
    }, 1800);
  };

  const handleResetAuthorship = () => {
    if (authorship.target) clearVerifiedProof(authorship.target);
    setLocalChallengeCode('');
    setLocalVerifyUrl('');
    setLocalVerifyFilename('');
    setErrorMsg('');
    onAuthorshipChange({
      verified: false,
      target: '',
      targetType: 'github',
      method: '',
      actor: '',
      role: '',
      canCreatePr: false,
      message: '',
      proofToken: '',
      githubToken: '',
    });
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[11px] uppercase tracking-wider text-[var(--color-muted-soft)]">
          ПОДТВЕРЖДЕНИЕ АВТОРСТВА
        </span>
        <div className="flex items-center gap-1.5">
          <span
            className={cn(
              'font-mono text-[11px] px-2 py-0.5 border-2',
              authorship.verified
                ? 'border-[#47d18c] text-[#47d18c] bg-[#47d18c]/15'
                : 'border-[var(--color-line-strong)] text-[var(--color-muted-soft)] bg-[var(--color-raised)]'
            )}
          >
            {authorship.verified ? `VERIFIED · ${authorship.role}` : 'UNVERIFIED'}
          </span>
          {authorship.verified && (
            <button
              type="button"
              onClick={handleResetAuthorship}
              title="Сбросить подтверждение"
              aria-label="Сбросить подтверждение авторства"
              className="pixel-btn min-h-6 px-1.5 py-0.5 bg-[var(--color-panel)] text-[var(--color-muted-soft)] hover:text-[var(--color-ink)] cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {/* Method switcher pixel tabs */}
      <div className="grid grid-cols-3 gap-1.5" role="group" aria-label="Способ подтверждения авторства">
        {(
          [
            { id: 'challenge', label: '1-клик GitHub' },
            { id: 'token', label: 'GitHub Token' },
            { id: 'dns_txt', label: 'DNS TXT' },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            aria-pressed={method === item.id}
            onClick={() => {
              setMethod(item.id);
              setErrorMsg('');
            }}
            className={cn(
              'pixel-btn min-h-9 px-2 py-1 font-mono text-[11px] cursor-pointer truncate',
              method === item.id
                ? '!border-[#e94a32] bg-[#e94a32]/20 text-[var(--color-ink)] font-semibold'
                : 'bg-[var(--color-panel)] text-[var(--color-muted-soft)] hover:text-[var(--color-ink)]'
            )}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Target input */}
      <div className="space-y-1.5">
        <label htmlFor={`${baseId}-target`} className="block font-mono text-[11.5px] text-[var(--color-muted-soft)]">
          {method === 'dns_txt' ? 'Домен для DAST-аудита' : 'GitHub репозиторий (URL или owner/repo)'}
        </label>
        <input
          id={`${baseId}-target`}
          name="verify_target"
          type="text"
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck={false}
          value={targetInput}
          onChange={(e) => {
            onTargetInputChange(e.target.value);
            setLocalChallengeCode('');
            setLocalVerifyUrl('');
            setLocalVerifyFilename('');
          }}
          placeholder={method === 'dns_txt' ? 'app.fintech.kz' : 'https://github.com/owner/repo'}
          className="pixel-input w-full min-h-10 px-3 py-1.5 bg-[var(--color-panel)] focus:border-[#56d4b2] text-sm font-mono text-[var(--color-ink)] placeholder:text-[var(--color-faint)] focus:outline-none"
        />
      </div>

      {method === 'token' ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor={`${baseId}-gh-token`} className="font-mono text-[11.5px] text-[var(--color-muted-soft)]">
              GitHub Token (приватные и авто-коммит)
            </label>
            <div className="flex items-center gap-2.5">
              <a
                href="https://github.com/settings/tokens/new?scopes=repo&description=Commit+Guardian"
                target="_blank"
                rel="noopener noreferrer"
                className="font-mono text-[11px] text-[#56d4b2] hover:underline inline-flex items-center gap-1"
              >
                <span>Создать Token (1 клик)</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </a>
              <button
                type="button"
                aria-pressed={showToken}
                onClick={() => setShowToken((v) => !v)}
                className="font-mono text-[11px] text-[var(--color-muted-soft)] hover:text-[var(--color-ink)] inline-flex items-center gap-1 cursor-pointer"
              >
                {showToken ? <EyeOff className="w-3 h-3" aria-hidden="true" /> : <Eye className="w-3 h-3" aria-hidden="true" />}
                <span>{showToken ? 'Скрыть' : 'Показать'}</span>
              </button>
            </div>
          </div>
          <div className="flex gap-1.5">
            <input
              id={`${baseId}-gh-token`}
              name="github_token"
              type={showToken ? 'text' : 'password'}
              autoComplete="new-password"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={tokenInput}
              onChange={(e) => {
                setTokenInput(e.target.value);
                try {
                  if (e.target.value.trim()) {
                    window.sessionStorage.setItem('cg_session_gh_token', e.target.value.trim());
                  }
                } catch {
                  // ignore
                }
              }}
              placeholder="ghp_... или github_pat_..."
              className="pixel-input flex-1 min-w-0 min-h-10 px-3 py-1.5 bg-[var(--color-panel)] focus:border-[#56d4b2] text-sm font-mono text-[var(--color-ink)] placeholder:text-[var(--color-faint)] focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                try {
                  const clip = (await navigator.clipboard.readText()).trim();
                  if (clip) {
                    setTokenInput(clip);
                    window.sessionStorage.setItem('cg_session_gh_token', clip);
                  }
                } catch {
                  setErrorMsg('Нажми Ctrl+V / Cmd+V в поле токена.');
                }
              }}
              className="pixel-btn min-h-10 px-3 bg-[var(--color-panel)] font-mono text-xs text-[var(--color-ink)] cursor-pointer shrink-0"
            >
              Вставить
            </button>
          </div>
          <button
            type="button"
            disabled={verifying}
            onClick={handleVerify}
            className="pixel-btn-snow w-full min-h-10 px-3.5 py-2 font-mono text-xs uppercase tracking-wider inline-flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{verifying ? 'Проверяю права…' : 'Проверить и запустить аудит'}</span>
          </button>
        </div>
      ) : (
        <div className="space-y-2.5">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={loadingChallenge}
              onClick={handleIssueChallenge}
              className="pixel-btn flex-1 min-h-10 px-3 py-1.5 bg-[var(--color-raised)] font-mono text-xs text-[var(--color-ink)] cursor-pointer"
            >
              {loadingChallenge ? 'Готовлю…' : challengeCode ? 'Обновить код' : '1. Получить кнопку'}
            </button>
            <button
              type="button"
              disabled={verifying || !challengeCode}
              onClick={handleVerify}
              className="pixel-btn-snow flex-1 min-h-10 px-3 py-1.5 font-mono text-xs cursor-pointer disabled:opacity-45"
            >
              {verifying ? 'Проверка…' : 'Проверить сейчас'}
            </button>
          </div>

          {challengeCode && (
            <div className="pixel-panel bg-[var(--color-panel)] p-3 space-y-2.5">
              {method === 'challenge' && verifyUrl && (
                <a
                  href={verifyUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="pixel-btn-primary w-full min-h-10 px-3 py-2 font-mono text-xs font-semibold inline-flex items-center justify-center gap-1.5"
                >
                  <span>Открыть GitHub и создать {verifyFilename || 'verify-код.txt'}</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
              )}

              <div className="flex items-center justify-between gap-2">
                <code className="text-xs text-[#ff7b66] break-all">{challengeCode}</code>
                <span className="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={handleCopyCode}
                    aria-label="Скопировать код подтверждения"
                    className="pixel-btn min-h-7 px-2 py-0.5 bg-[var(--color-paper)] font-mono text-[11px] inline-flex items-center gap-1 cursor-pointer text-[var(--color-muted-soft)] hover:text-[var(--color-ink)]"
                  >
                    {copied ? <Check className="w-3 h-3 text-[#47d18c]" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
                    <span>{copied ? 'Скопировано' : 'Копия'}</span>
                  </button>
                  <span role="status" className="visually-hidden">
                    {copyStatus}
                  </span>
                </span>
              </div>

              {pendingVerify && method === 'challenge' && (
                <div className="flex items-center gap-1.5 font-mono text-[11.5px] text-[#56d4b2]">
                  <Loader2 className="w-3 h-3 animate-spin shrink-0" aria-hidden="true" />
                  <span>Авто-проверка через Git SHA активна — скан стартует сам после Commit</span>
                </div>
              )}

              {instructions.length > 0 && (
                <ul className="space-y-1 font-mono text-[11.5px] text-[var(--color-muted-soft)] leading-relaxed">
                  {instructions.map((line, i) => (
                    <li key={i} className="break-words">{line}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}

      {/* Structured Inspection Rows */}
      <div className="pixel-panel bg-[var(--color-panel)] p-3 font-mono text-xs space-y-1.5">
        <div className="flex items-baseline justify-between gap-2">
          <span className="text-[var(--color-muted-soft)]">target</span>
          <span className="text-[var(--color-ink)] truncate">{authorship.target || targetInput || '—'}</span>
        </div>
        <div className="flex items-baseline justify-between gap-2">
          <span className="text-[var(--color-muted-soft)]">method</span>
          <span className="text-[var(--color-ink)]">{authorship.method || method}</span>
        </div>
        <div className="flex items-baseline justify-between gap-2">
          <span className="text-[var(--color-muted-soft)]">actor</span>
          <span className="text-[var(--color-ink)]">{authorship.actor ? `@${authorship.actor}` : 'guest'}</span>
        </div>
        <div className="flex items-baseline justify-between gap-2">
          <span className="text-[var(--color-muted-soft)]">decision</span>
          <span className={authorship.verified ? 'text-[#47d18c]' : 'text-[#f0b541]'}>
            {authorship.verified ? 'verified_author' : 'unverified'}
          </span>
        </div>
      </div>

      {/* Mandatory ownership policy indicator */}
      <div className="border-2 border-[#e94a32] bg-[#e94a32]/12 px-3 py-2 flex items-start gap-2 text-xs text-[var(--color-body-text)]">
        <Lock className="w-3.5 h-3.5 text-[#ff7b66] shrink-0 mt-0.5" aria-hidden="true" />
        <span>
          <strong className="text-[var(--color-ink)]">Умная проверка авторства активна:</strong>{' '}
          каждый вызов создаёт уникальный файл <code>verify-xxxxxxxx.txt</code> (без конфликтов с <code>verify.txt</code>) и проверяется мгновенно по Git SHA без лимитов API.
        </span>
      </div>

      <div aria-live="polite">
        {errorMsg && (
          <p role="alert" className="text-xs font-mono text-[#ff7b66] leading-relaxed break-words">
            {errorMsg}
          </p>
        )}
        {!errorMsg && authorship.message && (
          <div className="text-xs font-mono text-[#47d18c] leading-relaxed break-words flex items-start gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{authorship.message}</span>
          </div>
        )}
      </div>

      {onAskAi && (
        <button
          type="button"
          onClick={() => onAskAi('Как работает проверка авторства и почему нельзя сканировать чужие репозитории?')}
          className="text-xs font-mono text-[var(--color-muted-soft)] hover:text-[#56d4b2] transition-colors cursor-pointer"
        >
          Спросить ИИ про защиту от несанкционированных сканов →
        </button>
      )}
    </div>
  );
}
