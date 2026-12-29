/**
 * Reusable accessible UI primitives: StatusPill, ApiErrorAlert, RateLimitCountdown,
 * ConfirmDialog, OneTimeSecretModal, EmptyState, and LoadingSkeleton (P2.1).
 */

import React, { useEffect, useRef, useState } from 'react';
import { normalizeThrownError } from '../api/errorMapper';

const PILL_STYLES = {
  ok: { bg: '#ECFDF5', color: '#166534', border: '#166534', icon: '✓' },
  active: { bg: '#ECFDF5', color: '#166534', border: '#166534', icon: '✓' },
  warn: { bg: '#FEF3C7', color: '#92400E', border: '#92400E', icon: '!' },
  pending: { bg: '#FEF3C7', color: '#92400E', border: '#92400E', icon: '…' },
  pilot: { bg: '#FEF3C7', color: '#92400E', border: '#92400E', icon: '!' },
  danger: { bg: '#FDF2F2', color: '#A8201A', border: '#A8201A', icon: '×' },
  revoked: { bg: '#FDF2F2', color: '#A8201A', border: '#A8201A', icon: '×' },
  locked: { bg: '#FDF2F2', color: '#A8201A', border: '#A8201A', icon: '×' },
  neutral: { bg: '#FAF9F5', color: '#172554', border: '#B9BED0', icon: '•' },
};

const PILL_ALIASES = {
  success: 'ok',
  warning: 'warn',
};

export function StatusPill({ variant, tone, label, title = '' }) {
  const raw = variant || tone || 'neutral';
  const st = PILL_STYLES[PILL_ALIASES[raw] || raw] || PILL_STYLES.neutral;
  return (
    <span
      className="docket-mono"
      title={title || label}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 5,
        padding: '2px 8px',
        borderRadius: 4,
        fontSize: 10.5,
        fontWeight: 500,
        letterSpacing: '0.03em',
        background: st.bg,
        color: st.color,
        border: `1px solid ${st.border}`,
        whiteSpace: 'nowrap',
      }}
    >
      <span aria-hidden="true">{st.icon}</span>
      <span>{label}</span>
    </span>
  );
}

export function RateLimitCountdown({ seconds = 15, onComplete }) {
  const [remaining, setRemaining] = useState(Math.max(1, Number(seconds) || 15));

  useEffect(() => {
    setRemaining(Math.max(1, Number(seconds) || 15));
  }, [seconds]);

  useEffect(() => {
    if (remaining <= 0) {
      onComplete?.();
      return undefined;
    }
    const timer = setTimeout(() => setRemaining((r) => r - 1), 1000);
    return () => clearTimeout(timer);
  }, [remaining, onComplete]);

  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        marginTop: 6,
        padding: '4px 10px',
        borderRadius: 8,
        background: '#FEF3C7',
        color: '#92400E',
        border: '1px solid #FDE68A',
        fontSize: 12,
        fontWeight: 700,
      }}
    >
      <span aria-hidden="true">⏱</span>
      <span>{remaining > 0 ? `Retry available in ${remaining}s` : 'You can retry now.'}</span>
    </div>
  );
}

export function ApiErrorAlert({ error, onDismiss, onRateLimitDone }) {
  if (!error) return null;
  const err = typeof error === 'string' ? normalizeThrownError(new Error(error)) : normalizeThrownError(error);
  const is429 = err.status === 429;
  const isFreeze = err.status === 423;

  return (
    <div
      role="alert"
      style={{
        padding: '11px 14px',
        borderRadius: 4,
        background: is429 ? '#FEF3C7' : '#FDF2F2',
        border: `1px solid ${is429 ? '#92400E' : '#A8201A'}`,
        color: is429 ? '#92400E' : '#A8201A',
        fontSize: 13,
        display: 'flex',
        flexDirection: 'column',
        gap: 4,
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
        <div style={{ fontWeight: 700 }}>
          {isFreeze ? '[LOCKED] ' : is429 ? '[RATE LIMIT] ' : ''}
          {err.userMessage}
          {err.status > 0 ? ` (HTTP ${err.status})` : ''}
        </div>
        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss error alert"
            style={{
              background: 'transparent',
              border: 'none',
              color: 'inherit',
              fontWeight: 800,
              cursor: 'pointer',
              fontSize: 14,
              lineHeight: 1,
            }}
          >
            ✕
          </button>
        )}
      </div>
      {err.detail && err.detail !== err.userMessage && (
        <div style={{ fontSize: 12, opacity: 0.92 }}>Details: {err.detail}</div>
      )}
      {err.nextStep && (
        <div style={{ fontSize: 12, fontWeight: 700 }}>Next step: {err.nextStep}</div>
      )}
      {is429 && <RateLimitCountdown seconds={err.retryAfterSeconds || 15} onComplete={onRateLimitDone} />}
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  danger = false,
  busy = false,
  typedConfirmation = '',
  children = null,
  onConfirm,
  onCancel,
}) {
  const [typedValue, setTypedValue] = useState('');
  const cancelBtnRef = useRef(null);

  useEffect(() => {
    if (!open) {
      setTypedValue('');
      return undefined;
    }
    const timer = setTimeout(() => cancelBtnRef.current?.focus(), 20);
    const onKey = (e) => {
      if (e.key === 'Escape' && !busy) onCancel?.();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('keydown', onKey);
    };
  }, [open, busy, onCancel]);

  if (!open) return null;
  const typedMatches = !typedConfirmation || typedValue.trim() === typedConfirmation;

  return (
    <div
      className="modal-overlay"
      role="presentation"
      onClick={() => !busy && onCancel?.()}
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(15, 23, 42, 0.62)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 1200,
        padding: 16,
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="ss-confirm-title"
        onClick={(e) => e.stopPropagation()}
        style={{
          background: '#FFFFFF',
          color: '#0F172A',
          borderRadius: 16,
          padding: 22,
          width: '100%',
          maxWidth: 460,
          boxShadow: '0 24px 60px rgba(15,23,42,0.28)',
          border: '1px solid #E2E8F0',
        }}
      >
        <h3 id="ss-confirm-title" style={{ margin: '0 0 8px', fontSize: 17, fontWeight: 900, color: danger ? '#991B1B' : '#0F172A' }}>
          {title}
        </h3>
        {description && <p style={{ margin: '0 0 14px', fontSize: 13, color: '#475569', lineHeight: 1.5 }}>{description}</p>}
        {children}
        {typedConfirmation && (
          <div style={{ marginBottom: 14 }}>
            <label htmlFor="ss-confirm-typed-input" style={{ display: 'block', fontSize: 12, fontWeight: 800, marginBottom: 4 }}>
              Type <code>{typedConfirmation}</code> to confirm:
            </label>
            <input
              id="ss-confirm-typed-input"
              type="text"
              value={typedValue}
              onChange={(e) => setTypedValue(e.target.value)}
              placeholder={typedConfirmation}
              style={{ width: '100%', padding: '8px 10px', borderRadius: 8, border: '1px solid #CBD5E1', fontFamily: 'monospace' }}
            />
          </div>
        )}
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10 }}>
          <button
            ref={cancelBtnRef}
            type="button"
            className="btn btn-ghost"
            disabled={busy}
            onClick={onCancel}
            style={{ padding: '8px 14px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#FFFFFF', fontWeight: 700, cursor: 'pointer' }}
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy || !typedMatches}
            onClick={onConfirm}
            style={{
              padding: '8px 16px',
              borderRadius: 8,
              border: 'none',
              background: danger ? '#DC2626' : '#1E40AF',
              color: '#FFFFFF',
              fontWeight: 800,
              cursor: busy || !typedMatches ? 'not-allowed' : 'pointer',
              opacity: busy || !typedMatches ? 0.55 : 1,
            }}
          >
            {busy ? 'Working...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function OneTimeSecretModal({
  open,
  title = 'One-Time Credentials (Shown Once)',
  username,
  role,
  secretValue,
  onClose,
}) {
  const [copied, setCopied] = useState(false);
  const [ackStored, setAckStored] = useState(false);

  useEffect(() => {
    setCopied(false);
    setAckStored(false);
  }, [open, username]);

  if (!open || !secretValue) return null;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(secretValue);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div
      role="presentation"
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(15, 23, 42, 0.7)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 1300,
        padding: 16,
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="ss-onetime-title"
        style={{
          background: '#FFFFFF',
          borderRadius: 16,
          padding: 24,
          width: '100%',
          maxWidth: 480,
          border: '2px solid #F59E0B',
          boxShadow: '0 24px 60px rgba(15,23,42,0.32)',
        }}
      >
        <h3 id="ss-onetime-title" style={{ margin: '0 0 8px', fontSize: 17, fontWeight: 900, color: '#92400E' }}>
          🔐 {title}
        </h3>
        <p style={{ margin: '0 0 12px', fontSize: 13, color: '#475569', lineHeight: 1.5 }}>
          Temporary password for <strong>@{username}</strong> ({role}). It is <strong>not saved on the server in plaintext</strong> and will never be shown again. The user will be forced to change it on first login.
        </p>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 10,
            padding: '12px 14px',
            borderRadius: 10,
            background: '#F8FAFC',
            border: '1px solid #CBD5E1',
            marginBottom: 14,
          }}
        >
          <code data-testid="onetime-password-value" style={{ fontSize: 15, fontWeight: 800, color: '#0F172A', wordBreak: 'break-all' }}>
            {secretValue}
          </code>
          <button
            type="button"
            onClick={handleCopy}
            style={{
              padding: '6px 12px',
              borderRadius: 8,
              border: '1px solid #CBD5E1',
              background: copied ? '#DCFCE7' : '#FFFFFF',
              color: copied ? '#166534' : '#0F172A',
              fontWeight: 800,
              fontSize: 12,
              cursor: 'pointer',
              flexShrink: 0,
            }}
          >
            {copied ? '✓ Copied' : 'Copy'}
          </button>
        </div>

        <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, fontWeight: 700, color: '#0F172A', marginBottom: 16, cursor: 'pointer' }}>
          <input
            type="checkbox"
            checked={ackStored}
            onChange={(e) => setAckStored(e.target.checked)}
          />
          <span>I have copied and safely handed this temporary password to the account owner.</span>
        </label>

        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="button"
            disabled={!ackStored}
            onClick={onClose}
            style={{
              padding: '9px 18px',
              borderRadius: 8,
              border: 'none',
              background: '#1E40AF',
              color: '#FFFFFF',
              fontWeight: 800,
              cursor: ackStored ? 'pointer' : 'not-allowed',
              opacity: ackStored ? 1 : 0.45,
            }}
          >
            Done &amp; Clear from Screen
          </button>
        </div>
      </div>
    </div>
  );
}

export function EmptyState({ icon = '📭', title, description, actionLabel = '', onAction }) {
  return (
    <div
      style={{
        padding: '28px 20px',
        borderRadius: 14,
        border: '1px dashed #CBD5E1',
        background: '#F8FAFC',
        textAlign: 'center',
      }}
    >
      <div aria-hidden="true" style={{ fontSize: 28, marginBottom: 6 }}>{icon}</div>
      <div style={{ fontSize: 14, fontWeight: 800, color: '#0F172A', marginBottom: 4 }}>{title}</div>
      {description && <div style={{ fontSize: 12.5, color: '#64748B', maxWidth: 460, margin: '0 auto 12px' }}>{description}</div>}
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          style={{
            padding: '7px 14px',
            borderRadius: 8,
            border: '1px solid #1E40AF',
            background: '#EFF6FF',
            color: '#1E40AF',
            fontWeight: 800,
            fontSize: 12.5,
            cursor: 'pointer',
          }}
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function LoadingSkeleton({ rows = 3 }) {
  return (
    <div aria-busy="true" aria-label="Loading content" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {Array.from({ length: rows }).map((_, i) => (
        <div
          key={i}
          style={{
            height: 44,
            borderRadius: 10,
            background: 'linear-gradient(90deg, #F1F5F9 25%, #E2E8F0 50%, #F1F5F9 75%)',
            backgroundSize: '200% 100%',
            animation: 'fadeSlideIn 0.8s ease infinite alternate',
          }}
        />
      ))}
    </div>
  );
}
