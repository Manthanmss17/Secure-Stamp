import React, { useMemo, useState } from 'react';
import toast from 'react-hot-toast';
import { api, setSessionTransitioning } from '../../shared/api';
import { evaluatePasswordPolicy } from '../../shared/security/passwordPolicy';
import { ApiErrorAlert, StatusPill } from '../../shared/ui/FeedbackUi';

export default function ChangePasswordScreen({
  user,
  forced = false,
  onCompleted,
  onCancel,
  onLogout,
}) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorObj, setErrorObj] = useState(null);

  const policy = useMemo(
    () => evaluatePasswordPolicy(newPassword, { username: user?.id || user?.username || '', currentPassword }),
    [newPassword, user, currentPassword]
  );
  const matchesConfirm = Boolean(newPassword) && newPassword === confirmPassword;
  const canSubmit = !submitting && Boolean(currentPassword) && policy.valid && matchesConfirm;

  const _reauthenticateFreshSession = async (nextPassword) => {
    const uname = (user?.username || user?.id || '').trim();
    if (!uname) return null;
    if (user?.role === 'institute_admin') {
      return api.instituteAdminLogin(uname, nextPassword);
    }
    if (user?.role === 'operator') {
      return api.operatorLogin(uname, nextPassword);
    }
    if (user?.role === 'teacher') {
      return api.teacherLogin(uname, nextPassword);
    }
    return api.coeLogin(uname, nextPassword);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setErrorObj(null);
    if (!policy.valid) {
      setErrorObj('Please satisfy every password rule before submitting.');
      return;
    }
    if (!matchesConfirm) {
      setErrorObj('New password and confirmation do not match.');
      return;
    }
    setSubmitting(true);
    setSessionTransitioning(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      const nextPwCopy = newPassword;
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      await _reauthenticateFreshSession(nextPwCopy);
      toast.success('Password updated cleanly. Session refreshed.');
      onCompleted?.();
    } catch (err) {
      setErrorObj(err);
    } finally {
      setSessionTransitioning(false);
      setSubmitting(false);
    }
  };

  const ruleRows = [
    { ok: policy.checks.minLength, label: 'At least 12 non-whitespace characters' },
    { ok: policy.checks.noUsername, label: `Does not contain username (@${user?.id || user?.username || 'user'})` },
    { ok: policy.checks.noPilotPattern, label: "Does not contain reserved 'pilot' word" },
    { ok: policy.checks.notCommonDefault, label: 'Not a known weak/default password' },
    { ok: policy.checks.differsFromCurrent, label: 'Differs from current password' },
    { ok: matchesConfirm, label: 'Confirmation matches new password' },
  ];

  return (
    <div
      style={{
        minHeight: forced ? '100vh' : 'auto',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: forced ? 24 : 0,
        background: forced ? 'var(--paper)' : 'transparent',
      }}
    >
      <div
        role={forced ? 'main' : 'dialog'}
        aria-modal={forced ? undefined : 'true'}
        aria-labelledby="ss-chgpwd-title"
        style={{
          width: '100%',
          maxWidth: 500,
          background: '#FFFFFF',
          borderRadius: 6,
          border: forced ? '2px solid #92400E' : '2px solid #172554',
          padding: 24,
          boxShadow: '6px 6px 0 #172554',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, marginBottom: 14, borderBottom: '3px double #172554', paddingBottom: 12 }}>
          <div>
            <StatusPill
              variant={forced ? 'warn' : 'neutral'}
              label={forced ? 'FIRST-LOGIN PASSWORD CHANGE REQUIRED' : 'UPDATE PASSWORD'}
            />
            <h2 id="ss-chgpwd-title" style={{ margin: '10px 0 4px', fontSize: 20, fontWeight: 700, color: '#172554', fontFamily: 'var(--font-display)' }}>
              Set Your Personal Account Password
            </h2>
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--muted)' }}>
              Signed in as <strong className="docket-mono">@{user?.id || user?.username}</strong> ({user?.academicRole || user?.role}). All prior temporary tokens are invalidated when you save.
            </p>
          </div>
          {forced && onLogout && (
            <button
              type="button"
              onClick={onLogout}
              style={{
                padding: '6px 10px',
                borderRadius: 4,
                border: '1px solid #6B7391',
                background: '#FFFFFF',
                color: '#172554',
                fontWeight: 700,
                fontSize: 12,
                cursor: 'pointer',
              }}
            >
              Sign Out
            </button>
          )}
        </div>

        {errorObj && (
          <div style={{ marginBottom: 14 }}>
            <ApiErrorAlert error={errorObj} onDismiss={() => setErrorObj(null)} onRateLimitDone={() => setErrorObj(null)} />
          </div>
        )}

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div>
            <label htmlFor="ss-cur-pw" className="input-label" style={{ display: 'block', marginBottom: 4 }}>
              Current / Temporary Password
            </label>
            <input
              id="ss-cur-pw"
              className="inp"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
            />
          </div>

          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
              <label htmlFor="ss-new-pw" className="input-label">New Password</label>
              <StatusPill
                variant={policy.strength === 'Strong' ? 'ok' : policy.strength === 'Fair' ? 'warn' : 'danger'}
                label={`Strength: ${policy.strength}`}
              />
            </div>
            <input
              id="ss-new-pw"
              className="inp"
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
            />
          </div>

          <div>
            <label htmlFor="ss-conf-pw" className="input-label" style={{ display: 'block', marginBottom: 4 }}>
              Confirm New Password
            </label>
            <input
              id="ss-conf-pw"
              className="inp"
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
            />
          </div>

          <ul
            aria-label="Password policy checklist"
            style={{
              listStyle: 'none',
              margin: 0,
              padding: '10px 12px',
              borderRadius: 4,
              background: '#FAF9F5',
              border: '1px solid #B9BED0',
              fontSize: 12,
              display: 'flex',
              flexDirection: 'column',
              gap: 5,
            }}
          >
            {ruleRows.map((r) => (
              <li key={r.label} style={{ color: r.ok ? '#166534' : '#4B5575', fontWeight: r.ok ? 700 : 400 }}>
                <span aria-hidden="true">{r.ok ? '✓ ' : '○ '}</span>
                {r.label}
              </li>
            ))}
          </ul>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 4 }}>
            {!forced && onCancel && (
              <button
                type="button"
                onClick={onCancel}
                disabled={submitting}
                style={{
                  padding: '9px 14px',
                  borderRadius: 4,
                  border: '1px solid #6B7391',
                  background: '#FFFFFF',
                  color: '#172554',
                  fontWeight: 700,
                  cursor: 'pointer',
                }}
              >
                Cancel
              </button>
            )}
            <button
              type="submit"
              disabled={!canSubmit}
              className="btn btn-primary"
              style={{
                padding: '10px 18px',
                fontWeight: 800,
                opacity: canSubmit ? 1 : 0.5,
                cursor: canSubmit ? 'pointer' : 'not-allowed',
              }}
            >
              {submitting ? 'Updating Password...' : 'Save New Password & Continue'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
