import React, { useState, useEffect, useCallback } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';
import { normalizeThrownError } from '../../shared/api/errorMapper';
import { ApiErrorAlert, StatusPill } from '../../shared/ui/FeedbackUi';
import SvgQrCode from '../../shared/ui/SvgQrCode';

function formatRemaining(secs) {
  const s = Math.max(0, Number(secs) || 0);
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
}

export default function StationSetupWizard({ user, serverOnline, onStationStateChange }) {
  const [info, setInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [errorObj, setErrorObj] = useState(null);
  const [stationIdInput, setStationIdInput] = useState('sta-pilot-01');
  const [setupPassphrase, setSetupPassphrase] = useState('');
  const [setupConfirm, setSetupConfirm] = useState('');
  const [forceOverwrite, setForceOverwrite] = useState(false);
  const [setupBusy, setSetupBusy] = useState(false);

  const [unlockPassphrase, setUnlockPassphrase] = useState('');
  const [unlockBusy, setUnlockBusy] = useState(false);
  const [lockBusy, setLockBusy] = useState(false);
  const [showQr, setShowQr] = useState(false);

  const operatorUsername = String(user?.username || user?.id || '').trim().toLowerCase();

  const loadLocalInfo = useCallback(async () => {
    setLoading(true);
    setErrorObj(null);
    try {
      const res = await api.getStationLocalInfo();
      setInfo(res);
      onStationStateChange?.(res);
    } catch (err) {
      setErrorObj(normalizeThrownError(err, {
        fallbackAction: 'Ensure the local Print Station Agent (127.0.0.1:8001) is running.',
      }));
    } finally {
      setLoading(false);
    }
  }, [onStationStateChange]);

  useEffect(() => {
    loadLocalInfo();
  }, [loadLocalInfo]);

  useEffect(() => {
    if (!info?.unlocked) return undefined;
    const id = setInterval(() => {
      setInfo(prev => {
        if (!prev?.unlocked) return prev;
        const nextRem = Math.max(0, (Number(prev.seconds_remaining) || 0) - 1);
        if (nextRem === 0) {
          loadLocalInfo();
        }
        return { ...prev, seconds_remaining: nextRem };
      });
    }, 1000);
    return () => clearInterval(id);
  }, [info?.unlocked, loadLocalInfo]);

  const handleGenerateKeys = async (e) => {
    e.preventDefault();
    setErrorObj(null);
    if (!stationIdInput.trim()) {
      toast.error('Enter a station ID (for example sta-pilot-01).');
      return;
    }
    if (setupPassphrase.length < 8) {
      toast.error('Station passphrase must be at least 8 characters.');
      return;
    }
    if (setupPassphrase !== setupConfirm) {
      toast.error('Station passphrases do not match.');
      return;
    }
    setSetupBusy(true);
    try {
      const res = await api.setupLocalStation({
        station_id: stationIdInput.trim().toLowerCase(),
        operator_username: operatorUsername,
        passphrase: setupPassphrase,
        force: forceOverwrite,
      });
      setSetupPassphrase('');
      setSetupConfirm('');
      setForceOverwrite(false);
      setInfo(res);
      onStationStateChange?.(res);
      toast.success(`Station ${res.station_id} keys generated locally! Unlock below and hand off the public bundle to COE.`);
    } catch (err) {
      const mapped = normalizeThrownError(err);
      setErrorObj(mapped);
      toast.error(mapped.message);
    } finally {
      setSetupBusy(false);
    }
  };

  const handleUnlock = async (e) => {
    e.preventDefault();
    setErrorObj(null);
    if (!unlockPassphrase) {
      toast.error('Enter your station passphrase.');
      return;
    }
    setUnlockBusy(true);
    try {
      await api.unlockStationSession({
        passphrase: unlockPassphrase,
        station_id: info?.station_id || null,
      });
      setUnlockPassphrase('');
      toast.success('Station unlocked in volatile RAM (idle timeout active).');
      await loadLocalInfo();
    } catch (err) {
      const mapped = normalizeThrownError(err);
      setErrorObj(mapped);
      toast.error(mapped.message);
    } finally {
      setUnlockBusy(false);
    }
  };

  const handleLock = async () => {
    setLockBusy(true);
    try {
      await api.lockStationSession();
      toast.success('Station locked and private keys scrubbed from RAM.');
      await loadLocalInfo();
    } catch (err) {
      toast.error(err.message || 'Failed locking station');
    } finally {
      setLockBusy(false);
    }
  };

  const bundleJson = info?.public_bundle ? JSON.stringify(info.public_bundle, null, 2) : '';

  const handleDownloadPubBundle = () => {
    if (!bundleJson || !info?.station_id) return;
    const blob = new Blob([bundleJson], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${info.station_id}.pub.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    toast.success(`Downloaded ${info.station_id}.pub.json`);
  };

  const handleCopyText = async (txt, label) => {
    try {
      await navigator.clipboard.writeText(txt);
      toast.success(`Copied ${label}`);
    } catch {
      toast.error(`Clipboard unavailable — copy ${label} manually.`);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{
        background: '#EFF6FF',
        border: '1px solid #BFDBFE',
        borderRadius: 14,
        padding: '14px 18px',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: 10,
      }}>
        <div>
          <div style={{ fontSize: 14.5, fontWeight: 800, color: '#1E3A8A' }}>
            🔐 Desktop Station Cryptography &amp; Passphrase Session
          </div>
          <div style={{ fontSize: 12, color: '#334155', marginTop: 2 }}>
            ML-KEM-768 + Ed25519 private keys are generated on this station only, wrapped under your passphrase, and
            held exclusively inside <code>station_agent</code> RAM while unlocked (auto-locked after {Math.round((info?.idle_timeout_seconds || 900) / 60)} min idle or Lock/Logout).
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {info?.station_configured ? (
            <StatusPill
              tone={info?.unlocked ? 'success' : 'warning'}
              label={info?.unlocked ? `UNLOCKED (${formatRemaining(info.seconds_remaining)})` : 'LOCKED IN KEYSTORE'}
            />
          ) : (
            <StatusPill tone="neutral" label="NOT CONFIGURED" />
          )}
          <button
            type="button"
            className="btn btn-ghost"
            onClick={loadLocalInfo}
            disabled={loading}
            style={{ fontSize: 12, padding: '6px 10px', border: '1px solid #93C5FD', borderRadius: 8 }}
          >
            {loading ? '↻' : '↻ Refresh'}
          </button>
        </div>
      </div>

      {errorObj && <ApiErrorAlert error={errorObj} onDismiss={() => setErrorObj(null)} />}

      {/* ── SESSION UNLOCK / LOCK CARD WHEN CONFIGURED ── */}
      {info?.station_configured && (
        <div style={{
          background: '#FFFFFF',
          border: `1.5px solid ${info.unlocked ? '#10B981' : '#F59E0B'}`,
          borderRadius: 16,
          padding: '18px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                Station <span className="mono">{info.station_id}</span> Session Custody
              </h3>
              <div style={{ fontSize: 12, color: '#64748B', marginTop: 2 }}>
                {info.unlocked
                  ? `Private keys are unlocked in station RAM (${formatRemaining(info.seconds_remaining)} idle timer remaining). Click Lock when stepping away.`
                  : 'Station keystore is currently LOCKED. Unlock once per shift to sign station challenges and unwrap jobs.'}
              </div>
            </div>
            {info.unlocked && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleLock}
                disabled={lockBusy}
                style={{ background: '#DC2626', color: '#FFFFFF', fontWeight: 800, fontSize: 12.5, padding: '8px 16px', borderRadius: 10 }}
              >
                {lockBusy ? 'Locking...' : '🔒 Lock Station Now (Wipe RAM)'}
              </button>
            )}
          </div>

          {!info.unlocked && (
            <form onSubmit={handleUnlock} style={{ display: 'flex', alignItems: 'flex-end', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ flex: '1 1 240px', maxWidth: 340 }}>
                <label className="input-label" htmlFor="station-unlock-pass" style={{ fontSize: 12, fontWeight: 700 }}>
                  Station Key Passphrase
                </label>
                <input
                  id="station-unlock-pass"
                  type="password"
                  className="inp"
                  value={unlockPassphrase}
                  onChange={(e) => setUnlockPassphrase(e.target.value)}
                  placeholder="Enter local station wrapping passphrase"
                  required
                  style={{ width: '100%', padding: '8px 10px', borderRadius: 8, border: '1px solid #CBD5E1' }}
                />
              </div>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={unlockBusy}
                style={{ padding: '9px 18px', fontSize: 13, fontWeight: 800, borderRadius: 10 }}
              >
                {unlockBusy ? 'Unlocking...' : '🔓 Unlock Station Session'}
              </button>
            </form>
          )}
        </div>
      )}

      {/* ── PUBLIC BUNDLE & OUT-OF-BAND HANDOFF ── */}
      {info?.station_configured && (
        <div style={{
          background: '#FFFFFF',
          border: '1px solid #E2E8F0',
          borderRadius: 16,
          padding: '18px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}>
          <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
            Out-of-Band Verification &amp; Public Bundle Handoff
          </h3>
          <div style={{ fontSize: 12, color: '#475569' }}>
            Read this 64-character SHA-256 fingerprint aloud to the second approver after COE submits the public bundle:
          </div>
          <div style={{
            background: '#0F172A',
            color: '#34D399',
            borderRadius: 10,
            padding: '12px 14px',
            fontFamily: 'monospace',
            fontSize: 14,
            fontWeight: 800,
            letterSpacing: '0.06em',
            wordBreak: 'break-all',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}>
            <span>{info.fingerprint_sha256}</span>
            <button
              type="button"
              onClick={() => handleCopyText(info.fingerprint_sha256, 'SHA-256 fingerprint')}
              style={{ padding: '5px 10px', borderRadius: 6, background: '#1E293B', color: '#E2E8F0', border: '1px solid #475569', fontSize: 11.5, cursor: 'pointer' }}
            >
              Copy Fingerprint
            </button>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => handleCopyText(bundleJson, 'public bundle JSON')}
              style={{ padding: '8px 14px', fontSize: 12.5, fontWeight: 700, borderRadius: 8 }}
            >
              📋 Copy Public Bundle JSON
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={handleDownloadPubBundle}
              style={{ padding: '8px 14px', fontSize: 12.5, fontWeight: 700, borderRadius: 8, border: '1px solid #CBD5E1' }}
            >
              💾 Download {info.station_id}.pub.json
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => setShowQr(v => !v)}
              style={{ padding: '8px 14px', fontSize: 12.5, fontWeight: 700, borderRadius: 8, border: '1px solid #CBD5E1' }}
            >
              {showQr ? 'Hide SVG QR' : '📱 Show Public Bundle SVG QR'}
            </button>
          </div>

          {showQr && (
            <div style={{ paddingTop: 6 }}>
              <SvgQrCode value={JSON.stringify(info.public_bundle)} label={`Station ${info.station_id} public bundle QR`} />
            </div>
          )}

          {!serverOnline && (
            <div style={{ fontSize: 12, color: '#B45309' }}>
              ⚠️ Cloud queue is currently offline; export your public bundle now and have COE propose it once connected.
            </div>
          )}
        </div>
      )}

      {/* ── SET UP / ROTATE LOCAL STATION KEYS FORM ── */}
      <form
        onSubmit={handleGenerateKeys}
        style={{
          background: '#FFFFFF',
          border: '1px solid #E2E8F0',
          borderRadius: 16,
          padding: '18px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}
      >
        <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
          {info?.station_configured ? 'Rotate / Re-Initialize Local Station Keypair' : 'Set Up This Print Station (First-Time Key Generation)'}
        </h3>
        <div style={{ fontSize: 12, color: '#64748B' }}>
          Generates an ML-KEM-768 encryption keypair and Ed25519 station identity keypair outside the repository folder for <strong>@{operatorUsername || 'operator'}</strong>.
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 10 }}>
          <div>
            <label className="input-label" htmlFor="setup-station-id" style={{ fontSize: 12, fontWeight: 700 }}>
              Station ID *
            </label>
            <input
              id="setup-station-id"
              type="text"
              className="inp mono"
              value={stationIdInput}
              onChange={(e) => setStationIdInput(e.target.value)}
              placeholder="sta-pilot-01"
              required
              style={{ width: '100%', padding: '8px 10px', borderRadius: 8, border: '1px solid #CBD5E1' }}
            />
          </div>
          <div>
            <label className="input-label" htmlFor="setup-passphrase" style={{ fontSize: 12, fontWeight: 700 }}>
              Key Wrapping Passphrase (min 8 chars) *
            </label>
            <input
              id="setup-passphrase"
              type="password"
              className="inp"
              value={setupPassphrase}
              onChange={(e) => setSetupPassphrase(e.target.value)}
              placeholder="Choose a strong station passphrase"
              required
              minLength={8}
              style={{ width: '100%', padding: '8px 10px', borderRadius: 8, border: '1px solid #CBD5E1' }}
            />
          </div>
          <div>
            <label className="input-label" htmlFor="setup-passphrase-confirm" style={{ fontSize: 12, fontWeight: 700 }}>
              Confirm Passphrase *
            </label>
            <input
              id="setup-passphrase-confirm"
              type="password"
              className="inp"
              value={setupConfirm}
              onChange={(e) => setSetupConfirm(e.target.value)}
              placeholder="Re-enter station passphrase"
              required
              minLength={8}
              style={{ width: '100%', padding: '8px 10px', borderRadius: 8, border: '1px solid #CBD5E1' }}
            />
          </div>
        </div>

        {info?.station_configured && (
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, fontWeight: 700, color: '#B45309' }}>
            <input
              type="checkbox"
              checked={forceOverwrite}
              onChange={(e) => setForceOverwrite(e.target.checked)}
            />
            Overwrite existing local station key files (requires new COE proposal + second-person approval)
          </label>
        )}

        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={setupBusy || (info?.station_configured && !forceOverwrite)}
            style={{ padding: '9px 18px', fontSize: 13, fontWeight: 800, borderRadius: 10 }}
          >
            {setupBusy ? 'Generating Keys Locally...' : '🔑 Generate Station Keys on This PC'}
          </button>
        </div>
      </form>
    </div>
  );
}
