import React, { useState, useEffect, useCallback } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Lightbulb,
  Lock,
  RefreshCw,
  Send,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';
import { normalizeThrownError } from '../../shared/api/errorMapper';
import {
  StatusPill,
  ApiErrorAlert,
  EmptyState,
  LoadingSkeleton,
} from '../../shared/ui/FeedbackUi';
import {
  parseStationPublicBundle,
  compareFingerprints,
  normalizeFingerprintHex,
} from '../../shared/security/stationBundle';

const STATUS_BADGE = {
  ACTIVE: { tone: 'success', label: 'ACTIVE' },
  PENDING_APPROVAL: { tone: 'warning', label: 'PENDING APPROVAL' },
  REJECTED: { tone: 'danger', label: 'REJECTED' },
  REVOKED: { tone: 'danger', label: 'REVOKED' },
  EXPIRED: { tone: 'danger', label: 'EXPIRED' },
};

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

export default function StationsTab({ currentUser, serverOnline, addLog }) {
  const [stations, setStations] = useState([]);
  const [operators, setOperators] = useState([]);
  const [coverage, setCoverage] = useState(null);
  const [loading, setLoading] = useState(true);
  const [errorObj, setErrorObj] = useState(null);

  // Proposal form state (paste JSON / file upload / individual fields)
  const [bundleJsonText, setBundleJsonText] = useState('');
  const [stationId, setStationId] = useState('');
  const [operatorUsername, setOperatorUsername] = useState('');
  const [mlkemPubB64, setMlkemPubB64] = useState('');
  const [authPubB64, setAuthPubB64] = useState('');
  const [parsedFingerprint, setParsedFingerprint] = useState('');
  const [bundleParseErr, setBundleParseErr] = useState('');
  const [proposing, setProposing] = useState(false);

  // Pending approval verification drawer
  const [approveTarget, setApproveTarget] = useState(null);
  const [typedFingerprint, setTypedFingerprint] = useState('');
  const [approvePassword, setApprovePassword] = useState('');
  const [approveBusy, setApproveBusy] = useState(false);

  // Reject / Revoke modal state
  const [actionTarget, setActionTarget] = useState(null); // { mode: 'reject' | 'revoke', station }
  const [actionReason, setActionReason] = useState('');
  const [actionPassword, setActionPassword] = useState('');
  const [actionBusy, setActionBusy] = useState(false);

  const actorUsername = String(currentUser?.id || currentUser?.username || '').trim().toLowerCase();

  const loadStationsAndOps = useCallback(async () => {
    if (!serverOnline) return;
    setLoading(true);
    setErrorObj(null);
    try {
      const [stRes, opRes, covRes] = await Promise.all([
        api.listStations(false),
        api.listOperators().catch(() => ({ operators: [] })),
        api.getStationEnvelopeCoverage().catch(() => null),
      ]);
      setStations(stRes?.stations || []);
      setOperators((opRes?.operators || []).filter(o => o.active));
      setCoverage(covRes);
    } catch (err) {
      setErrorObj(normalizeThrownError(err));
    } finally {
      setLoading(false);
    }
  }, [serverOnline]);

  useEffect(() => {
    loadStationsAndOps();
  }, [loadStationsAndOps]);

  const applyParsedBundle = (rawText) => {
    setBundleJsonText(rawText);
    const res = parseStationPublicBundle(rawText);
    if (!res.ok) {
      setBundleParseErr(res.error);
      setParsedFingerprint('');
      return;
    }
    setBundleParseErr('');
    setStationId(res.bundle.station_id);
    if (res.bundle.operator_username) {
      setOperatorUsername(res.bundle.operator_username);
    }
    setMlkemPubB64(res.bundle.mlkem_public_key_b64);
    setAuthPubB64(res.bundle.station_auth_pubkey_b64 || '');
    setParsedFingerprint(res.bundle.fingerprint_sha256 || '');
  };

  const handleBundleFileUpload = async (e) => {
    const file = e.target?.files?.[0];
    if (!file) return;
    try {
      const txt = await file.text();
      applyParsedBundle(txt);
      toast.success(`Loaded public bundle from ${file.name}`);
    } catch {
      toast.error('Failed reading bundle file');
    } finally {
      e.target.value = '';
    }
  };

  const handlePropose = async (e) => {
    e.preventDefault();
    setErrorObj(null);
    const check = parseStationPublicBundle({
      station_id: stationId,
      operator_username: operatorUsername,
      mlkem_public_key_b64: mlkemPubB64,
      station_auth_pubkey_b64: authPubB64,
      fingerprint_sha256: parsedFingerprint,
    });
    if (!check.ok) {
      setBundleParseErr(check.error);
      return;
    }
    setProposing(true);
    try {
      const res = await api.proposeStation({
        station_id: check.bundle.station_id,
        operator_username: check.bundle.operator_username || undefined,
        mlkem_public_key_b64: check.bundle.mlkem_public_key_b64,
        station_auth_pubkey_b64: check.bundle.station_auth_pubkey_b64 || undefined,
      });
      const st = res?.station;
      toast.success(`Station ${st?.station_id || check.bundle.station_id} proposed (awaiting second approver)`);
      addLog?.('SECURITY', `Proposed station ${check.bundle.station_id} (fingerprint ${st?.fingerprint_sha256 || 'computed'})`);
      setBundleJsonText('');
      setStationId('');
      setOperatorUsername('');
      setMlkemPubB64('');
      setAuthPubB64('');
      setParsedFingerprint('');
      await loadStationsAndOps();
    } catch (err) {
      const mapped = normalizeThrownError(err);
      setErrorObj(mapped);
      toast.error(mapped.message);
    } finally {
      setProposing(false);
    }
  };

  const fpCompare = approveTarget
    ? compareFingerprints(approveTarget.fingerprint_sha256 || '', typedFingerprint)
    : null;

  const handleApproveSubmit = async (e) => {
    e.preventDefault();
    if (!approveTarget) return;
    if (!fpCompare?.matched) {
      toast.error('Typed SHA-256 fingerprint does not match the 64-hex station digest.');
      return;
    }
    if (!approvePassword.trim()) {
      toast.error('Re-enter your account password to confirm approval.');
      return;
    }
    setApproveBusy(true);
    setErrorObj(null);
    try {
      const res = await api.approveStation(approveTarget.station_id, {
        fingerprint_sha256: normalizeFingerprintHex(typedFingerprint),
        password: approvePassword,
      });
      toast.success(`Station ${res?.station?.station_id || approveTarget.station_id} is now ACTIVE!`);
      addLog?.('SECURITY', `Approved print station ${approveTarget.station_id} as @${actorUsername}`);
      setApproveTarget(null);
      setTypedFingerprint('');
      setApprovePassword('');
      await loadStationsAndOps();
    } catch (err) {
      const mapped = normalizeThrownError(err);
      setErrorObj(mapped);
      toast.error(mapped.message);
    } finally {
      setApproveBusy(false);
    }
  };

  const handleRejectOrRevokeSubmit = async (e) => {
    e.preventDefault();
    if (!actionTarget) return;
    const isReject = actionTarget.mode === 'reject';
    if (isReject && actionReason.trim().length < 5) {
      toast.error('Enter a rejection reason (at least 5 characters).');
      return;
    }
    if (!actionPassword.trim()) {
      toast.error('Re-enter your account password to confirm.');
      return;
    }
    setActionBusy(true);
    setErrorObj(null);
    try {
      const sid = actionTarget.station.station_id;
      if (isReject) {
        await api.rejectStation(sid, { reason: actionReason.trim(), password: actionPassword });
        toast.success(`Rejected station proposal ${sid}`);
        addLog?.('SECURITY', `Rejected print station proposal ${sid}: ${actionReason.trim()}`);
      } else {
        await api.revokeStation(sid, { reason: actionReason.trim(), password: actionPassword });
        toast.success(`Revoked station ${sid}`);
        addLog?.('SECURITY', `Revoked print station ${sid}: ${actionReason.trim() || 'COE revoke'}`);
      }
      setActionTarget(null);
      setActionReason('');
      setActionPassword('');
      await loadStationsAndOps();
    } catch (err) {
      const mapped = normalizeThrownError(err);
      setErrorObj(mapped);
      toast.error(mapped.message);
    } finally {
      setActionBusy(false);
    }
  };

  const pendingStations = stations.filter(s => String(s.status || '').toUpperCase() === 'PENDING_APPROVAL');
  const registryStations = stations.filter(s => String(s.status || '').toUpperCase() !== 'PENDING_APPROVAL');
  const activeDuplicateMatch = (() => {
    const cleanId = stationId.trim().toLowerCase();
    const cleanPk = mlkemPubB64.trim();
    const cleanFp = parsedFingerprint.trim().toLowerCase();
    if (!cleanId && !cleanPk && !cleanFp) return null;
    return stations.find((s) => {
      if (String(s.status || '').toUpperCase() !== 'ACTIVE') return false;
      if (cleanId && String(s.station_id || '').trim().toLowerCase() === cleanId) return true;
      if (cleanFp && String(s.fingerprint_sha256 || '').trim().toLowerCase() === cleanFp) return true;
      if (cleanPk && String(s.mlkem_public_key_b64 || '').trim() === cleanPk) return true;
      return false;
    }) || null;
  })();

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Two-person PKI trust explanation banner */}
      <div style={{
        background: 'var(--paper-elevated)',
        border: '1px solid var(--ink)',
        borderTop: '3px double var(--ink)',
        borderRadius: 6,
        padding: '14px 18px',
        display: 'flex',
        flexDirection: 'column',
        gap: 6,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <div style={{ fontSize: 15.5, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Lock size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>Print Station Enrollment &amp; Two-Person Key Approval</span>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={loadStationsAndOps}
            disabled={loading || !serverOnline}
            style={{ fontSize: 12, fontWeight: 700, padding: '6px 12px', border: '1px solid var(--field-border)', borderRadius: 4 }}
          >
            <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
            <span>{loading ? 'Refreshing...' : 'Refresh Stations'}</span>
          </button>
        </div>
        <div style={{ fontSize: 12.5, color: 'var(--ink)', lineHeight: 1.5 }}>
          Private keys never leave the Print Station. Propose only the exported public bundle (<code className="docket-mono">.pub.json</code>), then a
          <strong> different</strong> COE / Institute Admin reviewer must read the 64-character SHA-256 fingerprint off the station console,
          type it in full, and re-enter their password within <strong>24 hours</strong>.
        </div>
        <div className="docket-mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
          Signed in as <strong>@{actorUsername || 'coe'}</strong> · Future hardening: dedicated <code>STATION_APPROVER</code> permission &amp; college-LAN IP restriction at proxy.
        </div>
      </div>

      {errorObj && <ApiErrorAlert error={errorObj} onDismiss={() => setErrorObj(null)} />}

      {coverage?.backup_station_recommended && (
        <div style={{
          background: 'var(--warning-tint)',
          border: '1px solid var(--warning)',
          borderRadius: 4,
          padding: '10px 14px',
          fontSize: 12.5,
          color: 'var(--warning)',
          display: 'flex',
          alignItems: 'flex-start',
          gap: 8,
        }}>
          <Lightbulb size={15} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <span>
            <strong>Recommended Rule — Add a Backup Station:</strong> Only <strong>1</strong> print station is currently active. Enroll and approve a second healthy station so exams can still print and old keys can be re-wrapped if one PC fails or is replaced.
          </span>
        </div>
      )}

      {coverage?.needs_rewrap && (
        <div style={{
          background: 'var(--stamp-tint)',
          border: '1.5px solid var(--stamp)',
          borderRadius: 4,
          padding: '12px 16px',
          fontSize: 12.5,
          color: 'var(--stamp)',
          display: 'flex',
          flexDirection: 'column',
          gap: 6,
        }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 7 }}>
            <AlertTriangle size={15} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <span>
              <strong>Option A Re-Wrap Needed:</strong> One or more newly activated stations are missing encrypted envelopes for older questions. Run this command from an already-authorized ACTIVE station PC to re-wrap existing questions for all active stations:
            </span>
          </div>
          <code className="docket-mono" style={{ fontSize: 11, background: '#FFFFFF', border: '1px solid var(--stamp)', borderRadius: 4, padding: '6px 8px', wordBreak: 'break-all', color: 'var(--ink)' }}>
            {coverage.rewrap_command}
          </code>
        </div>
      )}

      {/* ── SECTION A: PROPOSE NEW STATION PUBLIC KEY ── */}
      <form
        onSubmit={handlePropose}
        style={{
          background: '#FFFFFF',
          border: '1px solid var(--rule)',
          borderRadius: 6,
          padding: '18px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>
              1. Propose Station Public Key Bundle
            </h3>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>
              Upload a <code className="docket-mono">.pub.json</code> exported from the Desktop Print Operator &ldquo;Set Up This Station&rdquo; screen or paste JSON below.
            </div>
          </div>
          <label
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              padding: '7px 12px',
              borderRadius: 4,
              border: '1px solid var(--field-border)',
              background: 'var(--paper-elevated)',
              color: 'var(--ink)',
              fontSize: 12,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            <Upload size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>Upload .pub.json</span>
            <input
              type="file"
              accept=".json,.pub.json,application/json"
              onChange={handleBundleFileUpload}
              style={{ display: 'none' }}
            />
          </label>
        </div>

        <div>
          <label className="input-label" htmlFor="station-bundle-json" style={{ fontSize: 12, fontWeight: 700 }}>
            Paste Public Bundle JSON
          </label>
          <textarea
            id="station-bundle-json"
            rows={3}
            className="inp docket-mono"
            value={bundleJsonText}
            onChange={(e) => applyParsedBundle(e.target.value)}
            placeholder='{"station_id":"sta-pilot-01","operator_username":"pilot-operator-1","mlkem_public_key_b64":"...","station_auth_pubkey_b64":"..."}'
            style={{ width: '100%', fontSize: 11.5, padding: '8px 10px', borderRadius: 4 }}
          />
          {bundleParseErr && (
            <div style={{ marginTop: 6, fontSize: 12, fontWeight: 700, color: 'var(--stamp)', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <AlertTriangle size={13} strokeWidth={1.75} aria-hidden="true" />
              <span>{bundleParseErr}</span>
            </div>
          )}
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
          <div>
            <label className="input-label" htmlFor="station-prop-id" style={{ fontSize: 12, fontWeight: 700 }}>
              Station ID *
            </label>
            <input
              id="station-prop-id"
              type="text"
              className="inp docket-mono"
              value={stationId}
              onChange={(e) => setStationId(e.target.value)}
              placeholder="sta-pilot-01"
              required
              style={{ width: '100%', fontSize: 12.5, padding: '8px 10px', borderRadius: 4 }}
            />
          </div>
          <div>
            <label className="input-label" htmlFor="station-prop-op" style={{ fontSize: 12, fontWeight: 700 }}>
              Assigned Print Operator
            </label>
            <input
              id="station-prop-op"
              type="text"
              list="station-operators-datalist"
              className="inp"
              value={operatorUsername}
              onChange={(e) => setOperatorUsername(e.target.value)}
              placeholder="pilot-operator-1"
              style={{ width: '100%', fontSize: 12.5, padding: '8px 10px', borderRadius: 4 }}
            />
            <datalist id="station-operators-datalist">
              {operators.map(op => (
                <option key={op.username} value={op.username}>
                  {op.full_name || op.username}
                </option>
              ))}
            </datalist>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 10 }}>
          <div>
            <label className="input-label" htmlFor="station-prop-mlkem" style={{ fontSize: 12, fontWeight: 700 }}>
              ML-KEM-768 Public Key (Base64) *
            </label>
            <input
              id="station-prop-mlkem"
              type="text"
              className="inp mono"
              value={mlkemPubB64}
              onChange={(e) => setMlkemPubB64(e.target.value)}
              placeholder="Base64 encoded 1184-byte ML-KEM-768 public key"
              required
              style={{ width: '100%', fontSize: 11.5, padding: '8px 10px', borderRadius: 4 }}
            />
          </div>
          <div>
            <label className="input-label" htmlFor="station-prop-ed25519" style={{ fontSize: 12, fontWeight: 700 }}>
              Station Ed25519 Identity Public Key (Base64)
            </label>
            <input
              id="station-prop-ed25519"
              type="text"
              className="inp docket-mono"
              value={authPubB64}
              onChange={(e) => setAuthPubB64(e.target.value)}
              placeholder="Base64 encoded 32-byte Ed25519 public key"
              style={{ width: '100%', fontSize: 11.5, padding: '8px 10px', borderRadius: 4 }}
            />
          </div>
        </div>

        {parsedFingerprint && (
          <div style={{ fontSize: 12, background: 'var(--paper-elevated)', border: '1px solid var(--rule)', borderRadius: 4, padding: '8px 12px' }}>
            <strong>Bundle SHA-256 Fingerprint:</strong>{' '}
            <code className="docket-mono">{parsedFingerprint}</code>
          </div>
        )}

        {activeDuplicateMatch && (
          <div
            role="alert"
            style={{
              fontSize: 12,
              fontWeight: 700,
              background: 'var(--stamp-tint)',
              border: '1.5px solid var(--stamp)',
              color: 'var(--stamp)',
              borderRadius: 4,
              padding: '8px 12px',
              display: 'flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <Ban size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>Station <code className="docket-mono">{activeDuplicateMatch.station_id}</code> is already <strong>ACTIVE</strong> and approved. Duplicate enrollment is blocked — revoke it first if you need to replace its keys.</span>
          </div>
        )}

        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={proposing || !serverOnline || !stationId.trim() || !mlkemPubB64.trim() || Boolean(activeDuplicateMatch)}
            style={{ padding: '9px 16px', fontSize: 13, fontWeight: 700, borderRadius: 4, background: 'var(--release-gradient)' }}
          >
            {activeDuplicateMatch ? <Ban size={14} strokeWidth={1.75} aria-hidden="true" /> : <Send size={14} strokeWidth={1.75} aria-hidden="true" />}
            <span>{proposing ? 'Proposing...' : activeDuplicateMatch ? 'Already Active' : 'Submit Enrollment Proposal'}</span>
          </button>
        </div>
      </form>

      {/* ── SECTION B: PENDING SECOND-PERSON APPROVALS ── */}
      <div style={{ background: '#FFFFFF', border: '1px solid var(--rule)', borderRadius: 6, padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>
          2. Pending Approvals ({pendingStations.length})
        </h3>
        {loading && stations.length === 0 ? (
          <LoadingSkeleton rows={2} />
        ) : pendingStations.length === 0 ? (
          <EmptyState icon="" title="No pending station proposals" description="Submitted station public bundles awaiting out-of-band fingerprint verification will appear here." />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {pendingStations.map((st) => {
              const isSelfProposer = String(st.enrolled_by || '').trim().toLowerCase() === actorUsername;
              const isExpired = Boolean(st.is_expired);
              return (
                <div
                  key={st.station_id}
                  style={{
                    border: `1.5px solid ${isExpired ? 'var(--stamp)' : 'var(--warning)'}`,
                    background: isExpired ? 'var(--stamp-tint)' : 'var(--warning-tint)',
                    borderRadius: 4,
                    padding: '14px 16px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <strong className="docket-mono" style={{ fontSize: 14, color: 'var(--ink)' }}>{st.station_id}</strong>
                      <StatusPill tone={isExpired ? 'danger' : 'warning'} label={isExpired ? 'EXPIRED (>24h)' : 'PENDING APPROVAL'} />
                      <span style={{ fontSize: 12, color: 'var(--muted)' }}>
                        Operator: <strong className="docket-mono">@{st.operator_username}</strong>
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={isSelfProposer || isExpired}
                        title={isSelfProposer ? 'Two-person rule: proposer cannot approve their own proposal.' : (isExpired ? 'Proposal expired after 24h; re-propose.' : 'Verify fingerprint & approve')}
                        onClick={() => {
                          setApproveTarget(st);
                          setTypedFingerprint('');
                          setApprovePassword('');
                        }}
                        style={{ padding: '6px 14px', fontSize: 12, fontWeight: 700, borderRadius: 4 }}
                      >
                        {isSelfProposer ? <Ban size={13} strokeWidth={1.75} aria-hidden="true" /> : <CheckCircle2 size={13} strokeWidth={1.75} aria-hidden="true" />}
                        <span>{isSelfProposer ? 'Self-Approval Blocked' : 'Verify & Approve'}</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        onClick={() => {
                          setActionTarget({ mode: 'reject', station: st });
                          setActionReason('');
                          setActionPassword('');
                        }}
                        style={{ padding: '6px 12px', fontSize: 12, fontWeight: 700, borderRadius: 4, border: '1px solid var(--stamp)', color: 'var(--stamp)', background: 'var(--stamp-tint)' }}
                      >
                        <X size={13} strokeWidth={1.75} aria-hidden="true" />
                        <span>Reject</span>
                      </button>
                    </div>
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', display: 'flex', flexWrap: 'wrap', gap: 14 }}>
                    <span>Proposed by: <strong className="docket-mono">@{st.enrolled_by}</strong></span>
                    <span>Proposed at: {fmtDate(st.enrolled_at)}</span>
                    <span>Expires at: {fmtDate(st.expires_at)}</span>
                  </div>
                  {isSelfProposer && !isExpired && (
                    <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--warning)' }}>
                      Signed in as proposer (@{actorUsername}). Ask a different COE or Institute Admin reviewer to verify the fingerprint on the station screen and approve.
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* Inline Second-Person Fingerprint & Password Approval Step */}
        {approveTarget && (
          <form
            onSubmit={handleApproveSubmit}
            style={{
              marginTop: 8,
              background: 'var(--paper-elevated)',
              border: '2px solid var(--ink)',
              boxShadow: '4px 4px 0 var(--ink)',
              borderRadius: 6,
              padding: '16px 18px',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong style={{ fontSize: 14.5, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>
                Out-of-Band Verification for <span className="docket-mono">{approveTarget.station_id}</span>
              </strong>
              <button type="button" className="btn btn-ghost" onClick={() => setApproveTarget(null)} style={{ fontSize: 12 }}>
                Cancel
              </button>
            </div>
            <div style={{ fontSize: 12, color: 'var(--muted)' }}>
              Read the 64-character SHA-256 fingerprint displayed on the station screen and type it below (spaces or colons are ignored), then re-enter your password.
            </div>
            <div>
              <label className="input-label" htmlFor="approve-fp-input" style={{ fontSize: 12, fontWeight: 700 }}>
                Type 64-Hex SHA-256 Fingerprint *
              </label>
              <input
                id="approve-fp-input"
                type="text"
                className="inp docket-mono"
                value={typedFingerprint}
                onChange={(e) => setTypedFingerprint(e.target.value)}
                placeholder="Type all 64 hex characters from the station screen..."
                autoComplete="off"
                style={{
                  width: '100%',
                  fontSize: 12.5,
                  padding: '8px 10px',
                  borderRadius: 4,
                  border: `1.5px solid ${fpCompare?.matched ? 'var(--success)' : fpCompare?.typedLength > 0 ? 'var(--warning)' : 'var(--field-border)'}`,
                }}
              />
              <div className="docket-mono" style={{ marginTop: 4, fontSize: 11, fontWeight: 500, color: fpCompare?.matched ? 'var(--success)' : 'var(--muted)' }}>
                {fpCompare?.matched
                  ? 'Exact 64/64 fingerprint match'
                  : `Entered ${fpCompare?.typedLength || 0}/64 hex chars${!fpCompare?.isHex ? ' (non-hex character detected)' : ''}`}
              </div>
            </div>
            <div>
              <label className="input-label" htmlFor="approve-pwd-input" style={{ fontSize: 12, fontWeight: 700 }}>
                Re-enter Your Account Password *
              </label>
              <input
                id="approve-pwd-input"
                type="password"
                className="inp"
                value={approvePassword}
                onChange={(e) => setApprovePassword(e.target.value)}
                placeholder="Confirm identity with your password"
                required
                style={{ width: '100%', maxWidth: 340, fontSize: 12.5, padding: '8px 10px', borderRadius: 4 }}
              />
            </div>
            <div style={{ display: 'flex', gap: 10 }}>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={approveBusy || !fpCompare?.matched || !approvePassword.trim()}
                style={{ padding: '8px 18px', fontSize: 13, fontWeight: 700, borderRadius: 4, background: 'var(--release-gradient)' }}
              >
                <ShieldCheck size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{approveBusy ? 'Activating...' : 'Activate Station'}</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* ── SECTION C: STATION REGISTRY (ACTIVE / REVOKED / REJECTED / EXPIRED) ── */}
      <div style={{ background: '#FFFFFF', border: '1px solid var(--rule)', borderRadius: 6, padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>
          3. Enrolled &amp; Historical Print Stations ({registryStations.length})
        </h3>
        {registryStations.length === 0 ? (
          <EmptyState icon="" title="No active or historical stations yet" description="Once a pending proposal passes second-person fingerprint verification, the station becomes ACTIVE here." />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {registryStations.map((st) => {
              const upperStatus = String(st.status || '').toUpperCase();
              const meta = STATUS_BADGE[upperStatus] || { tone: 'neutral', label: upperStatus };
              const covRow = (coverage?.stations || []).find(c => String(c.station_id).toLowerCase() === String(st.station_id).toLowerCase());
              return (
                <div
                  key={st.station_id}
                  style={{
                    border: '1px solid var(--rule)',
                    borderRadius: 4,
                    padding: '12px 16px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 6,
                    background: 'var(--paper-elevated)',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <strong className="docket-mono" style={{ fontSize: 13.5, color: 'var(--ink)' }}>{st.station_id}</strong>
                      <StatusPill tone={meta.tone} label={meta.label} />
                      {covRow && covRow.total_envelope_questions > 0 && (
                        <StatusPill
                          tone={covRow.fully_covered ? 'success' : 'warning'}
                          label={covRow.fully_covered
                            ? `Envelopes: ${covRow.covered_questions}/${covRow.total_envelope_questions}`
                            : `Missing ${covRow.missing_questions}/${covRow.total_envelope_questions} (Re-wrap)`}
                        />
                      )}
                      <span className="docket-mono" style={{ fontSize: 11.5, color: 'var(--muted)' }}>@{st.operator_username}</span>
                      <span className="docket-mono" style={{ fontSize: 11, color: 'var(--muted)' }}>Key ID: {st.key_id}</span>
                    </div>
                    {upperStatus === 'ACTIVE' && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        onClick={() => {
                          setActionTarget({ mode: 'revoke', station: st });
                          setActionReason('');
                          setActionPassword('');
                        }}
                        style={{ padding: '5px 12px', fontSize: 12, fontWeight: 700, borderRadius: 4, border: '1px solid var(--stamp)', color: 'var(--stamp)', background: 'var(--stamp-tint)' }}
                      >
                        <Ban size={13} strokeWidth={1.75} aria-hidden="true" />
                        <span>Revoke Station</span>
                      </button>
                    )}
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--muted)', display: 'flex', flexWrap: 'wrap', gap: 12 }}>
                    <span>Proposed by: <strong className="docket-mono">@{st.enrolled_by}</strong></span>
                    {st.approved_by && <span>Approved by: <strong className="docket-mono">@{st.approved_by}</strong> ({fmtDate(st.approved_at)})</span>}
                    {st.rejected_by && <span>Rejected by: <strong className="docket-mono">@{st.rejected_by}</strong> — {st.reject_reason}</span>}
                    {st.revoked_at && <span>Revoked ({fmtDate(st.revoked_at)}) {st.revoke_reason ? `— ${st.revoke_reason}` : ''}</span>}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Reject / Revoke Confirmation Modal */}
      {actionTarget && (
        <div
          role="dialog"
          aria-modal="true"
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(23, 37, 84, 0.55)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
            padding: 16,
          }}
        >
          <form
            onSubmit={handleRejectOrRevokeSubmit}
            style={{
              background: '#FFFFFF',
              border: '2px solid #A8201A',
              boxShadow: '6px 6px 0 #172554',
              borderRadius: 6,
              padding: 22,
              maxWidth: 440,
              width: '100%',
              display: 'flex',
              flexDirection: 'column',
              gap: 12,
            }}
          >
            <h4 style={{ margin: 0, fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--stamp)' }}>
              {actionTarget.mode === 'reject' ? 'Reject Station Proposal' : 'Revoke Active Print Station'}:{' '}
              <span className="docket-mono">{actionTarget.station.station_id}</span>
            </h4>
            <div>
              <label className="input-label" htmlFor="station-action-reason" style={{ fontSize: 12, fontWeight: 700 }}>
                {actionTarget.mode === 'reject' ? 'Rejection Reason (min 5 chars) *' : 'Revocation Reason (audited)'}
              </label>
              <input
                id="station-action-reason"
                type="text"
                className="inp"
                value={actionReason}
                onChange={(e) => setActionReason(e.target.value)}
                placeholder={actionTarget.mode === 'reject' ? 'e.g. Fingerprint mismatch with station console' : 'e.g. Key rotation or hardware replacement'}
                required={actionTarget.mode === 'reject'}
                style={{ width: '100%', fontSize: 12.5, padding: '8px 10px', borderRadius: 4 }}
              />
            </div>
            <div>
              <label className="input-label" htmlFor="station-action-pwd" style={{ fontSize: 12, fontWeight: 700 }}>
                Re-enter Your Account Password *
              </label>
              <input
                id="station-action-pwd"
                type="password"
                className="inp"
                value={actionPassword}
                onChange={(e) => setActionPassword(e.target.value)}
                required
                style={{ width: '100%', fontSize: 12.5, padding: '8px 10px', borderRadius: 4 }}
              />
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10 }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setActionTarget(null)}
                style={{ padding: '7px 14px', fontSize: 12.5 }}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={actionBusy}
                style={{ padding: '7px 16px', fontSize: 12.5, fontWeight: 700, background: 'var(--stamp)', color: '#FFFFFF', borderRadius: 4 }}
              >
                {actionBusy ? 'Saving...' : actionTarget.mode === 'reject' ? 'Confirm Reject' : 'Confirm Revoke'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
