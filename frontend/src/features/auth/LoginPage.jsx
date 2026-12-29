import React, { useState } from 'react';
import {
  Building2,
  GraduationCap,
  Landmark,
  Lock,
  Monitor,
  Printer,
  ShieldCheck,
} from 'lucide-react';
import { api, setTeacherToken, setOperatorToken, setCoeToken } from '../../shared/api';
import { IS_DESKTOP } from '../../shared/platform';
import { ApiErrorAlert, StatusPill } from '../../shared/ui/FeedbackUi';

export default function LoginPage({ onLogin, serverOnline, sessionNotice = '' }) {
  const [role, setRole] = useState('teacher'); // 'teacher' | 'admin' | 'operator'
  const [coeUsername, setCoeUsername] = useState('');
  const [adminKey, setAdminKey] = useState('');
  const [coeLoading, setCoeLoading] = useState(false);
  const [opUsername, setOpUsername] = useState('');
  const [opPassword, setOpPassword] = useState('');
  const [opLoading, setOpLoading] = useState(false);
  const [iaUsername, setIaUsername] = useState('institute_admin');
  const [iaPassword, setIaPassword] = useState('');
  const [iaLoading, setIaLoading] = useState(false);
  const [teacherUsername, setTeacherUsername] = useState('');
  const [teacherPassword, setTeacherPassword] = useState('');
  const [teacherLoading, setTeacherLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const handleTeacherAccountSubmit = async (e) => {
    e.preventDefault();
    setErrorMsg('');
    if (!teacherUsername.trim() || !teacherPassword) {
      setErrorMsg('Please enter your Institute Teacher username and password.');
      return;
    }
    setTeacherLoading(true);
    try {
      const res = await api.teacherLogin(teacherUsername.trim(), teacherPassword);
      let scopeRes = null;
      if (!res?.must_change_password) {
        try {
          scopeRes = await api.getTeacherMySubjects();
        } catch {
          scopeRes = null;
        }
      }
      const semToYear = {
        'Sem I': 'FE (First Year)',
        'Sem II': 'FE (First Year)',
        'Sem III': 'SE (Second Year)',
        'Sem IV': 'SE (Second Year)',
        'Sem V': 'TE (Third Year)',
        'Sem VI': 'TE (Third Year)',
        'Sem VII': 'BE (Final Year)',
        'Sem VIII': 'BE (Final Year)',
      };
      const scopedList = Array.isArray(scopeRes?.assignments) && scopeRes.assignments.length > 0
        ? scopeRes.assignments.map(a => ({
            id: a.id,
            dept_code: a.dept_code,
            subject: a.subject_name,
            label: a.label,
            year: semToYear[a.semester] || a.dept_code || 'BE',
            semester: a.semester || 'Sem VII',
            code: a.dept_code || res.department_code || 'GEN',
          }))
        : (res?.must_change_password ? [] : [
            {
              subject: 'Information Retrieval',
              year: 'BE (Final Year)',
              semester: 'Sem VII',
              code: res.department_code || 'IT',
              dept_code: res.department_code || 'IT',
            },
          ]);

      onLogin({
        role: 'teacher',
        id: res.username,
        username: res.username,
        name: res.full_name || res.username,
        dept: res.department_code || 'Department Faculty',
        college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
        academicRole: 'Provisioned Faculty / Paper Setter',
        isProvisioned: true,
        restrictedScope: Boolean(scopeRes?.restricted),
        assignedCourses: scopedList,
        activeSubject: scopedList[0]?.subject || '',
        classYear: scopedList[0]?.year || 'BE (Final Year)',
        semester: scopedList[0]?.semester || 'Sem VII',
        pin: '',
        mustChangePassword: Boolean(res?.must_change_password),
      });
    } catch (err) {
      setTeacherToken('');
      setErrorMsg(err);
    } finally {
      setTeacherLoading(false);
    }
  };

  const handleAdminSubmit = async (e) => {
    e.preventDefault();
    setErrorMsg('');
    if (!coeUsername.trim() || !adminKey) {
      setErrorMsg('Please enter your COE username and password.');
      return;
    }
    setCoeLoading(true);
    try {
      const res = await api.coeLogin(coeUsername.trim(), adminKey);
      onLogin({
        role: 'admin',
        id: res.username,
        username: res.username,
        name: res.full_name || res.username,
        dept: 'Examination & Evaluation Cell',
        college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
        academicRole: 'Controller of Examinations (COE)',
        mustChangePassword: Boolean(res?.must_change_password),
      });
    } catch (err) {
      setCoeToken('');
      setErrorMsg(err);
    } finally {
      setCoeLoading(false);
    }
  };

  const handleOperatorSubmit = async (e) => {
    e.preventDefault();
    setErrorMsg('');
    if (!opUsername.trim() || !opPassword) {
      setErrorMsg('Please enter your Print Operator username and password.');
      return;
    }
    setOpLoading(true);
    try {
      setTeacherToken('');
      const res = await api.operatorLogin(opUsername.trim(), opPassword);
      onLogin({
        role: 'operator',
        id: res.username,
        username: res.username,
        name: res.full_name || res.username,
        dept: 'Secure Print Room',
        academicRole: 'Authorized Print Operator',
        mustChangePassword: Boolean(res?.must_change_password),
      });
    } catch (err) {
      setErrorMsg(err);
    } finally {
      setOpLoading(false);
    }
  };

  const handleInstituteAdminSubmit = async (e) => {
    e.preventDefault();
    setErrorMsg('');
    if (!iaUsername.trim() || !iaPassword) {
      setErrorMsg('Please enter Institute Admin username and password.');
      return;
    }
    setIaLoading(true);
    try {
      const res = await api.instituteAdminLogin(iaUsername.trim(), iaPassword);
      setOperatorToken('');
      setTeacherToken('');
      onLogin({
        role: 'institute_admin',
        id: res.username,
        username: res.username,
        name: res.full_name || 'Institute Administrator',
        dept: 'Institute Governance Cell',
        academicRole: 'Institute Admin (Zero-Trust Oversight)',
        mustChangePassword: Boolean(res?.must_change_password),
      });
    } catch (err) {
      setErrorMsg(err);
    } finally {
      setIaLoading(false);
    }
  };

  return (
    <div className="login-page-container">
      <div className="login-card">
        <div className="login-header" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 14, textAlign: 'left' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
            <div className="login-icon-badge" style={{ flexShrink: 0 }}>
              {role === 'teacher' && <GraduationCap size={22} strokeWidth={1.75} aria-hidden="true" />}
              {role === 'operator' && <Printer size={22} strokeWidth={1.75} aria-hidden="true" />}
              {role === 'institute_admin' && <ShieldCheck size={22} strokeWidth={1.75} aria-hidden="true" />}
              {role === 'admin' && <Landmark size={22} strokeWidth={1.75} aria-hidden="true" />}
            </div>
            <div style={{ minWidth: 0 }}>
              <div className="docket-mono" style={{ fontSize: 10, fontWeight: 500, letterSpacing: '0.08em', color: 'var(--rosette)', textTransform: 'uppercase', marginBottom: 2 }}>
                Institutional Access Gate · Custody Registry
              </div>
              <h1 className="login-title" style={{ margin: 0 }}>SECURESTAMP</h1>
              <p className="login-subtitle" style={{ margin: '2px 0 0' }}>
                Zero-Trust Ephemeral Exam Security · VPPCOE &amp; VA
              </p>
            </div>
          </div>
          <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`} style={{ flexShrink: 0 }}>
            <span className="pulse-dot" />
            {serverOnline ? 'VAULT ONLINE' : 'OFFLINE'}
          </span>
        </div>

        {/* Role Selector Tabs */}
        <div className="login-role-tabs">
          <button
            type="button"
            className={`login-role-tab ${role === 'teacher' ? 'active' : ''}`}
            onClick={() => { setRole('teacher'); setErrorMsg(''); }}
          >
            <GraduationCap size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>Faculty</span>
          </button>
          <button
            type="button"
            className={`login-role-tab ${role === 'admin' ? 'active' : ''}`}
            onClick={() => { setRole('admin'); setErrorMsg(''); }}
          >
            <Landmark size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>COE Cell</span>
          </button>
          {__ENABLE_DESKTOP_OPERATOR__ && (
            <button
              type="button"
              className={`login-role-tab ${role === 'operator' ? 'active' : ''}`}
              onClick={() => { setRole('operator'); setErrorMsg(''); }}
            >
              <Printer size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>Operator</span>
            </button>
          )}
          <button
            type="button"
            className={`login-role-tab ${role === 'institute_admin' ? 'active' : ''}`}
            onClick={() => { setRole('institute_admin'); setErrorMsg(''); }}
          >
            <ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>Admin</span>
          </button>
        </div>

        {sessionNotice && !errorMsg && (
          <div role="status" style={{ padding: '10px 12px', borderRadius: 4, background: 'var(--warning-tint)', border: '1px solid var(--warning)', color: 'var(--warning)', fontSize: 12.5, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 8 }}>
            <StatusPill variant="warn" label="SESSION ENDED" />
            <span>{sessionNotice}</span>
          </div>
        )}

        {Boolean(errorMsg) && (
          <div>
            <ApiErrorAlert error={errorMsg} onDismiss={() => setErrorMsg('')} onRateLimitDone={() => setErrorMsg('')} />
          </div>
        )}

        {role === 'teacher' ? (
          <form onSubmit={handleTeacherAccountSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ background: 'var(--success-tint)', border: '1px solid var(--success)', borderRadius: 4, padding: '10px 12px', fontSize: 12, color: 'var(--ink)', lineHeight: 1.45 }}>
              <div style={{ fontWeight: 700, color: 'var(--success)', marginBottom: 3, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Building2 size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>Institute-Scoped Faculty Session</span>
              </div>
              <div>
                Sign in with credentials provisioned by your Institute Admin. Your subject dropdown automatically filters to your assigned branches and semesters.
              </div>
            </div>

            <div className="form-group">
              <label className="input-label">Teacher Username</label>
              <input
                className="inp"
                type="text"
                value={teacherUsername}
                onChange={e => setTeacherUsername(e.target.value)}
                placeholder="e.g. prof_sharma"
                required
              />
            </div>

            <div className="form-group">
              <label className="input-label">Password</label>
              <input
                className="inp"
                type="password"
                value={teacherPassword}
                onChange={e => setTeacherPassword(e.target.value)}
                placeholder="Enter your password"
                required
              />
            </div>

            <button
              type="submit"
              disabled={teacherLoading || !serverOnline}
              className="btn btn-primary"
              style={{ padding: '12px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'var(--release-gradient)' }}
            >
              <Lock size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{teacherLoading ? 'Signing In...' : 'Sign In to Faculty Portal'}</span>
            </button>
          </form>
        ) : role === 'operator' ? (
          !IS_DESKTOP ? (
            <div style={{ background: 'var(--stamp-tint)', border: '1px solid var(--stamp)', borderRadius: 4, padding: 14, fontSize: 12.5, color: 'var(--ink)', lineHeight: 1.5 }}>
              <div style={{ fontWeight: 700, color: 'var(--stamp)', marginBottom: 4, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Monitor size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>Desktop Station App Required</span>
              </div>
              <div>
                Print Operator hardware workflows are strictly restricted to the signed Tauri Desktop Station Client (<code className="docket-mono">VITE_TARGET=desktop</code>). Web browsers are blocked by policy.
              </div>
            </div>
          ) : (
          <form onSubmit={handleOperatorSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ background: 'var(--success-tint)', border: '1px solid var(--success)', borderRadius: 4, padding: '10px 12px', fontSize: 12, color: 'var(--ink)', lineHeight: 1.45 }}>
              <div style={{ fontWeight: 700, color: 'var(--success)', marginBottom: 3, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Printer size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>Isolated Print Operator Station</span>
              </div>
              <div>
                View only the signed print jobs assigned to your account. Access to question banks, PDF previews, and COE administrative routes is blocked.
              </div>
            </div>

            <div className="form-group">
              <label className="input-label">Operator Username</label>
              <input
                className="inp"
                type="text"
                value={opUsername}
                onChange={e => setOpUsername(e.target.value)}
                placeholder="e.g. printer_room_1"
                required
              />
            </div>

            <div className="form-group">
              <label className="input-label">Operator Password</label>
              <input
                className="inp"
                type="password"
                value={opPassword}
                onChange={e => setOpPassword(e.target.value)}
                placeholder="Enter your Print Operator password"
                required
              />
            </div>

            <button
              type="submit"
              disabled={opLoading || !serverOnline}
              className="btn btn-primary"
              style={{ padding: '12px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'var(--release-gradient)' }}
            >
              <Printer size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{opLoading ? 'Authenticating...' : 'Sign In to Print Operator Queue'}</span>
            </button>
          </form>
          )
        ) : role === 'institute_admin' ? (
          <form onSubmit={handleInstituteAdminSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ background: 'var(--paper-elevated)', border: '1px solid var(--rule)', borderRadius: 4, padding: '10px 12px', fontSize: 12, color: 'var(--ink)', lineHeight: 1.45 }}>
              <div style={{ fontWeight: 700, color: 'var(--rosette)', marginBottom: 3, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <ShieldCheck size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>Governance &amp; Oversight Only · Cryptographically Blind</span>
              </div>
              <div>
                Manage role access, Separation of Duties, Print Operator strike reactivations, Emergency Print Freeze, and cryptographic audit integrity without access to questions or PDFs.
              </div>
            </div>

            <div className="form-group">
              <label className="input-label">Institute Admin Username</label>
              <input
                className="inp"
                type="text"
                value={iaUsername}
                onChange={e => setIaUsername(e.target.value)}
                placeholder="institute_admin"
                required
              />
            </div>

            <div className="form-group">
              <label className="input-label">Institute Admin Password</label>
              <input
                className="inp"
                type="password"
                value={iaPassword}
                onChange={e => setIaPassword(e.target.value)}
                placeholder="Enter Institute Admin password"
                required
              />
            </div>

            <button
              type="submit"
              disabled={iaLoading || !serverOnline}
              className="btn btn-primary"
              style={{ padding: '12px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'var(--release-gradient)' }}
            >
              <ShieldCheck size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{iaLoading ? 'Verifying...' : 'Access Institute Admin Watchtower'}</span>
            </button>
          </form>
        ) : (
          <form onSubmit={handleAdminSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ background: 'var(--paper-elevated)', border: '1px solid var(--rule)', borderRadius: 4, padding: '10px 12px', fontSize: 12, color: 'var(--ink)', lineHeight: 1.45 }}>
              <div style={{ fontWeight: 700, color: 'var(--ink)', marginBottom: 3, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Landmark size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>Autonomous Examination Cell Station</span>
              </div>
              <div>
                Provides master examination oversight: Examination Blueprint designer, Zero-Knowledge Blind Vault inspector, Hardware TRNG entropy engine, and Edge Thermal Print Node.
              </div>
            </div>

            <div className="form-group">
              <label className="input-label">COE Username</label>
              <input
                className="inp"
                type="text"
                value={coeUsername}
                onChange={e => setCoeUsername(e.target.value)}
                placeholder="Enter provisioned COE username"
                required
              />
            </div>

            <div className="form-group">
              <label className="input-label">COE Password</label>
              <input
                className="inp"
                type="password"
                value={adminKey}
                onChange={e => setAdminKey(e.target.value)}
                placeholder="Enter COE password"
                required
              />
            </div>

            <button
              type="submit"
              disabled={coeLoading || !serverOnline}
              className="btn btn-primary"
              style={{ padding: '12px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'var(--release-gradient)' }}
            >
              <ShieldCheck size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{coeLoading ? 'Verifying...' : 'Access Controller of Examinations Console'}</span>
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

// ── TEACHER SUBMISSIONS TAB (ISOLATED TO LOGGED-IN TEACHER) ───────────────────
