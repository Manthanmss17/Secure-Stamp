import React, { useState } from 'react';
import { api, setTeacherToken, setOperatorToken, setCoeToken } from '../../shared/api';
import { IS_DESKTOP } from '../../shared/platform';
import { PRESET_FACULTY } from '../../shared/ui/CommonUi';
import { ApiErrorAlert, StatusPill } from '../../shared/ui/FeedbackUi';

export default function LoginPage({ onLogin, serverOnline, sessionNotice = '' }) {
  const [role, setRole] = useState('teacher'); // 'teacher' | 'admin' | 'operator'
  const [selectedFacultyIdx, setSelectedFacultyIdx] = useState(0);
  const [customFaculty, setCustomFaculty] = useState({
    id: 'TR-105',
    name: 'Prof. New Faculty',
    dept: 'Department of Information Technology',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Assistant Professor / Paper Setter',
    customYear: 'BE (Final Year)',
    customSem: 'Semester VII',
    customSubject: 'Information Retrieval'
  });
  const [isCustom, setIsCustom] = useState(false);
  const [pin, setPin] = useState('');
  const [coeUsername, setCoeUsername] = useState('');
  const [adminKey, setAdminKey] = useState('');
  const [coeLoading, setCoeLoading] = useState(false);
  const [opUsername, setOpUsername] = useState('');
  const [opPassword, setOpPassword] = useState('');
  const [opLoading, setOpLoading] = useState(false);
  const [iaUsername, setIaUsername] = useState('institute_admin');
  const [iaPassword, setIaPassword] = useState('');
  const [iaLoading, setIaLoading] = useState(false);
  const [teacherAuthMode, setTeacherAuthMode] = useState('account'); // 'account' | 'preset'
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

  const handleTeacherSubmit = (e) => {
    e.preventDefault();
    if (!pin || pin.trim().length === 0) {
      setErrorMsg('Please enter your Faculty Security PIN');
      return;
    }
    const facultyData = isCustom ? customFaculty : PRESET_FACULTY[selectedFacultyIdx];
    if (!facultyData.name || !facultyData.id) {
      setErrorMsg('Faculty Name and ID cannot be blank');
      return;
    }

    setTeacherToken('');
    setOperatorToken('');

    const assigned = isCustom
      ? [
          {
            subject: customFaculty.customSubject || 'Information Retrieval',
            year: customFaculty.customYear || 'BE (Final Year)',
            semester: customFaculty.customSem || 'Semester VII',
            code: 'CRS101'
          }
        ]
      : (facultyData.assignedCourses || []);

    onLogin({
      role: 'teacher',
      id: facultyData.id,
      name: facultyData.name,
      dept: facultyData.dept,
      qualification: facultyData.qualification,
      college: facultyData.college,
      academicRole: facultyData.role,
      isProvisioned: false,
      assignedCourses: assigned,
      activeSubject: assigned[0]?.subject || 'Information Retrieval',
      classYear: assigned[0]?.year || 'BE (Final Year)',
      semester: assigned[0]?.semester || 'Semester VII',
      pin: pin
    });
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
      <div style={{ position: 'absolute', top: 20, right: 24, display: 'flex', alignItems: 'center', gap: 12 }}>
        <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
          <span className="pulse-dot" />
          {serverOnline ? 'SERVER READY' : 'OFFLINE'}
        </span>
      </div>

      <div className="login-card">
        <div className="login-header">
          <div className="login-icon-badge">
            {role === 'teacher' ? '👩‍🏫' : role === 'operator' ? '🖨️' : role === 'institute_admin' ? '🛡️' : '🏛️'}
          </div>
          <h1 className="login-title">PROJECT SECURESTAMP</h1>
          <p className="login-subtitle">
            Zero-Trust Ephemeral Examination Security · Vasantdada Patil Pratishthan's College of Engineering & Visual Arts
          </p>
        </div>

        {/* Role Selector Tabs */}
        <div className="login-role-tabs">
          <button
            type="button"
            className={`login-role-tab ${role === 'teacher' ? 'active' : ''}`}
            onClick={() => { setRole('teacher'); setErrorMsg(''); }}
          >
            👩‍🏫 Faculty / Paper Setter
          </button>
          <button
            type="button"
            className={`login-role-tab ${role === 'admin' ? 'active' : ''}`}
            onClick={() => { setRole('admin'); setErrorMsg(''); }}
          >
            🏛️ Controller of Exams (COE)
          </button>
          {__ENABLE_DESKTOP_OPERATOR__ && (
            <button
              type="button"
              className={`login-role-tab ${role === 'operator' ? 'active' : ''}`}
              onClick={() => { setRole('operator'); setErrorMsg(''); }}
            >
              🖨️ Print Operator Login
            </button>
          )}
          <button
            type="button"
            className={`login-role-tab ${role === 'institute_admin' ? 'active' : ''}`}
            onClick={() => { setRole('institute_admin'); setErrorMsg(''); }}
          >
            🛡️ Institute Admin
          </button>
        </div>

        {sessionNotice && !errorMsg && (
          <div role="status" style={{ marginBottom: 12, padding: '10px 14px', borderRadius: 10, background: '#FFFBEB', border: '1px solid #FCD34D', color: '#92400E', fontSize: 12.5, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 8 }}>
            <StatusPill variant="warn" label="SESSION ENDED" />
            <span>{sessionNotice}</span>
          </div>
        )}

        {Boolean(errorMsg) && (
          <div style={{ marginBottom: 14 }}>
            <ApiErrorAlert error={errorMsg} onDismiss={() => setErrorMsg('')} onRateLimitDone={() => setErrorMsg('')} />
          </div>
        )}

        {role === 'teacher' ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', gap: 8, background: 'var(--bg-glass)', padding: 4, borderRadius: 10, border: '1px solid var(--border)' }}>
              <button
                type="button"
                onClick={() => { setTeacherAuthMode('account'); setErrorMsg(''); }}
                style={{
                  flex: 1,
                  padding: '8px 10px',
                  borderRadius: 8,
                  border: 'none',
                  cursor: 'pointer',
                  fontSize: 12,
                  fontWeight: 700,
                  background: teacherAuthMode === 'account' ? 'linear-gradient(135deg, #0F766E, #0D9488)' : 'transparent',
                  color: teacherAuthMode === 'account' ? '#FFFFFF' : 'var(--text-secondary)',
                }}
              >
                🔐 Institute Account Login
              </button>
              {import.meta.env.DEV && (
                <button
                  type="button"
                  onClick={() => { setTeacherAuthMode('preset'); setErrorMsg(''); }}
                  style={{
                    flex: 1,
                    padding: '8px 10px',
                    borderRadius: 8,
                    border: 'none',
                    cursor: 'pointer',
                    fontSize: 12,
                    fontWeight: 700,
                    background: teacherAuthMode === 'preset' ? 'linear-gradient(135deg, #2563EB, #1D4ED8)' : 'transparent',
                    color: teacherAuthMode === 'preset' ? '#FFFFFF' : 'var(--text-secondary)',
                  }}
                >
                  🎓 Dev Faculty Preset
                </button>
              )}
            </div>

            {teacherAuthMode === 'account' ? (
              <form onSubmit={handleTeacherAccountSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <div style={{ background: 'rgba(13, 148, 136, 0.08)', border: '1px solid rgba(13, 148, 136, 0.25)', borderRadius: 12, padding: 12, fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                  <div style={{ fontWeight: 700, color: '#0F766E', marginBottom: 4 }}>
                    🏫 Institute-Scoped Faculty Session
                  </div>
                  Sign in with credentials provisioned by your Institute Admin. Your subject dropdown will automatically filter to your assigned branches and semesters.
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
                  style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'linear-gradient(135deg, #0F766E, #0284C7)' }}
                >
                  <span>🔐</span> {teacherLoading ? 'Signing In...' : 'Sign In to Faculty Portal'}
                </button>
              </form>
            ) : (
              <form onSubmit={handleTeacherSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                <label className="input-label" style={{ marginBottom: 0 }}>Select Faculty Identity</label>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 11, padding: '2px 8px' }}
                  onClick={() => setIsCustom(!isCustom)}
                >
                  {isCustom ? '← Choose Preset Faculty' : '➕ Register Custom Faculty'}
                </button>
              </div>

              {!isCustom ? (
                <div className="faculty-grid">
                  {PRESET_FACULTY.map((f, i) => (
                    <div
                      key={f.id}
                      className={`faculty-card-btn ${selectedFacultyIdx === i ? "selected" : ""}`}
                      onClick={() => { setSelectedFacultyIdx(i); setErrorMsg(""); }}
                      style={{ padding: "16px 18px", minHeight: 64, justifyContent: "center" }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", width: "100%", alignItems: "center" }}>
                        <span style={{ fontWeight: 700, fontSize: 14, color: "var(--text-primary)" }}>{f.name}</span>
                        <span className="badge badge-violet" style={{ fontSize: 11, padding: "3px 8px", fontWeight: 700 }}>{f.id}</span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, background: 'var(--bg-glass)', padding: 14, borderRadius: 12, border: '1px solid var(--border)' }}>
                  <div className="form-group">
                    <label className="input-label">Faculty Full Name</label>
                    <input
                      className="inp"
                      value={customFaculty.name}
                      onChange={e => setCustomFaculty({ ...customFaculty, name: e.target.value })}
                      placeholder="e.g. Prof. R. K. Gupta"
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="input-label">Teacher Code / ID</label>
                    <input
                      className="inp"
                      value={customFaculty.id}
                      onChange={e => setCustomFaculty({ ...customFaculty, id: e.target.value })}
                      placeholder="e.g. TR-201"
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="input-label">Department</label>
                    <select
                      className="inp"
                      value={customFaculty.dept}
                      onChange={e => setCustomFaculty({ ...customFaculty, dept: e.target.value })}
                    >
                      <option value="Department of Information Technology">Department of Information Technology</option>
                      <option value="Department of Computer Engineering">Department of Computer Engineering</option>
                      <option value="Department of Artificial Intelligence & Data Science">Department of Artificial Intelligence & Data Science</option>
                      <option value="Department of Electronics & Telecommunication">Department of Electronics & Telecommunication</option>
                    </select>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                    <div className="form-group">
                      <label className="input-label">Assigned Class Year</label>
                      <select
                        className="inp"
                        value={customFaculty.customYear || 'BE (Final Year)'}
                        onChange={e => setCustomFaculty({ ...customFaculty, customYear: e.target.value })}
                      >
                        <option value="BE (Final Year)">BE (Final Year)</option>
                        <option value="TE (Third Year)">TE (Third Year)</option>
                        <option value="SE (Second Year)">SE (Second Year)</option>
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="input-label">Assigned Semester</label>
                      <select
                        className="inp"
                        value={customFaculty.customSem || 'Semester VII'}
                        onChange={e => setCustomFaculty({ ...customFaculty, customSem: e.target.value })}
                      >
                        <option value="Semester VII">Semester VII</option>
                        <option value="Semester VIII">Semester VIII</option>
                        <option value="Semester V">Semester V</option>
                        <option value="Semester VI">Semester VI</option>
                        <option value="Semester III">Semester III</option>
                        <option value="Semester IV">Semester IV</option>
                      </select>
                    </div>
                  </div>
                  <div className="form-group">
                    <label className="input-label">Assigned Subject / Course Name</label>
                    <input
                      className="inp"
                      value={customFaculty.customSubject || ''}
                      onChange={e => setCustomFaculty({ ...customFaculty, customSubject: e.target.value })}
                      placeholder="e.g. Information Retrieval"
                      required
                    />
                  </div>
                </div>
              )}
            </div>

            <div className="form-group">
              <label className="input-label">Faculty Security PIN / Token Passcode</label>
              <input
                className="inp"
                type="password"
                value={pin}
                onChange={e => setPin(e.target.value)}
                placeholder="Enter your PIN"
                required
              />
            </div>

            <div className="login-privacy-notice">
              <div style={{ fontWeight: 700, color: 'var(--emerald)', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🔒</span> Confidential Faculty Sandbox Isolated
              </div>
              <div>
                Each teacher operates in a private cryptographic compartment. Questions you enter, spell-check, and preview are zero-knowledge encrypted with AES-256-GCM. <strong>No other teacher can inspect or view your questions.</strong>
              </div>
            </div>

            <button type="submit" className="btn btn-primary" style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center' }}>
              <span>📝</span> Enter Question Setting Portal
            </button>
          </form>
            )}
          </div>
        ) : role === 'operator' ? (
          !IS_DESKTOP ? (
            <div style={{ background: 'rgba(244, 63, 94, 0.08)', border: '1px solid rgba(244, 63, 94, 0.35)', borderRadius: 12, padding: 16, fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.55 }}>
              <div style={{ fontWeight: 800, color: '#E11D48', marginBottom: 6 }}>
                🖥️ Desktop Station App Required
              </div>
              Print Operator hardware workflows are strictly restricted to the signed Tauri Desktop Station Client (`VITE_TARGET=desktop`). Web browsers are blocked by policy.
            </div>
          ) : (
          <form onSubmit={handleOperatorSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div style={{ background: 'rgba(16, 185, 129, 0.08)', border: '1px solid rgba(16, 185, 129, 0.3)', borderRadius: 12, padding: 14, fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              <div style={{ fontWeight: 700, color: '#059669', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🖨️</span> Isolated Print Operator Station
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
              style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'linear-gradient(135deg, #059669, #0D9488)' }}
            >
              <span>🖨️</span> {opLoading ? 'Authenticating...' : 'Sign In to Print Operator Queue'}
            </button>
          </form>
          )
        ) : role === 'institute_admin' ? (
          <form onSubmit={handleInstituteAdminSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ background: 'rgba(30, 58, 138, 0.08)', border: '1px solid rgba(59, 130, 246, 0.3)', borderRadius: 12, padding: 14, fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              <div style={{ fontWeight: 800, color: '#2563EB', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🛡️</span> Governance &amp; Oversight Only • Cryptographically Blind to Exam Papers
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
              style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'linear-gradient(135deg, #0F172A, #1E3A8A)' }}
            >
              <span>🛡️</span> {iaLoading ? 'Verifying...' : 'Access Institute Admin Watchtower'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleAdminSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div style={{ background: 'rgba(99, 102, 241, 0.08)', border: '1px solid rgba(99, 102, 241, 0.25)', borderRadius: 12, padding: 14, fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              <div style={{ fontWeight: 700, color: 'var(--violet)', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🏛️</span> Autonomous Examination Cell Station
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
              style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'linear-gradient(135deg, #6366F1, #3B82F6)' }}
            >
              <span>🛡️</span> {coeLoading ? 'Verifying...' : 'Access Controller of Examinations Console'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

// ── TEACHER SUBMISSIONS TAB (ISOLATED TO LOGGED-IN TEACHER) ───────────────────
