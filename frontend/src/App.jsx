import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Toaster, toast } from 'react-hot-toast';
import { api } from './lib/api';
import './App.css';

// ── ICON MAP ──────────────────────────────────────────────────────────────────
const Icon = ({ name, size = 18, className = '' }) => {
  const icons = {
    shield: '🛡️', key: '🔑', lock: '🔒', camera: '📷', printer: '🖨️',
    chip: '💾', server: '🌐', fire: '🔥', clock: '⏰', database: '🗄️',
    bolt: '⚡', check: '✅', cross: '❌', warning: '⚠️', eye: '👁️',
    usb: '🔌', spin: '↻', wave: '〰️', trash: '🗑️', cpu: '🔬',
    noise: '📡', paper: '📄', zap: '⚡', scan: '🔎',
  };
  return <span className={className} style={{ fontSize: size }}>{icons[name] || '●'}</span>;
};

// ── HELPERS ───────────────────────────────────────────────────────────────────
const now = () => new Date().toLocaleTimeString('en-US', { hour12: false });

const TAG_COLORS = {
  HARDWARE: '#00F2FE', SERVER: '#3B82F6', VAULT: '#8B5CF6',
  TIMELOCK: '#F43F5E', SHREDDER: '#F43F5E', OCR: '#F59E0B',
  SYSTEM: '#10B981', ERROR: '#F43F5E', INFO: '#475569',
};

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }
  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }
  componentDidCatch(error, errorInfo) {
    console.error("SecureStamp UI Render Error:", error, errorInfo);
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="glass-card" style={{ textAlign: 'center', padding: 40, border: '1px solid rgba(244,63,94,0.4)' }}>
          <div style={{ fontSize: 36, marginBottom: 12 }}>⚠️</div>
          <h2 style={{ color: 'var(--pink)', marginBottom: 8 }}>Interface Error Caught</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 13, marginBottom: 16 }}>
            {this.state.error?.message || 'An unexpected rendering error occurred.'}
          </p>
          <button
            className="btn btn-primary"
            onClick={() => this.setState({ hasError: false, error: null })}
          >
            ↻ Recover View
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

// ── PRESET FACULTY FOR QUICK ACCESS ──────────────────────────────────────────
const PRESET_FACULTY = [
  { id: 'TR-101', name: 'Prof. S. Patil', dept: 'Department of Information Technology', college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts", role: 'Assistant Professor / Paper Setter' },
  { id: 'TR-102', name: 'Prof. R. Sharma', dept: 'Department of Computer Engineering', college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts", role: 'Associate Professor / Paper Setter' },
  { id: 'TR-103', name: 'DR. Omkar D Shinde', dept: 'Department of Artificial Intelligence & Data Science', qualification: 'Masters from Harvard University, USA', college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts", role: 'Professor / Head of Department · Masters from Harvard University, USA' },
  { id: 'TR-104', name: 'Prof. N. Deshmukh', dept: 'Department of Electronics & Telecommunication', college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts", role: 'Assistant Professor / Paper Setter' },
];

// ── DEDICATED SEPARATE LOGIN PAGE ───────────────────────────────────────────
function LoginPage({ onLogin, theme, setTheme, serverOnline }) {
  const [role, setRole] = useState('teacher'); // 'teacher' | 'admin'
  const [selectedFacultyIdx, setSelectedFacultyIdx] = useState(0);
  const [customFaculty, setCustomFaculty] = useState({
    id: 'TR-105',
    name: 'Prof. New Faculty',
    dept: 'Department of Information Technology',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Assistant Professor / Paper Setter'
  });
  const [isCustom, setIsCustom] = useState(false);
  const [pin, setPin] = useState('1234');
  const [adminKey, setAdminKey] = useState('1234');
  const [errorMsg, setErrorMsg] = useState('');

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
    onLogin({
      role: 'teacher',
      id: facultyData.id,
      name: facultyData.name,
      dept: facultyData.dept,
      qualification: facultyData.qualification,
      college: facultyData.college,
      academicRole: facultyData.role,
      pin: pin
    });
  };

  const handleAdminSubmit = (e) => {
    e.preventDefault();
    if (adminKey !== '1234' && adminKey.toLowerCase() !== 'admin') {
      setErrorMsg('Invalid Controller of Examinations Security Key. (Default Key: 1234)');
      return;
    }
    onLogin({
      role: 'admin',
      id: 'COE-CHIEF',
      name: 'Dr. Exam Controller',
      dept: 'Examination & Evaluation Cell',
      college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
      academicRole: 'Controller of Examinations (COE)'
    });
  };

  return (
    <div className="login-page-container">
      <div style={{ position: 'absolute', top: 20, right: 24, display: 'flex', alignItems: 'center', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ fontSize: 13 }}>🎨</span>
          <select
            className="theme-select"
            value={theme}
            onChange={e => setTheme(e.target.value)}
            title="Interface Color Theme"
          >
            <option value="bento">🌾 Warm Bento Cream (Templates)</option>
            <option value="light">☀️ Academic Light</option>
            <option value="emerald">🌿 Campus Emerald</option>
            <option value="indigo">🌙 Velvet Indigo</option>
            <option value="dark">🌌 Cyber Dark</option>
          </select>
        </div>
        <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
          <span className="pulse-dot" />
          {serverOnline ? 'SERVER READY' : 'OFFLINE'}
        </span>
      </div>

      <div className="login-card">
        <div className="login-header">
          <div className="login-icon-badge">
            {role === 'teacher' ? '👩‍🏫' : '🏛️'}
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
        </div>

        {errorMsg && (
          <div style={{ background: 'rgba(239,68,68,0.1)', border: '1px solid var(--pink)', borderRadius: 10, padding: '10px 14px', fontSize: 12, color: 'var(--pink)' }}>
            ⚠️ {errorMsg}
          </div>
        )}

        {role === 'teacher' ? (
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
                      className={`faculty-card-btn ${selectedFacultyIdx === i ? 'selected' : ''}`}
                      onClick={() => { setSelectedFacultyIdx(i); setErrorMsg(''); }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', width: '100%', alignItems: 'center' }}>
                        <span style={{ fontWeight: 700, fontSize: 13, color: 'var(--text-primary)' }}>{f.name}</span>
                        <span className="badge badge-violet" style={{ fontSize: 9, padding: '2px 6px' }}>{f.id}</span>
                      </div>
                      <span style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.3 }}>{f.dept}</span>
                      {f.qualification && (
                        <div style={{ fontSize: 10, color: 'var(--cyan)', fontWeight: 600, marginTop: 4, display: 'inline-flex', alignItems: 'center', gap: 4, background: 'rgba(0,242,254,0.08)', padding: '2px 8px', borderRadius: 6, border: '1px solid rgba(0,242,254,0.2)' }}>
                          🎓 {f.qualification}
                        </div>
                      )}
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
                placeholder="Enter 4-digit PIN (default 1234)"
                required
              />
              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                Default demo PIN: <strong style={{ color: 'var(--cyan)' }}>1234</strong>
              </span>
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
              <label className="input-label">COE Master Key / Passcode</label>
              <input
                className="inp"
                type="password"
                value={adminKey}
                onChange={e => setAdminKey(e.target.value)}
                placeholder="Enter COE Security Key (default: 1234)"
                required
              />
              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                Default COE Key: <strong style={{ color: 'var(--cyan)' }}>1234</strong>
              </span>
            </div>

            <button type="submit" className="btn btn-primary" style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'linear-gradient(135deg, #6366F1, #3B82F6)' }}>
              <span>🛡️</span> Access Controller of Examinations Console
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

// ── TEACHER SUBMISSIONS TAB (ISOLATED TO LOGGED-IN TEACHER) ───────────────────
function TeacherSubmissionsTab({ teacherUser, addLog, refreshVault, onGoToSetting }) {
  const [submissions, setSubmissions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchSubmissions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getMySubmissions(teacherUser?.id || 'TR-101');
      if (res && res.submissions) {
        setSubmissions(res.submissions);
      } else {
        setSubmissions([]);
      }
    } catch (err) {
      setError(err.message || 'Failed to load submissions');
    } finally {
      setLoading(false);
    }
  }, [teacherUser]);

  useEffect(() => {
    fetchSubmissions();
  }, [fetchSubmissions]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Top Banner */}
      <div className="glass-card" style={{ padding: '20px 24px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14 }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
            <span style={{ fontSize: 24 }}>📁</span>
            <h2 style={{ fontSize: 18, fontWeight: 800, color: 'var(--text-primary)', margin: 0 }}>
              My Confidential Vaulted Submissions
            </h2>
            <span className="badge badge-cyan" style={{ fontSize: 11 }}>
              ISOLATED FOR {teacherUser?.id || 'FACULTY'}
            </span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: 0 }}>
            Strict Faculty Isolation Active: All questions shown here were authored by <strong>{teacherUser?.name}</strong>. Other faculty members cannot view, edit, or access this repository.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn btn-ghost" onClick={fetchSubmissions} disabled={loading} style={{ fontSize: 12 }}>
            <span>↻</span> Refresh List
          </button>
          <button className="btn btn-primary" onClick={onGoToSetting} style={{ fontSize: 12 }}>
            <span>➕</span> Set New Questions
          </button>
        </div>
      </div>

      {/* Summary KPI Cards */}
      <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'rgba(59,130,246,0.3)', background: 'rgba(59,130,246,0.1)' }}>
            <span>📚</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-blue">{submissions.length}</span>
            <span className="stat-label">Subject Batches</span>
          </div>
        </div>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'rgba(16,185,129,0.3)', background: 'rgba(16,185,129,0.1)' }}>
            <span>📝</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-green">
              {submissions.reduce((acc, s) => acc + (s.questions_count || 0), 0)}
            </span>
            <span className="stat-label">Total Questions Vaulted</span>
          </div>
        </div>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'rgba(139,92,246,0.3)', background: 'rgba(139,92,246,0.1)' }}>
            <span>🎯</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-violet">
              {submissions.reduce((acc, s) => acc + (s.total_marks || 0), 0)}
            </span>
            <span className="stat-label">Total Marks In Pool</span>
          </div>
        </div>
      </div>

      {/* Submissions List */}
      {loading ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 40 }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>↻</div>
          <div style={{ color: 'var(--text-muted)', fontSize: 14 }}>Querying isolated SQLite vault for your submissions...</div>
        </div>
      ) : error ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 40, border: '1px solid rgba(239,68,68,0.4)' }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>⚠️</div>
          <div style={{ color: 'var(--pink)', fontSize: 14, fontWeight: 600 }}>{error}</div>
          <button className="btn btn-primary" onClick={fetchSubmissions} style={{ marginTop: 16 }}>
            Retry Fetch
          </button>
        </div>
      ) : submissions.length === 0 ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: '50px 20px' }}>
          <div style={{ fontSize: 44, marginBottom: 16 }}>🗄️</div>
          <h3 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 8 }}>
            No Question Papers Vaulted Yet
          </h3>
          <p style={{ color: 'var(--text-muted)', fontSize: 13, maxWidth: 440, margin: '0 auto 20px' }}>
            You haven't submitted any question papers to the Zero-Knowledge Vault under faculty ID <strong>{teacherUser?.id}</strong>.
          </p>
          <button className="btn btn-primary" onClick={onGoToSetting}>
            <span>📝</span> Open Question Setting Portal
          </button>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {submissions.map((sub, idx) => (
            <div key={idx} className="glass-card" style={{ padding: '20px 24px', display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <h3 style={{ fontSize: 17, fontWeight: 800, color: 'var(--text-primary)', margin: 0 }}>
                      {sub.subject}
                    </h3>
                    <span className="badge badge-cyan" style={{ fontSize: 10 }}>
                      {sub.questions_count} Questions
                    </span>
                    <span className="badge badge-emerald" style={{ fontSize: 10 }}>
                      {sub.total_marks} Marks
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                    Vaulted on: {sub.submitted_at ? new Date(sub.submitted_at).toLocaleString() : 'Recently'} · Department: {sub.department || teacherUser?.dept}
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="badge badge-violet" style={{ fontSize: 11, padding: '4px 10px' }}>
                    🔒 AES-256-GCM + RSA-OAEP
                  </span>
                  <span className="badge badge-online" style={{ fontSize: 11, padding: '4px 10px' }}>
                    VAULT LOCKED
                  </span>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--bg-glass)', borderRadius: 10, fontSize: 12, color: 'var(--text-secondary)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span>🛡️</span>
                  <span>
                    Zero-Knowledge Isolation: Paper ID tagged with <strong>{sub.author_id}</strong> ({sub.author_name}). Other teachers cannot access or preview this paper.
                  </span>
                </div>
                <span style={{ color: 'var(--emerald)', fontWeight: 700 }}>
                  ✓ VERIFIED & STORED
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function App() {
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const saved = localStorage.getItem('securestamp_auth_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });

  const [teacherTab, setTeacherTab] = useState('setting'); // 'setting' | 'blueprint' | 'submissions'
  const [activeTab, setActiveTab] = useState('vault'); // admin tabs: vault | entropy | edge | ingestion
  const [serverOnline, setServerOnline] = useState(false);
  const [logs, setLogs] = useState([]);
  const [vaultStats, setVaultStats] = useState({ total: 0, subjects: [], records: [] });
  const [entropy, setEntropy] = useState('');
  const [clock, setClock] = useState(now());

  // ── Controller of Examinations (COE) Academic Hierarchy State ──
  const [controllerDept, setControllerDept] = useState("Department of Information Technology");
  const [controllerYear, setControllerYear] = useState("Final Year (BE)");
  const [controllerSem, setControllerSem] = useState("Semester VII");
  const [controllerSubject, setControllerSubject] = useState("Computer Science");

  // Modern Interface Theme State: 'bento' (Warm EdTech) | 'light' | 'emerald' | 'indigo' | 'dark'
  const [theme, setTheme] = useState(() => {
    const saved = localStorage.getItem('securestamp_theme');
    if (!saved || saved === 'dark') return 'bento';
    return saved;
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('securestamp_theme', theme);
  }, [theme]);

  const addLog = useCallback((tag, msg) => {
    setLogs(prev => [...prev.slice(-200), { id: Date.now() + Math.random(), time: now(), tag, msg }]);
  }, []);

  // Live clock
  useEffect(() => {
    const t = setInterval(() => setClock(now()), 1000);
    return () => clearInterval(t);
  }, []);

  // Server health check
  useEffect(() => {
    const check = async () => {
      try {
        await api.health();
        setServerOnline(true);
        addLog('SYSTEM', 'SecureStamp Server ONLINE — Zero-Trust Blind Vault ready.');
      } catch {
        setServerOnline(false);
        addLog('ERROR', 'Cannot reach SecureStamp backend. Start the Render server or run locally.');
      }
    };
    check();
    const t = setInterval(check, 15000);
    return () => clearInterval(t);
  }, [addLog]);

  // Load vault stats
  const refreshVault = useCallback(async () => {
    try {
      const data = await api.getVaultStats();
      setVaultStats(data);
      addLog('VAULT', `Blind Vault Inspector: ${data.total} encrypted blocks found.`);
    } catch (e) {
      addLog('ERROR', `Vault fetch failed: ${e.message}`);
    }
  }, [addLog]);

  useEffect(() => { if (serverOnline) refreshVault(); }, [serverOnline, refreshVault]);

  const handleLogin = (user) => {
    setCurrentUser(user);
    localStorage.setItem('securestamp_auth_user', JSON.stringify(user));
    if (user.role === 'teacher') {
      setTeacherTab('setting');
    } else {
      setActiveTab('vault');
    }
    toast.success(`Welcome, ${user.name}!`);
    addLog('SYSTEM', `${user.role.toUpperCase()} authenticated: ${user.name} [${user.id}], ${user.dept}`);
  };

  const handleLogout = () => {
    setCurrentUser(null);
    localStorage.removeItem('securestamp_auth_user');
    toast('Logged out of session', { icon: '👋' });
    addLog('SYSTEM', 'User session terminated. Logged out.');
  };

  // Admin tabs (COE Console: Blueprint is reserved exclusively for the Faculty / Paper Setter)
  const adminTabs = [
    { id: 'vault',     label: '🔒 Blind Vault',          },
    { id: 'entropy',   label: '🌐 Entropy & Server',     },
    { id: 'edge',      label: '🖨️ Edge Print Node',      },
    { id: 'ingestion', label: '👩‍🏫 Paper Setter Preview',},
  ];

  // ── 1. IF NOT LOGGED IN: SHOW SEPARATE LOGIN PAGE ──
  if (!currentUser) {
    return (
      <div className="app-wrapper">
        <Toaster
          position="top-right"
          toastOptions={{
            style: { background: '#0F1525', color: '#E2E8F0', border: '1px solid rgba(255,255,255,0.1)' },
            success: { iconTheme: { primary: '#10B981', secondary: '#0F1525' } },
            error: { iconTheme: { primary: '#F43F5E', secondary: '#0F1525' } },
          }}
        />
        <LoginPage
          onLogin={handleLogin}
          theme={theme}
          setTheme={setTheme}
          serverOnline={serverOnline}
        />
      </div>
    );
  }

  // ── 2. IF TEACHER: SHOW DEDICATED TEACHER PORTAL ONLY (NO EDGE PRINT / NO ADMIN TABS) ──
  if (currentUser.role === 'teacher') {
    return (
      <div className="app-wrapper">
        <Toaster
          position="top-right"
          toastOptions={{
            style: { background: '#0F1525', color: '#E2E8F0', border: '1px solid rgba(255,255,255,0.1)' },
            success: { iconTheme: { primary: '#10B981', secondary: '#0F1525' } },
            error: { iconTheme: { primary: '#F43F5E', secondary: '#0F1525' } },
          }}
        />

        {/* Dedicated Teacher Top Navigation Bar */}
        <header className="header" style={{ marginBottom: 16 }}>
          <div className="logo-group">
            <div className="logo-icon">👩‍🏫</div>
            <div>
              <h1 className="logo-title">SECURESTAMP · FACULTY PORTAL</h1>
              <p className="logo-sub">CONFIDENTIAL QUESTION PAPER SETTING & ISOLATED VAULT</p>
            </div>
          </div>
          <div className="header-right">
            {/* Theme Switcher */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: 13 }}>🎨</span>
              <select
                className="theme-select"
                value={theme}
                onChange={e => setTheme(e.target.value)}
                title="Interface Color Theme"
              >
                <option value="bento">🌾 Warm Bento Cream (Templates)</option>
                <option value="light">☀️ Academic Light</option>
                <option value="emerald">🌿 Campus Emerald</option>
                <option value="indigo">🌙 Velvet Indigo</option>
                <option value="dark">🌌 Cyber Dark</option>
              </select>
            </div>

            <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
              <span className="pulse-dot" />
              {serverOnline ? 'SERVER ONLINE' : 'SERVER OFFLINE'}
            </span>
            <span className="badge badge-cyan">
              <span className="pulse-dot pulse-cyan" />
              FACULTY SANDBOX
            </span>
            <span className="live-clock">{clock}</span>

            <button className="signout-btn" onClick={handleLogout} title="Sign Out of Faculty Portal">
              <span>🚪</span> Sign Out
            </button>
          </div>
        </header>

        {/* Teacher Profile Bar */}
        <div className="teacher-bar">
          <div className="teacher-profile">
            <div className="teacher-avatar">👩‍🏫</div>
            <div>
              <div className="teacher-name">
                <span>{currentUser.name}</span>
                <span className="badge badge-violet" style={{ fontSize: 10, padding: '2px 8px' }}>{currentUser.id}</span>
                <span className="badge badge-online" style={{ fontSize: 10, padding: '2px 8px' }}>FACULTY VERIFIED</span>
                <span className="badge badge-pink" style={{ fontSize: 10, padding: '2px 8px' }}>ISOLATED ACCESS</span>
              </div>
              <div className="teacher-dept">
                {currentUser.dept} {currentUser.qualification ? `· 🎓 ${currentUser.qualification}` : ''} · {currentUser.college || "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts"}
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              🔒 Zero-Knowledge Isolation: Other teachers cannot view your question papers.
            </span>
          </div>
        </div>

        {/* Teacher Navigation Tabs */}
        <nav className="tab-nav" style={{ marginBottom: 20 }}>
          <button
            className={`tab-btn ${teacherTab === 'setting' ? 'active' : ''}`}
            onClick={() => setTeacherTab('setting')}
          >
            📝 Set Exam Questions & Pool
          </button>
          <button
            className={`tab-btn ${teacherTab === 'blueprint' ? 'active' : ''}`}
            onClick={() => setTeacherTab('blueprint')}
          >
            📐 Blueprint & Pattern
          </button>
          <button
            className={`tab-btn ${teacherTab === 'submissions' ? 'active' : ''}`}
            onClick={() => setTeacherTab('submissions')}
          >
            📁 My Vaulted Submissions
          </button>
        </nav>

        {/* Teacher Content Panels */}
        <ErrorBoundary>
          <div className="tab-panels">
            {teacherTab === 'setting' && (
              <IngestionTab
                addLog={addLog}
                refreshVault={refreshVault}
                serverOnline={serverOnline}
                teacherUser={currentUser}
                onGoToBlueprint={() => setTeacherTab('blueprint')}
                onVaultSuccess={(subj) => {
                  setTeacherTab('blueprint');
                  toast.success(`Questions vaulted! Now configure Blueprint pattern for ${subj || 'your exam'}.`, { duration: 4500, icon: '📐' });
                }}
              />
            )}
            {teacherTab === 'blueprint' && (
              <BlueprintTab
                addLog={addLog}
                serverOnline={serverOnline}
                vaultStats={vaultStats}
              />
            )}
            {teacherTab === 'submissions' && (
              <TeacherSubmissionsTab
                teacherUser={currentUser}
                addLog={addLog}
                refreshVault={refreshVault}
                onGoToSetting={() => setTeacherTab('setting')}
              />
            )}
          </div>
        </ErrorBoundary>
      </div>
    );
  }

  // ── 3. IF ADMIN: SHOW CONTROLLER OF EXAMINATIONS (COE) MASTER SUITE ──
  return (
    <div className="app-wrapper">
      <Toaster
        position="top-right"
        toastOptions={{
          style: { background: '#0F1525', color: '#E2E8F0', border: '1px solid rgba(255,255,255,0.1)' },
          success: { iconTheme: { primary: '#10B981', secondary: '#0F1525' } },
          error: { iconTheme: { primary: '#F43F5E', secondary: '#0F1525' } },
        }}
      />

      {/* ── COE HEADER ── */}
      <header className="header">
        <div className="logo-group">
          <div className="logo-icon">🛡️</div>
          <div>
            <h1 className="logo-title">PROJECT SECURESTAMP · COE STATION</h1>
            <p className="logo-sub">ZERO-TRUST EPHEMERAL EXAM PRINTING ECOSYSTEM</p>
          </div>
        </div>
        <div className="header-right">
          {/* Theme Switcher */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 13 }}>🎨</span>
            <select
              className="theme-select"
              value={theme}
              onChange={e => setTheme(e.target.value)}
              title="Interface Color Theme"
            >
              <option value="bento">🌾 Warm Bento Cream (Templates)</option>
              <option value="light">☀️ Academic Light</option>
              <option value="emerald">🌿 Campus Emerald</option>
              <option value="indigo">🌙 Velvet Indigo</option>
              <option value="dark">🌌 Cyber Dark</option>
            </select>
          </div>

          <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
            <span className="pulse-dot" />
            {serverOnline ? 'SERVER ONLINE' : 'SERVER OFFLINE'}
          </span>
          <span className="badge badge-cyan">
            <span className="pulse-dot pulse-cyan" />
            COE MASTER CONSOLE
          </span>
          <span className="live-clock">{clock}</span>

          <button className="signout-btn" onClick={handleLogout} title="Sign Out of COE Station">
            <span>🚪</span> Sign Out
          </button>
        </div>
      </header>

      {/* ── COE PROFILE BANNER ── */}
      <div className="teacher-bar">
        <div className="teacher-profile">
          <div className="teacher-avatar">🏛️</div>
          <div>
            <div className="teacher-name">
              <span>{currentUser.name}</span>
              <span className="badge badge-violet" style={{ fontSize: 10, padding: '2px 8px' }}>{currentUser.id}</span>
              <span className="badge badge-online" style={{ fontSize: 10, padding: '2px 8px' }}>CHIEF CONTROLLER</span>
            </div>
            <div className="teacher-dept">
              {currentUser.dept} · {currentUser.college}
            </div>
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            🏛️ Master Examination Blueprint, Blind Vault, and Thermal Print Authorization.
          </span>
        </div>
      </div>

      {/* ── STATS ROW ── */}
      <StatsRow stats={vaultStats} serverOnline={serverOnline} />

      {/* ── SECURITY FLOW ── */}
      <SecurityFlow />

      {/* ── COE TABS ── */}
      <nav className="tab-nav">
        {adminTabs.map(t => (
          <button
            key={t.id}
            className={`tab-btn ${activeTab === t.id ? 'active' : ''}`}
            onClick={() => setActiveTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </nav>

      {/* ── TAB PANELS ── */}
      <ErrorBoundary>
        <div className="tab-panels">
          {activeTab === 'vault' && (
            <VaultTab
              vaultStats={vaultStats}
              refreshVault={refreshVault}
              addLog={addLog}
              controllerDept={controllerDept}
              setControllerDept={setControllerDept}
              controllerYear={controllerYear}
              setControllerYear={setControllerYear}
              controllerSem={controllerSem}
              setControllerSem={setControllerSem}
              controllerSubject={controllerSubject}
              setControllerSubject={setControllerSubject}
              onGoToEdge={() => setActiveTab('edge')}
            />
          )}
          {activeTab === 'entropy' && (
            <EntropyTab addLog={addLog} entropy={entropy} setEntropy={setEntropy} serverOnline={serverOnline} vaultStats={vaultStats} />
          )}
          {activeTab === 'edge' && (
            <EdgeNodeTab
              addLog={addLog}
              serverOnline={serverOnline}
              clock={clock}
              vaultStats={vaultStats}
              controllerDept={controllerDept}
              setControllerDept={setControllerDept}
              controllerYear={controllerYear}
              setControllerYear={setControllerYear}
              controllerSem={controllerSem}
              setControllerSem={setControllerSem}
              controllerSubject={controllerSubject}
              setControllerSubject={setControllerSubject}
              currentUser={currentUser}
            />
          )}
          {activeTab === 'ingestion' && (
            <IngestionTab addLog={addLog} refreshVault={refreshVault} serverOnline={serverOnline} teacherUser={currentUser} />
          )}
        </div>
      </ErrorBoundary>

      {/* ── TERMINAL ── */}
      <Terminal logs={logs} onClear={() => setLogs([])} />
    </div>
  );
}

// ── STATS ROW ──────────────────────────────────────────────────────────────────
function StatsRow({ stats, serverOnline }) {
  const cards = [
    { color: 'cyan',   icon: '🔒', value: stats.total || 0,       label: 'Encrypted Blocks' },
    { color: 'green',  icon: '🛡️', value: 'AES-256',              label: 'Encryption Algo' },
    { color: 'pink',   icon: '🔑', value: 'RSA-2048',             label: 'Key Wrapping' },
    { color: 'violet', icon: '💾', value: '0',                    label: 'Plaintext Stored' },
    { color: 'amber',  icon: '🌐', value: serverOnline ? 'ON' : 'OFF', label: 'Blind Server' },
  ];
  return (
    <div className="stats-row">
      {cards.map((c, i) => (
        <div key={i} className={`stat-card stat-${c.color}`}>
          <div className="stat-icon">{c.icon}</div>
          <div>
            <div className="stat-value">{c.value}</div>
            <div className="stat-label">{c.label}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ── SECURITY FLOW ──────────────────────────────────────────────────────────────
function SecurityFlow() {
  const nodes = [
    { icon: '📷', label: 'AI OCR\nIngestion',    color: '#F59E0B' },
    { icon: '🔒', label: 'AES-256-GCM\nEncrypt', color: '#8B5CF6' },
    { icon: '🗄️', label: 'Blind Vault\nStorage',  color: '#3B82F6' },
    { icon: '🌐', label: 'Zero-Knowledge\nServer', color: '#00F2FE' },
    { icon: '🖨️', label: 'Ephemeral\nRAM Print',  color: '#10B981' },
    { icon: '🔥', label: 'os.urandom\nShredder',   color: '#F43F5E' },
  ];
  return (
    <div className="glass-card flow-card mb-20">
      <div className="section-header">
        <h2 className="section-title">⚡ Zero-Trust Security Pipeline</h2>
        <span className="badge badge-violet">6-Stage Cryptographic Flow</span>
      </div>
      <div className="flow-diagram">
        {nodes.map((n, i) => (
          <React.Fragment key={i}>
            <div className="flow-node">
              <div className="flow-icon-wrap" style={{ borderColor: n.color + '55', background: n.color + '15' }}>
                <span style={{ fontSize: 26 }}>{n.icon}</span>
              </div>
              <span className="flow-label" style={{ color: n.color }}>
                {n.label.split('\n').map((l, j) => <span key={j}>{l}{j === 0 && <br />}</span>)}
              </span>
            </div>
            {i < nodes.length - 1 && <div className="flow-arrow">→</div>}
          </React.Fragment>
        ))}
      </div>
    </div>
  );
}

// ── INGESTION TAB (TEACHER QUESTION PORTAL) ──────────────────────────────────
function IngestionTab({ addLog, refreshVault, serverOnline, teacherUser, onVaultSuccess, onGoToBlueprint }) {
  const [pin, setPin] = useState('1234');
  const [inputMode, setInputMode] = useState('builder'); // 'builder' (Interactive) | 'files' (Multi-Page Upload) | 'text' (Quick Paste)
  const [typedSubject, setTypedSubject] = useState('Computer Science');
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [typedContent, setTypedContent] = useState('');
  const [quickPasteMode, setQuickPasteMode] = useState('pools'); // 'pools' (Separate 2M & 5M) | 'combined'
  const [typedContent2M, setTypedContent2M] = useState('');
  const [typedContent5M, setTypedContent5M] = useState('');
  const [uploadedMeta, setUploadedMeta] = useState(null);
  const [showSecurityDetails, setShowSecurityDetails] = useState(false);

  // Exam / Assessment Category: 'ia1' (Class Test 1 - 20M) | 'ia2' (Class Test 2 - 20M) | 'ese' (Semester End - 60/80M) | 'custom'
  const [examType, setExamType] = useState('ia1');

  // Question Pool View Mode: 'table' (Autonomous 5-Col Grid) | 'cards'
  const [builderViewMode, setBuilderViewMode] = useState('table');

  // ── SEPARATE QUESTION POOL A: Q.1 COMPULSORY SUB-QUESTIONS (2, 2, 1 MARKS) ──
  const [poolAQuestions, setPoolAQuestions] = useState([
    {
      id: 'A1',
      q_label: '1.a',
      content: "Differentiate between Information Retrieval and Data Retrieval.",
      marks: 2,
      difficulty: "Easy",
      bloom_level: "L3-Apply",
      co_mapping: "CO1"
    },
    {
      id: 'A2',
      q_label: '1.b',
      content: "Differentiate between a Web Browser and a Search Engine.",
      marks: 2,
      difficulty: "Easy",
      bloom_level: "L3-Apply",
      co_mapping: "CO1"
    },
    {
      id: 'A3',
      q_label: '1.c',
      content: "Define Information Retrieval.",
      marks: 1,
      difficulty: "Easy",
      bloom_level: "L1-Remember",
      co_mapping: "CO1"
    }
  ]);

  // ── SEPARATE QUESTION POOL B: DESCRIPTIVE Q.2 TO Q.5 QUESTIONS (5 MARKS EACH) ──
  const [poolBQuestions, setPoolBQuestions] = useState([
    {
      id: 'B1',
      q_label: '2',
      content: "Explain the major components of an Information System.",
      marks: 5,
      difficulty: "Medium",
      bloom_level: "L2-Understand",
      co_mapping: "CO1"
    },
    {
      id: 'B2',
      q_label: '3',
      content: "Explain the taxonomy of Information Retrieval Models.",
      marks: 5,
      difficulty: "Medium",
      bloom_level: "L2-Understand",
      co_mapping: "CO2"
    },
    {
      id: 'B3',
      q_label: '4',
      content: "Explain the Vector Space Model.",
      marks: 5,
      difficulty: "Medium",
      bloom_level: "L2-Understand",
      co_mapping: "CO2"
    },
    {
      id: 'B4',
      q_label: '5',
      content: "Explain Query and Types of Query Language with suitable examples.",
      marks: 5,
      difficulty: "Medium",
      bloom_level: "L2-Understand",
      co_mapping: "CO3"
    }
  ]);

  // Combined accessor for backward compatibility
  const builderQuestions = [...poolAQuestions, ...poolBQuestions];

  // Quick Paste Drawers for Pool A and Pool B
  const [showPoolAPaste, setShowPoolAPaste] = useState(false);
  const [poolAPasteText, setPoolAPasteText] = useState('');
  const [showPoolBPaste, setShowPoolBPaste] = useState(false);
  const [poolBPasteText, setPoolBPasteText] = useState('');

  // Course Outcome (CO) options: 'default' | 'custom'
  const [coOption, setCoOption] = useState('default');
  const [customCos, setCustomCos] = useState([
    'CO1: Understand Cryptographic Foundations & Zero-Trust',
    'CO2: Implement Symmetric & Asymmetric Encryption Algorithms',
    'CO3: Analyze Network Protocols & Authentication Mechanisms',
    'CO4: Design Ephemeral Memory & Key Management Architectures'
  ]);
  const [newCoText, setNewCoText] = useState('');

  // Streamlined 3-Step Wizard & View Mode State
  const [wizardStep, setWizardStep] = useState(1); // 1: Input | 2: Review & Verify | 3: Vaulted & Done
  const [reviewViewMode, setReviewViewMode] = useState('cards'); // 'cards' | 'table'
  const [previewModalOpen, setPreviewModalOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState(null);
  const [reviewedQuestions, setReviewedQuestions] = useState([]);
  const [spellingCorrections, setSpellingCorrections] = useState([]);
  const [verifiedChecked, setVerifiedChecked] = useState(false);

  const [stages, setStages] = useState([
    { id: 'rsa',    icon: '🔑', label: 'RSA-2048 Keypair Generation',                  status: 'pending' },
    { id: 'ocr',    icon: '📷', label: 'AI OCR / Document Parsing & Translation',       status: 'pending' },
    { id: 'nlp',    icon: '🧠', label: 'NLP Bloom Taxonomy & Difficulty Classifier',   status: 'pending' },
    { id: 'aes',    icon: '🔒', label: 'AES-256-GCM Question Block Encryption',         status: 'pending' },
    { id: 'wrap',   icon: '🔑', label: 'RSA-OAEP AES Key Wrapping',                     status: 'pending' },
    { id: 'vault',  icon: '🗄️', label: 'Ciphertext Blob → vault.db Storage',            status: 'pending' },
    { id: 'purge',  icon: '🔥', label: 'Zero-Knowledge Memory Purge',                   status: 'pending' },
  ]);
  const [running, setRunning] = useState(false);
  const [cipherPreview, setCipherPreview] = useState('');
  const fileInputRef = useRef(null);
  const fullPaperPdfRef = useRef(null);
  const poolAPdfRef = useRef(null);
  const poolBPdfRef = useRef(null);
  const [uploadLoading, setUploadLoading] = useState(false);

  const getFileIcon = (file) => {
    if (!file) return '📄';
    const name = file.name.toLowerCase();
    if (name.endsWith('.pdf')) return '📕';
    if (name.endsWith('.docx') || name.endsWith('.doc')) return '📘';
    if (name.endsWith('.txt')) return '📝';
    return '🖼️';
  };

  const setStageStatus = (id, status) =>
    setStages(prev => prev.map(s => s.id === id ? { ...s, status } : s));

  // Multi-File & Multi-Page selection handler
  const handleFileChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      const filesArr = Array.from(e.target.files);
      setSelectedFiles(prev => [...prev, ...filesArr]);
      toast.success(`Added ${filesArr.length} file(s) to upload pool!`);
    }
  };

  const removeFile = (idx) => {
    setSelectedFiles(prev => prev.filter((_, i) => i !== idx));
  };

  // ── AUTO-SPLIT UPLOADED QUESTION PDF INTO POOL A (2M/1M) & POOL B (5M) ──
  const handleAutoSplitPdfUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploadLoading(true);
    toast.loading(`Extracting questions from ${file.name}...`, { id: 'pdf-split' });

    try {
      const coList = coOption === 'custom' ? customCos : null;
      const res = await api.previewUpload([file], typedSubject, coList);
      const extracted = res.questions || [];

      if (extracted.length === 0) {
        toast.error('No readable questions found in the uploaded file.', { id: 'pdf-split' });
        setUploadLoading(false);
        return;
      }

      // Separate into Pool Part A (<= 2 Marks) and Pool Part B (>= 5 Marks)
      const newPartA = [];
      const newPartB = [];

      extracted.forEach((q, idx) => {
        const marks = Number(q.marks) || 5;
        const isPartA = marks <= 2 || (q.q_label && q.q_label.startsWith('1.'));

        if (isPartA) {
          const subChar = String.fromCharCode(97 + newPartA.length);
          newPartA.push({
            id: `A-${Date.now()}-${idx}`,
            q_label: q.q_label || `1.${subChar}`,
            content: q.content,
            marks: marks <= 1 ? 1 : 2,
            difficulty: q.difficulty || 'Easy',
            bloom_level: q.bloom_level || (marks <= 1 ? 'L1-Remember' : 'L3-Apply'),
            co_mapping: q.co_mapping || 'CO1'
          });
        } else {
          newPartB.push({
            id: `B-${Date.now()}-${idx}`,
            q_label: q.q_label || `${newPartB.length + 2}`,
            content: q.content,
            marks: 5,
            difficulty: q.difficulty || 'Medium',
            bloom_level: q.bloom_level || 'L2-Understand',
            co_mapping: q.co_mapping || 'CO2'
          });
        }
      });

      if (newPartA.length > 0) setPoolAQuestions(newPartA);
      if (newPartB.length > 0) setPoolBQuestions(newPartB);

      toast.success(
        `Extracted ${extracted.length} questions: ${newPartA.length} assigned to Pool Part A (2 & 1 Marks) and ${newPartB.length} assigned to Pool Part B (5 Marks)!`,
        { id: 'pdf-split', duration: 5000 }
      );
    } catch (err) {
      toast.error(`Extraction failed: ${err.message}`, { id: 'pdf-split' });
    } finally {
      setUploadLoading(false);
      e.target.value = null;
    }
  };

  // Upload dedicated PDF for Pool Part A (2M & 1M)
  const handlePoolAPdfUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploadLoading(true);
    toast.loading(`Extracting 2M/1M questions from ${file.name}...`, { id: 'pdf-part-a' });

    try {
      const coList = coOption === 'custom' ? customCos : null;
      const res = await api.previewUpload([file], typedSubject, coList);
      const extracted = res.questions || [];

      if (extracted.length === 0) {
        toast.error('No questions found in file.', { id: 'pdf-part-a' });
        setUploadLoading(false);
        return;
      }

      const formatted = extracted.map((q, idx) => {
        const subChar = String.fromCharCode(97 + poolAQuestions.length + idx);
        const marks = Number(q.marks) || 2;
        return {
          id: `A-${Date.now()}-${idx}`,
          q_label: q.q_label || `1.${subChar}`,
          content: q.content,
          marks: marks <= 1 ? 1 : 2,
          difficulty: q.difficulty || 'Easy',
          bloom_level: q.bloom_level || 'L3-Apply',
          co_mapping: q.co_mapping || 'CO1'
        };
      });

      setPoolAQuestions(prev => [...prev, ...formatted]);
      toast.success(`Added ${formatted.length} questions to Pool Part A!`, { id: 'pdf-part-a' });
    } catch (err) {
      toast.error(`Failed: ${err.message}`, { id: 'pdf-part-a' });
    } finally {
      setUploadLoading(false);
      e.target.value = null;
    }
  };

  // Upload dedicated PDF for Pool Part B (5M)
  const handlePoolBPdfUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploadLoading(true);
    toast.loading(`Extracting 5-mark questions from ${file.name}...`, { id: 'pdf-part-b' });

    try {
      const coList = coOption === 'custom' ? customCos : null;
      const res = await api.previewUpload([file], typedSubject, coList);
      const extracted = res.questions || [];

      if (extracted.length === 0) {
        toast.error('No questions found in file.', { id: 'pdf-part-b' });
        setUploadLoading(false);
        return;
      }

      const formatted = extracted.map((q, idx) => ({
        id: `B-${Date.now()}-${idx}`,
        q_label: q.q_label || `${poolBQuestions.length + idx + 2}`,
        content: q.content,
        marks: 5,
        difficulty: q.difficulty || 'Medium',
        bloom_level: q.bloom_level || 'L2-Understand',
        co_mapping: q.co_mapping || 'CO2'
      }));

      setPoolBQuestions(prev => [...prev, ...formatted]);
      toast.success(`Added ${formatted.length} 5-mark questions to Pool Part B!`, { id: 'pdf-part-b' });
    } catch (err) {
      toast.error(`Failed: ${err.message}`, { id: 'pdf-part-b' });
    } finally {
      setUploadLoading(false);
      e.target.value = null;
    }
  };

  // Quick Paste Multiple Questions into Pool Part A (2M & 1M)
  const handleQuickPasteToPoolA = async () => {
    if (!poolAPasteText.trim() || poolAPasteText.trim().length < 5) {
      toast.error('Please paste question statements first.');
      return;
    }
    setUploadLoading(true);
    toast.loading('Extracting questions for Pool Part A...', { id: 'paste-a' });
    try {
      const coList = coOption === 'custom' ? customCos : null;
      const res = await api.previewQuestions(poolAPasteText, typedSubject, coList);
      const extracted = res.questions || [];
      if (extracted.length === 0) {
        toast.error('No questions detected in pasted text.', { id: 'paste-a' });
        setUploadLoading(false);
        return;
      }
      const formatted = extracted.map((q, idx) => {
        const subChar = String.fromCharCode(97 + poolAQuestions.length + idx);
        const marks = Number(q.marks) || 2;
        return {
          id: `A-${Date.now()}-${idx}`,
          q_label: q.q_label || `1.${subChar}`,
          content: q.content,
          marks: marks <= 1 ? 1 : 2,
          difficulty: q.difficulty || 'Easy',
          bloom_level: q.bloom_level || 'L3-Apply',
          co_mapping: q.co_mapping || 'CO1'
        };
      });
      setPoolAQuestions(prev => [...prev, ...formatted]);
      setPoolAPasteText('');
      setShowPoolAPaste(false);
      toast.success(`Extracted & added ${formatted.length} questions to Pool Part A!`, { id: 'paste-a' });
    } catch (e) {
      toast.error(`Extraction error: ${e.message}`, { id: 'paste-a' });
    } finally {
      setUploadLoading(false);
    }
  };

  // Quick Paste Multiple Questions into Pool Part B (5 Marks)
  const handleQuickPasteToPoolB = async () => {
    if (!poolBPasteText.trim() || poolBPasteText.trim().length < 5) {
      toast.error('Please paste question statements first.');
      return;
    }
    setUploadLoading(true);
    toast.loading('Extracting questions for Pool Part B...', { id: 'paste-b' });
    try {
      const coList = coOption === 'custom' ? customCos : null;
      const res = await api.previewQuestions(poolBPasteText, typedSubject, coList);
      const extracted = res.questions || [];
      if (extracted.length === 0) {
        toast.error('No questions detected in pasted text.', { id: 'paste-b' });
        setUploadLoading(false);
        return;
      }
      const formatted = extracted.map((q, idx) => ({
        id: `B-${Date.now()}-${idx}`,
        q_label: `${poolBQuestions.length + idx + 2}`,
        content: q.content,
        marks: 5,
        difficulty: q.difficulty || 'Medium',
        bloom_level: q.bloom_level || 'L2-Understand',
        co_mapping: q.co_mapping || 'CO2'
      }));
      setPoolBQuestions(prev => [...prev, ...formatted]);
      setPoolBPasteText('');
      setShowPoolBPaste(false);
      toast.success(`Extracted & added ${formatted.length} 5-mark questions to Pool Part B!`, { id: 'paste-b' });
    } catch (e) {
      toast.error(`Extraction error: ${e.message}`, { id: 'paste-b' });
    } finally {
      setUploadLoading(false);
    }
  };

  // ── POOL A HELPER FUNCTIONS (Q.1 Compulsory: 2, 2, 1 Marks) ──
  const addPoolAQuestion = (defaultMarks = 2) => {
    const nextSubChar = String.fromCharCode(97 + poolAQuestions.length); // 'a', 'b', 'c', 'd', 'e'
    const defaultCo = coOption === 'custom' && customCos.length > 0 ? customCos[0].split(':')[0].trim() : 'CO1';
    setPoolAQuestions(prev => [
      ...prev,
      {
        id: `A${prev.length + 1}`,
        q_label: `1.${nextSubChar}`,
        content: '',
        marks: defaultMarks,
        difficulty: 'Easy',
        bloom_level: defaultMarks === 1 ? 'L1-Remember' : 'L3-Apply',
        co_mapping: defaultCo
      }
    ]);
    toast.success(`Added Sub-Question 1.${nextSubChar} (${defaultMarks}M) to Pool A!`);
  };

  const updatePoolAQuestion = (idx, field, val) => {
    setPoolAQuestions(prev => prev.map((q, i) => i === idx ? { ...q, [field]: val } : q));
  };

  const deletePoolAQuestion = (idx) => {
    if (poolAQuestions.length <= 1) {
      toast.error('Pool Part A must contain at least 1 question.');
      return;
    }
    setPoolAQuestions(prev => prev.filter((_, i) => i !== idx));
    toast('Question removed from Pool Part A', { icon: '🗑️' });
  };

  // ── POOL B HELPER FUNCTIONS (Descriptive Q.2 to Q.5: 5 Marks Each) ──
  const addPoolBQuestion = () => {
    let maxMain = 1;
    poolBQuestions.forEach(q => {
      const match = (q.q_label || '').match(/^(\d+)/);
      if (match) {
        const n = parseInt(match[1]);
        if (n > maxMain) maxMain = n;
      }
    });
    const nextMain = Math.max(maxMain + 1, poolBQuestions.length + 2);
    const defaultCo = coOption === 'custom' && customCos.length > 0 ? customCos[0].split(':')[0].trim() : 'CO2';
    setPoolBQuestions(prev => [
      ...prev,
      {
        id: `B${prev.length + 1}`,
        q_label: `${nextMain}`,
        content: '',
        marks: 5,
        difficulty: 'Medium',
        bloom_level: 'L2-Understand',
        co_mapping: defaultCo
      }
    ]);
    toast.success(`Added Main Question Q.${nextMain} (5 Marks) to Pool B!`);
  };

  const updatePoolBQuestion = (idx, field, val) => {
    setPoolBQuestions(prev => prev.map((q, i) => i === idx ? { ...q, [field]: val } : q));
  };

  const deletePoolBQuestion = (idx) => {
    if (poolBQuestions.length <= 1) {
      toast.error('Pool Part B must contain at least 1 question.');
      return;
    }
    setPoolBQuestions(prev => prev.filter((_, i) => i !== idx));
    toast('Question removed from Pool Part B', { icon: '🗑️' });
  };

  // Reset / Load official 20 Marks Autonomous Template into both pools
  const load20MarkIaFormat = () => {
    setPoolAQuestions([
      { id: 'A1', q_label: '1.a', content: "Differentiate between Information Retrieval and Data Retrieval.", marks: 2, difficulty: "Easy", bloom_level: "L3-Apply", co_mapping: "CO1" },
      { id: 'A2', q_label: '1.b', content: "Differentiate between a Web Browser and a Search Engine.", marks: 2, difficulty: "Easy", bloom_level: "L3-Apply", co_mapping: "CO1" },
      { id: 'A3', q_label: '1.c', content: "Define Information Retrieval.", marks: 1, difficulty: "Easy", bloom_level: "L1-Remember", co_mapping: "CO1" }
    ]);
    setPoolBQuestions([
      { id: 'B1', q_label: '2', content: "Explain the major components of an Information System.", marks: 5, difficulty: "Medium", bloom_level: "L2-Understand", co_mapping: "CO1" },
      { id: 'B2', q_label: '3', content: "Explain the taxonomy of Information Retrieval Models.", marks: 5, difficulty: "Medium", bloom_level: "L2-Understand", co_mapping: "CO2" },
      { id: 'B3', q_label: '4', content: "Explain the Vector Space Model.", marks: 5, difficulty: "Medium", bloom_level: "L2-Understand", co_mapping: "CO2" },
      { id: 'B4', q_label: '5', content: "Explain Query and Types of Query Language with suitable examples.", marks: 5, difficulty: "Medium", bloom_level: "L2-Understand", co_mapping: "CO3" }
    ]);
    toast.success('⚡ Loaded 20 Marks Autonomous Format (Part A: 2,2,1 Marks + Part B: 5 Marks)!');
  };

  // Live Auto-Spellcheck on any text with pool support
  const runLiveSpellcheck = async (target, poolKey = null, index = null) => {
    let textToCheck = target;
    if (poolKey === 'A' && index !== null) textToCheck = poolAQuestions[index]?.content;
    else if (poolKey === 'B' && index !== null) textToCheck = poolBQuestions[index]?.content;
    else if (poolKey === '2M') textToCheck = typedContent2M;
    else if (poolKey === '5M') textToCheck = typedContent5M;
    else if (!textToCheck) textToCheck = typedContent;

    if (!textToCheck || textToCheck.trim().length < 3) {
      toast.error('Type question text first to run auto-spellcheck!');
      return;
    }
    try {
      const res = await api.spellcheck(textToCheck);
      if (poolKey === 'A' && index !== null) {
        setPoolAQuestions(prev => prev.map((q, i) => i === index ? { ...q, content: res.corrected } : q));
      } else if (poolKey === 'B' && index !== null) {
        setPoolBQuestions(prev => prev.map((q, i) => i === index ? { ...q, content: res.corrected } : q));
      } else if (poolKey === '2M') {
        setTypedContent2M(res.corrected);
      } else if (poolKey === '5M') {
        setTypedContent5M(res.corrected);
      } else {
        setTypedContent(res.corrected);
      }
      if (res.corrections && res.corrections.length > 0) {
        toast.success(`✨ Fixed ${res.corrections.length} typo${res.corrections.length > 1 ? 's' : ''}: ${res.corrections.map(c => `${c.original} → ${c.corrected}`).join(', ')}`);
      } else {
        toast.success('✨ All spellings clean — no typos found!');
      }
    } catch (e) {
      toast.error('Spellcheck error: ' + e.message);
    }
  };

  const handleAddCustomCo = () => {
    if (!newCoText.trim()) return;
    setCustomCos(prev => [...prev, newCoText.trim()]);
    setNewCoText('');
    toast.success('Custom Course Outcome added!');
  };

  const handleRemoveCustomCo = (idx) => {
    setCustomCos(prev => prev.filter((_, i) => i !== idx));
  };

  // Launch 'Last Glimpse' Preview (Runs OCR, Auto-Spellcheck, NLP without locking into vault)
  const openLastGlimpsePreview = async () => {
    if (!serverOnline) { toast.error('Server offline. Cannot generate preview.'); return; }

    setPreviewLoading(true);
    addLog('SYSTEM', `Teacher ${teacherUser?.name || 'Faculty'} requested 'Last Glimpse' preview...`);

    try {
      let data;
      const coList = coOption === 'custom' ? customCos : null;

      if (inputMode === 'builder') {
        const allQuestions = [
          ...poolAQuestions.map(q => ({ ...q, pool_section: 'Part A (Q.1 Compulsory: 2, 2, 1 Marks)' })),
          ...poolBQuestions.map(q => ({ ...q, pool_section: 'Part B (Q.2-Q.5 Descriptive: 5 Marks)' }))
        ];

        const emptyQ = allQuestions.find(q => !q.content || q.content.trim().length < 3);
        if (emptyQ) {
          toast.error(`Please enter question text for Question ${emptyQ.q_label || emptyQ.id || ''}!`);
          setPreviewLoading(false);
          return;
        }

        const questionsList = [];
        let allFixes = [];

        for (let i = 0; i < allQuestions.length; i++) {
          const q = allQuestions[i];
          let corrected = q.content;
          try {
            const scRes = await api.spellcheck(q.content);
            corrected = scRes.corrected;
            if (scRes.corrections) allFixes = [...allFixes, ...scRes.corrections];
          } catch (e) {
            // fallback
          }

          questionsList.push({
            question_id: q.q_label ? `Q.${q.q_label}` : `Q-POOL-${i + 101}`,
            q_label: q.q_label || `${i + 1}`,
            pool_section: q.pool_section,
            subject: typedSubject,
            topic: 'General',
            difficulty: q.difficulty || (q.marks <= 2 ? 'Easy' : 'Medium'),
            bloom_level: q.bloom_level || (q.marks <= 2 ? 'L3-Apply' : 'L2-Understand'),
            co_mapping: q.co_mapping || 'CO1',
            source_lang: 'English',
            marks: Number(q.marks) || (q.marks <= 2 ? 2 : 5),
            content: corrected
          });
        }

        const totalMarks = questionsList.reduce((s, q) => s + (Number(q.marks) || 0), 0);
        data = {
          status: 'SUCCESS',
          subject: typedSubject,
          questions_count: questionsList.length,
          total_marks: totalMarks,
          questions: questionsList,
          spelling_corrections: allFixes,
          filename: `Interactive Question Pool (${examType === 'ia1' ? 'IA-1' : examType === 'ia2' ? 'IA-2' : 'Exam'})`
        };
      } else if (inputMode === 'files') {
        if (selectedFiles.length === 0) {
          toast.error('Please select at least one document or image file!');
          setPreviewLoading(false);
          return;
        }
        data = await api.previewUpload(selectedFiles, typedSubject, coList);
      } else {
        // Mode 3: Quick Paste Full Paper
        if (quickPasteMode === 'pools') {
          const has2M = typedContent2M && typedContent2M.trim().length >= 3;
          const has5M = typedContent5M && typedContent5M.trim().length >= 3;
          if (!has2M && !has5M) {
            toast.error('Please paste questions in at least one section (2 Marks or 5 Marks)!');
            setPreviewLoading(false);
            return;
          }

          let combinedQuestions = [];
          let combinedCorrections = [];

          if (has2M) {
            const data2M = await api.previewQuestions(typedContent2M, typedSubject, coList);
            const qs2M = (data2M.questions || []).map(q => ({
              ...q,
              marks: (Number(q.marks) === 1) ? 1 : 2,
              topic: q.topic || 'Part A (Compulsory)'
            }));
            combinedQuestions = [...combinedQuestions, ...qs2M];
            combinedCorrections = [...combinedCorrections, ...(data2M.spelling_corrections || [])];
          }

          if (has5M) {
            const data5M = await api.previewQuestions(typedContent5M, typedSubject, coList);
            const qs5M = (data5M.questions || []).map(q => ({
              ...q,
              marks: 5,
              topic: q.topic || 'Part B (Analytical)'
            }));
            combinedQuestions = [...combinedQuestions, ...qs5M];
            combinedCorrections = [...combinedCorrections, ...(data5M.spelling_corrections || [])];
          }

          const totalMarks = combinedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0);
          data = {
            status: 'SUCCESS',
            subject: typedSubject,
            questions_count: combinedQuestions.length,
            total_marks: totalMarks,
            questions: combinedQuestions,
            spelling_corrections: combinedCorrections,
            filename: `Quick Paste Pools (${examType === 'ia1' ? 'IA-1' : examType === 'ia2' ? 'IA-2' : 'Exam'})`
          };
        } else {
          if (!typedContent || typedContent.trim().length < 5) {
            toast.error('Please type or paste questions!');
            setPreviewLoading(false);
            return;
          }
          data = await api.previewQuestions(typedContent, typedSubject, coList);
        }
      }

      setPreviewData(data);
      setReviewedQuestions(data.questions || []);
      setVerifiedChecked(false);

      const rawCorrections = data.spelling_corrections || [];
      const uniqueMap = new Map();
      rawCorrections.forEach(c => {
        if (!c.original || !c.corrected) return;
        const key = `${c.original.toLowerCase()}->${c.corrected.toLowerCase()}`;
        if (!uniqueMap.has(key)) {
          uniqueMap.set(key, { original: c.original, corrected: c.corrected, reverted: false });
        }
      });
      const uniqueCorrections = Array.from(uniqueMap.values());
      setSpellingCorrections(uniqueCorrections);
      setWizardStep(2);
      setPreviewModalOpen(false);

      const fixesCount = uniqueCorrections.length;
      if (fixesCount > 0) {
        toast.success(`Preview ready! ${fixesCount} spelling typo${fixesCount > 1 ? 's' : ''} auto-corrected.`);
        addLog('SYSTEM', `Spell Corrector detected ${fixesCount} typos: ${uniqueCorrections.map(c => `${c.original} → ${c.corrected}`).join(', ')}`);
      } else {
        toast.success('Preview ready! Review your question pool before vaulting.');
      }
    } catch (e) {
      toast.error(`Preview failed: ${e.message}`);
      addLog('ERROR', e.message);
    } finally {
      setPreviewLoading(false);
    }
  };

  const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  // Toggle / Revert an individual spelling correction across all questions
  const handleRevertCorrection = (idx) => {
    const item = spellingCorrections[idx];
    if (!item) return;

    const willRevert = !item.reverted;
    const fromWord = willRevert ? item.corrected : item.original;
    const toWord = willRevert ? item.original : item.corrected;

    setReviewedQuestions(prev => prev.map(q => {
      const reg = new RegExp(`\\b${escapeRegex(fromWord)}\\b`, 'gi');
      return {
        ...q,
        content: q.content.replace(reg, toWord)
      };
    }));

    setSpellingCorrections(prev => prev.map((c, i) => i === idx ? { ...c, reverted: willRevert } : c));

    if (willRevert) {
      toast.success(`Restored original word: "${item.original}"`);
      addLog('SPELLCHECK', `Teacher rejected AI change: restored original "${item.original}".`);
    } else {
      toast.success(`Applied AI correction: "${item.original}" → "${item.corrected}"`);
    }
  };

  // Revert all AI corrections back to original teacher text
  const handleRevertAllCorrections = () => {
    let updated = [...reviewedQuestions];
    spellingCorrections.forEach(item => {
      if (!item.reverted) {
        const reg = new RegExp(`\\b${escapeRegex(item.corrected)}\\b`, 'gi');
        updated = updated.map(q => ({
          ...q,
          content: q.content.replace(reg, item.original)
        }));
      }
    });
    setReviewedQuestions(updated);
    setSpellingCorrections(prev => prev.map(c => ({ ...c, reverted: true })));
    toast('All AI corrections reverted to original teacher wording.', { icon: '↩️' });
    addLog('SPELLCHECK', 'Teacher clicked Revert All: restored original question wording.');
  };

  // Accept all AI corrections
  const handleAcceptAllCorrections = () => {
    let updated = [...reviewedQuestions];
    spellingCorrections.forEach(item => {
      if (item.reverted) {
        const reg = new RegExp(`\\b${escapeRegex(item.original)}\\b`, 'gi');
        updated = updated.map(q => ({
          ...q,
          content: q.content.replace(reg, item.corrected)
        }));
      }
    });
    setReviewedQuestions(updated);
    setSpellingCorrections(prev => prev.map(c => ({ ...c, reverted: false })));
    toast.success('All AI corrections accepted.');
  };

  // Update question field inside Last Glimpse modal
  const updateQuestion = (idx, field, val) => {
    setReviewedQuestions(prev => prev.map((q, i) => i === idx ? { ...q, [field]: val } : q));
  };

  const deleteQuestion = (idx) => {
    setReviewedQuestions(prev => prev.filter((_, i) => i !== idx));
    toast('Question removed', { icon: '🗑️' });
  };

  const addNewQuestion = () => {
    const newIdx = reviewedQuestions.length + 1;
    const defaultCo = coOption === 'custom' && customCos.length > 0 ? customCos[0].split(':')[0].trim() : 'CO1';
    setReviewedQuestions(prev => [
      ...prev,
      {
        question_id: `Q-MANUAL-${newIdx + 100}`,
        subject: typedSubject,
        topic: 'General',
        difficulty: 'Medium',
        bloom_level: 'L2-Understand',
        co_mapping: defaultCo,
        source_lang: 'English',
        marks: 5,
        content: 'Type custom question text here...'
      }
    ]);
  };

  // Split composite question block (e.g. multiple questions on separate lines) into individual cards
  const handleSplitQuestion = (idx) => {
    const targetQ = reviewedQuestions[idx];
    if (!targetQ) return;
    const rawLines = (targetQ.content || '')
      .split('\n')
      .map(l => l.trim())
      .filter(l => l.length > 5);

    if (rawLines.length <= 1) {
      toast('This question only has one line. Add lines or separate statements to split.', { icon: 'ℹ️' });
      return;
    }

    const marksPer = Math.max(2, Math.round((Number(targetQ.marks) || 10) / rawLines.length));
    const newQuestions = rawLines.map((line, lIdx) => {
      const cleanContent = line.replace(/^(?:(?:\(?\d+[\.\)]|\(?[a-zA-Z]\)|\(?[ivxIVX]{1,4}\)|[•\-\*])\s*)/, '').trim();
      return {
        ...targetQ,
        question_id: `${targetQ.question_id || 'Q'}-${lIdx + 1}`,
        content: cleanContent || line,
        marks: marksPer,
      };
    });

    setReviewedQuestions(prev => [
      ...prev.slice(0, idx),
      ...newQuestions,
      ...prev.slice(idx + 1)
    ]);
    toast.success(`Split Question into ${newQuestions.length} separate question cards!`, { icon: '✂️' });
  };

  // Confirm and Encrypt into Zero-Knowledge Vault
  const handleConfirmAndVault = async () => {
    if (!verifiedChecked) {
      toast.error('You must tick the verification checkbox to approve questions!');
      return;
    }
    if (reviewedQuestions.length === 0) {
      toast.error('Cannot vault an empty question list!');
      return;
    }

    setPreviewModalOpen(false);
    setRunning(true);
    setStages(prev => prev.map(s => ({ ...s, status: 'pending' })));

    try {
      addLog('HARDWARE', `RSA-2048 Station Keypair initialized for ${teacherUser?.name || 'Faculty'}...`);
      setStageStatus('rsa', 'active');
      await sleep(350);
      setStageStatus('rsa', 'done');

      addLog('OCR', `Document & text validated. Auto-spellcheck verified by ${teacherUser?.name || 'Faculty'}.`);
      setStageStatus('ocr', 'active');
      await sleep(300);
      setStageStatus('ocr', 'done');

      addLog('OCR', `🧠 Bloom Taxonomy (L1..L6) & Course Outcomes (${coOption === 'custom' ? 'Custom' : 'OBE CO1..CO6'}) confirmed.`);
      setStageStatus('nlp', 'active');
      await sleep(300);
      setStageStatus('nlp', 'done');

      addLog('VAULT', 'Generating unique AES-256-GCM encryption keys per question block...');
      setStageStatus('aes', 'active');
      await sleep(350);
      setStageStatus('aes', 'done');

      const chars = '0123456789abcdef';
      setCipherPreview(Array.from({ length: 256 }, () => chars[Math.floor(Math.random() * 16)]).join(''));

      addLog('VAULT', 'Wrapping AES keys with RSA-OAEP Station Public Key...');
      setStageStatus('wrap', 'active');
      await sleep(300);
      setStageStatus('wrap', 'done');

      addLog('VAULT', `Committing verified ciphertext blobs into vault.db (BLIND — zero plaintext stored)...`);
      setStageStatus('vault', 'active');

      const result = await api.confirmVault(
        reviewedQuestions,
        typedSubject,
        pin,
        true,
        teacherUser?.id || 'TR-101',
        teacherUser?.name || 'Faculty',
        teacherUser?.dept || ''
      );

      await sleep(300);
      setStageStatus('vault', 'done');

      addLog('SHREDDER', 'Zero-Knowledge purge: unencrypted question buffers wiped from Python heap.');
      setStageStatus('purge', 'active');
      await sleep(300);
      setStageStatus('purge', 'done');

      if (result?.subject) {
        setUploadedMeta({
          subject: result.subject,
          count: result.questions_count,
          marks: result.total_marks,
          filename: inputMode === 'text' ? 'Direct System Typed' : (selectedFiles && selectedFiles.length > 0 ? selectedFiles.map(f => f.name).join(', ') : 'sample_exam.png')
        });
      }

      setWizardStep(3);
      toast.success(`Exam questions verified & locked in Zero-Knowledge Vault!`);
      await refreshVault();
    } catch (e) {
      toast.error(`Vaulting failed: ${e.message}`);
      addLog('ERROR', e.message);
    } finally {
      setRunning(false);
    }
  };

  const totalPreviewMarks = reviewedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0);
  const easyCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'easy').length;
  const medCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'medium').length;
  const hardCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'hard').length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* ── 3-STEP STREAMLINED WIZARD PROGRESS BAR ── */}
      <div className="wizard-progress">
        <div 
          className={`wizard-step-node ${wizardStep === 1 ? 'active' : wizardStep > 1 ? 'completed' : ''}`}
          onClick={() => { if (!running) setWizardStep(1); }}
        >
          <div className="wizard-num">{wizardStep > 1 ? '✓' : '1'}</div>
          <div className="wizard-step-label">1. Add & Author Questions</div>
        </div>

        <div className={`wizard-connector ${wizardStep >= 2 ? 'active' : ''}`} />

        <div 
          className={`wizard-step-node ${wizardStep === 2 ? 'active' : wizardStep > 2 ? 'completed' : ''}`}
          onClick={() => { if (reviewedQuestions.length > 0 && !running) setWizardStep(2); }}
          title={reviewedQuestions.length === 0 ? 'Extract or add questions first' : 'Review & Verify Question Pool'}
        >
          <div className="wizard-num">{wizardStep > 2 ? '✓' : '2'}</div>
          <div className="wizard-step-label">2. Review & Verify Pool {reviewedQuestions.length > 0 ? `(${reviewedQuestions.length})` : ''}</div>
        </div>

        <div className={`wizard-connector ${wizardStep >= 3 ? 'active' : ''}`} />

        <div className={`wizard-step-node ${wizardStep === 3 ? 'active' : ''}`}>
          <div className="wizard-num">3</div>
          <div className="wizard-step-label">3. Vault Locked & Examination Blueprint</div>
        </div>
      </div>

      {/* ── STEP 1: TEACHER QUESTION AUTHORING & POOL ── */}
      {wizardStep === 1 && (
        <div className="glass-card">
        <div className="section-header" style={{ marginBottom: 16 }}>
          <div>
            <h2 className="section-title" style={{ fontSize: 20, fontWeight: 800 }}>
              <span className="icon">👩‍🏫</span> Faculty Question Authoring & Question Pool
            </h2>
            <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 4 }}>
              Add, paste, or upload multiple questions. Questions form a secure pool from which exam papers are assembled.
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {previewLoading && <span className="badge badge-amber"><span style={{ display:'inline-block', animation:'spin 1s linear infinite' }}>↻</span> PROCESSING</span>}
            {running && <span className="badge badge-cyan"><span style={{ display:'inline-block', animation:'spin 1s linear infinite' }}>↻</span> ENCRYPTING</span>}
          </div>
        </div>

        {/* ── STEP 1: ASSESSMENT / EXAM CATEGORY SELECTION ── */}
        <div style={{ marginBottom: 18 }}>
          <label className="input-label" style={{ fontSize: 12, marginBottom: 8, display: 'flex', alignItems: 'center', gap: 6 }}>
            <span>📋</span> Select Assessment / Exam Category
          </label>
          <div className="exam-type-selector">
            <div
              className={`exam-type-card ${examType === 'ia1' ? 'active' : ''}`}
              onClick={() => { setExamType('ia1'); load20MarkIaFormat(); }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontWeight: 800, fontSize: 13, color: examType === 'ia1' ? 'var(--cyan)' : 'var(--text-primary)' }}>
                  📝 Class Test 1 (IA-1)
                </span>
                <span className="badge badge-cyan" style={{ fontSize: 9.5, padding: '1px 6px' }}>20 Marks</span>
              </div>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Q.1 Compulsory (2,2,1 Marks) + Any 3 of Q.2-Q.5 (5 Marks Each)
              </span>
              <span style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--amber)' }}>
                ⏱️ Duration: 1 Hour (Autonomous Scheme)
              </span>
            </div>

            <div
              className={`exam-type-card ${examType === 'ia2' ? 'active' : ''}`}
              onClick={() => { setExamType('ia2'); load20MarkIaFormat(); }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontWeight: 800, fontSize: 13, color: examType === 'ia2' ? 'var(--cyan)' : 'var(--text-primary)' }}>
                  📝 Class Test 2 (IA-2)
                </span>
                <span className="badge badge-cyan" style={{ fontSize: 9.5, padding: '1px 6px' }}>20 Marks</span>
              </div>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Q.1 Compulsory (2,2,1 Marks) + Any 3 of Q.2-Q.5 (5 Marks Each)
              </span>
              <span style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--amber)' }}>
                ⏱️ Duration: 1 Hour (Autonomous Scheme)
              </span>
            </div>

            <div
              className={`exam-type-card ${examType === 'ese' ? 'active' : ''}`}
              onClick={() => setExamType('ese')}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontWeight: 800, fontSize: 13, color: examType === 'ese' ? 'var(--cyan)' : 'var(--text-primary)' }}>
                  🎓 Semester End (ESE)
                </span>
                <span className="badge badge-violet" style={{ fontSize: 9.5, padding: '1px 6px' }}>60 / 80 Marks</span>
              </div>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Full Semester University / Autonomous Examination
              </span>
              <span style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--amber)' }}>
                ⏱️ Duration: 2 to 3 Hours
              </span>
            </div>

            <div
              className={`exam-type-card ${examType === 'custom' ? 'active' : ''}`}
              onClick={() => setExamType('custom')}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontWeight: 800, fontSize: 13, color: examType === 'custom' ? 'var(--cyan)' : 'var(--text-primary)' }}>
                  ⚙️ Custom / Remedial
                </span>
                <span className="badge badge-pink" style={{ fontSize: 9.5, padding: '1px 6px' }}>Flexible</span>
              </div>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Custom marks allocation & variable question pools
              </span>
              <span style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--amber)' }}>
                ⏱️ Dynamic Duration
              </span>
            </div>
          </div>

          {(examType === 'ia1' || examType === 'ia2') && (
            <div style={{ background: 'rgba(6, 182, 212, 0.08)', border: '1px solid rgba(6, 182, 212, 0.3)', borderRadius: 12, padding: '10px 16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 20 }}>💡</span>
                <div style={{ fontSize: 12.5, color: 'var(--text-primary)' }}>
                  <strong>{examType === 'ia1' ? 'Class Test 1 (IA-1)' : 'Class Test 2 (IA-2)'} Autonomous Scheme:</strong> Q.1 is compulsory with 3 sub-parts (<strong>2M, 2M, 1M = 5 Marks</strong>). Questions 2 to 5 carry <strong>5 Marks each</strong> (Students attempt any 3 out of 4 = <strong>15 Marks</strong>). Max Marks: <strong>20 Marks</strong>.
                </div>
              </div>
              <span className="badge badge-emerald" style={{ fontSize: 11, padding: '4px 10px' }}>
                ✓ 2 Separate Question Pools Active
              </span>
            </div>
          )}
        </div>

        {/* Subject & Authoring Identity Bar */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 14, background: 'var(--bg-glass)', padding: '14px 18px', borderRadius: 16, border: '1px solid var(--border)', marginBottom: 20 }}>
          <div>
            <label className="input-label" style={{ fontSize: 11 }}>Subject / Course Name</label>
            <input
              type="text"
              className="inp"
              placeholder="e.g. Cyber Security, Data Mining, Database Systems"
              value={typedSubject}
              onChange={e => setTypedSubject(e.target.value)}
              style={{ fontWeight: 700 }}
            />
          </div>
          <div>
            <label className="input-label" style={{ fontSize: 11 }}>Paper Setter / Faculty</label>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, height: 46, padding: '0 12px', background: 'var(--bg-panel)', borderRadius: 12, border: '1px solid var(--border)' }}>
              <span style={{ fontSize: 18 }}>👩‍🏫</span>
              <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>{teacherUser?.name || 'Faculty'}</span>
              <span className="badge badge-violet" style={{ fontSize: 10, padding: '2px 8px' }}>{teacherUser?.id || 'TR-101'}</span>
            </div>
          </div>
          <div>
            <label className="input-label" style={{ fontSize: 11 }}>USB Token Security PIN</label>
            <input
              type="password"
              value={pin}
              onChange={e => setPin(e.target.value)}
              placeholder="Default PIN: 1234"
              className="inp"
              style={{ textAlign: 'center', letterSpacing: 2, fontWeight: 700 }}
            />
          </div>
        </div>

        {/* ── 3-WAY EASY METHOD SELECTOR TABS ── */}
        <div style={{ display: 'flex', gap: 10, marginBottom: 20, flexWrap: 'wrap' }}>
          <button
            type="button"
            className={`filter-btn ${inputMode === 'builder' ? 'active' : ''}`}
            style={{ flex: 1, minWidth: 200, padding: '12px 18px', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, fontSize: 13, fontWeight: 700 }}
            onClick={() => setInputMode('builder')}
          >
            <span>📝</span> Interactive Question Pools (Recommended)
          </button>
          <button
            type="button"
            className={`filter-btn ${inputMode === 'files' ? 'active' : ''}`}
            style={{ flex: 1, minWidth: 200, padding: '12px 18px', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, fontSize: 13, fontWeight: 700 }}
            onClick={() => setInputMode('files')}
          >
            <span>📚</span> Multi-Page / Batch Upload (PDF, Word, Images)
          </button>
          <button
            type="button"
            className={`filter-btn ${inputMode === 'text' ? 'active' : ''}`}
            style={{ flex: 1, minWidth: 200, padding: '12px 18px', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, fontSize: 13, fontWeight: 700 }}
            onClick={() => setInputMode('text')}
          >
            <span>✍️</span> Quick Paste Full Paper
          </button>
        </div>

        {/* ── MODE 1: INTERACTIVE QUESTION BUILDER (TWO SEPARATE POOLS) ── */}
        {inputMode === 'builder' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
            {/* Hidden File Inputs for Direct PDF Extraction */}
            <input
              type="file"
              ref={fullPaperPdfRef}
              onChange={handleAutoSplitPdfUpload}
              accept=".pdf,.docx,.doc,image/*,.txt"
              style={{ display: 'none' }}
            />
            <input
              type="file"
              ref={poolAPdfRef}
              onChange={handlePoolAPdfUpload}
              accept=".pdf,.docx,.doc,image/*,.txt"
              style={{ display: 'none' }}
            />
            <input
              type="file"
              ref={poolBPdfRef}
              onChange={handlePoolBPdfUpload}
              accept=".pdf,.docx,.doc,image/*,.txt"
              style={{ display: 'none' }}
            />

            {/* ── CENTRAL QUESTION PDF AUTO-SPLIT BANNER ── */}
            <div className="pdf-upload-banner">
              <div className="pdf-upload-content">
                <div className="pdf-upload-icon">📄</div>
                <div className="pdf-upload-text">
                  <h4>Upload Question Bank or Paper PDF (Auto-Populate Both Pools)</h4>
                  <p>
                    Directly upload a Question Bank or Paper PDF. AI will extract and automatically assign:
                    <br />
                    <strong style={{ color: 'var(--cyan)' }}>• 2M & 1M questions → Pool Part A (Q.1)</strong> &nbsp;|&nbsp; 
                    <strong style={{ color: 'var(--violet)' }}>• 5M questions → Pool Part B (Q.2-Q.5)</strong>
                  </p>
                </div>
              </div>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ padding: '12px 22px', fontSize: 13, fontWeight: 800, display: 'flex', alignItems: 'center', gap: 8, whiteSpace: 'nowrap' }}
                  onClick={() => fullPaperPdfRef.current?.click()}
                  disabled={uploadLoading}
                >
                  {uploadLoading ? (
                    <>
                      <span style={{ display: 'inline-block', animation: 'spin 1s linear infinite' }}>↻</span>
                      <span>Extracting Questions...</span>
                    </>
                  ) : (
                    <>
                      <span>📂</span>
                      <span>Upload Question PDF (Auto-Split Pools)</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* Top Toolbar: Template Load & View Mode Switcher */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'var(--bg-glass-h)', padding: '12px 18px', borderRadius: 12, border: '1px solid var(--border)', flexWrap: 'wrap', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ background: 'linear-gradient(135deg, rgba(139, 92, 246, 0.25), rgba(6, 182, 212, 0.25))', borderColor: 'var(--violet)', color: 'var(--text-primary)', fontWeight: 800, fontSize: 12.5, padding: '7px 14px' }}
                  onClick={load20MarkIaFormat}
                  title="Reload default 20M Autonomous format (Pool A: Q1 [a,b,c] + Pool B: Q2-Q5)"
                >
                  ⚡ Reset to Official 20M IA Template (VPPCOE)
                </button>
                <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  Total Pool: <strong>{poolAQuestions.length + poolBQuestions.length} Questions</strong> ({poolAQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0) + poolBQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0)} Marks total)
                </span>
              </div>

              {/* View Mode Toggle: Grid Table vs Cards */}
              <div style={{ display: 'flex', background: 'var(--bg-deep)', padding: 3, borderRadius: 10, border: '1px solid var(--border)' }}>
                <button
                  type="button"
                  className={`filter-btn ${builderViewMode === 'table' ? 'active' : ''}`}
                  style={{ padding: '6px 12px', fontSize: 11.5, borderRadius: 8 }}
                  onClick={() => setBuilderViewMode('table')}
                  title="5-Column Grid Table View (Q.No | Questions | Marks | CO | BL)"
                >
                  📋 5-Column Grid View
                </button>
                <button
                  type="button"
                  className={`filter-btn ${builderViewMode === 'cards' ? 'active' : ''}`}
                  style={{ padding: '6px 12px', fontSize: 11.5, borderRadius: 8 }}
                  onClick={() => setBuilderViewMode('cards')}
                  title="Card by card detailed view"
                >
                  🃏 Cards View
                </button>
              </div>
            </div>

            {/* ══════════════════════════════════════════════════════════════
                SECTION 1: POOL PART A (Q.1 COMPULSORY SUB-QUESTIONS: 2, 2, 1 MARKS)
               ══════════════════════════════════════════════════════════════ */}
            <div className="pool-section-card pool-a">
              <div className="pool-header-strip">
                <div className="pool-title-group">
                  <div className="pool-title" style={{ color: 'var(--cyan)' }}>
                    <span>🔵</span> Pool Part A: Q.1 Compulsory Sub-Questions (2, 2, 1 Marks)
                    <span className="badge badge-cyan" style={{ fontSize: 11, padding: '2px 8px' }}>
                      Pool Size: {poolAQuestions.length} Questions
                    </span>
                  </div>
                  <div className="pool-desc">
                    These questions feed into <strong>Question No. 1</strong> sub-parts. Required marks for Q.1: <strong>05 Marks</strong> (distributed as <strong>2M, 2M, 1M</strong>). Add multiple 2M and 1M options so the server can randomly choose during paper assembly.
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ border: '1px solid rgba(6, 182, 212, 0.6)', background: 'rgba(6, 182, 212, 0.08)', color: 'var(--cyan)', fontSize: 12, padding: '6px 12px', display: 'flex', alignItems: 'center', gap: 6 }}
                    onClick={() => poolAPdfRef.current?.click()}
                    disabled={uploadLoading}
                    title="Upload a PDF specifically with 2M & 1M questions into Pool Part A"
                  >
                    <span>📁</span> Upload 2M/1M PDF for Pool A
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ border: '1px solid rgba(6, 182, 212, 0.4)', color: 'var(--cyan)', fontSize: 12, padding: '6px 12px' }}
                    onClick={() => addPoolAQuestion(2)}
                    title="Add a 2-Mark sub-question to Pool A"
                  >
                    ➕ Add 2M Sub-Question
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ border: '1px solid rgba(6, 182, 212, 0.4)', color: 'var(--cyan)', fontSize: 12, padding: '6px 12px' }}
                    onClick={() => addPoolAQuestion(1)}
                    title="Add a 1-Mark sub-question to Pool A"
                  >
                    ➕ Add 1M Sub-Question
                  </button>
                </div>
              </div>

              {/* ── INLINE DROPZONE & QUICK PASTE FOR POOL PART A ── */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, margin: '4px 0 10px 0' }}>
                <div
                  className="pool-drop-zone"
                  onClick={() => poolAPdfRef.current?.click()}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={(e) => {
                    e.preventDefault();
                    if (e.dataTransfer.files?.length) {
                      handlePoolAPdfUpload({ target: { files: e.dataTransfer.files } });
                    }
                  }}
                  title="Click or drag PDF/file here to extract questions for Pool Part A"
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span style={{ fontSize: 24 }}>📥</span>
                    <span style={{ fontSize: 13.5, fontWeight: 800, color: 'var(--cyan)' }}>
                      Upload Question Bank PDF / Word / Image for Pool Part A (2M & 1M)
                    </span>
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    Drop files here or click to browse. Questions are auto-extracted as 2M/1M items below without manual typing.
                  </div>
                </div>

                {/* Quick Paste Accordion Toggle */}
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11.5, color: 'var(--cyan)', padding: '2px 8px' }}
                    onClick={() => setShowPoolAPaste(!showPoolAPaste)}
                  >
                    {showPoolAPaste ? '▲ Hide Quick Paste' : '✍️ Or Quick Paste multiple questions for Pool A'}
                  </button>
                </div>

                {showPoolAPaste && (
                  <div style={{ background: 'var(--bg-deep)', padding: 12, borderRadius: 10, border: '1px solid rgba(6, 182, 212, 0.3)', display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <textarea
                      rows={3}
                      className="inp"
                      placeholder="Paste questions here (e.g.&#10;1. Define Information Retrieval&#10;2. Differentiate between search engine and web browser)..."
                      value={poolAPasteText}
                      onChange={e => setPoolAPasteText(e.target.value)}
                      style={{ fontSize: 13, resize: 'vertical' }}
                    />
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{ padding: '6px 14px', fontSize: 12 }}
                        onClick={handleQuickPasteToPoolA}
                        disabled={uploadLoading}
                      >
                        ⚡ Extract & Add to Pool Part A
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Pool A Render: Table or Cards */}
              {builderViewMode === 'table' ? (
                <div className="builder-grid-wrapper">
                  <table className="builder-grid-table">
                    <thead>
                      <tr>
                        <th style={{ width: 85, textAlign: 'center' }}>Sub-Part</th>
                        <th>Question Statement (Q.1 Pool)</th>
                        <th style={{ width: 95, textAlign: 'center' }}>Marks</th>
                        <th style={{ width: 100, textAlign: 'center' }}>CO</th>
                        <th style={{ width: 130, textAlign: 'center' }}>BL (Bloom)</th>
                        <th style={{ width: 90, textAlign: 'center' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {poolAQuestions.map((q, idx) => (
                        <tr key={idx}>
                          <td style={{ textAlign: 'center' }}>
                            <input
                              type="text"
                              className="inp"
                              style={{ width: 70, textAlign: 'center', fontWeight: 800, padding: '6px 4px', fontSize: 13, color: 'var(--cyan)' }}
                              value={q.q_label !== undefined ? q.q_label : `1.${String.fromCharCode(97 + idx)}`}
                              onChange={e => updatePoolAQuestion(idx, 'q_label', e.target.value)}
                              title="Question Label (e.g. 1.a, 1.b, 1.c)"
                            />
                          </td>
                          <td>
                            <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
                              <textarea
                                rows={2}
                                style={{
                                  width: '100%',
                                  resize: 'vertical',
                                  padding: '8px 10px',
                                  fontSize: 13,
                                  lineHeight: 1.45,
                                  background: 'var(--bg-deep)',
                                  color: 'var(--text-primary)',
                                  border: '1px solid var(--border)',
                                  borderRadius: 8
                                }}
                                placeholder="Enter Q.1 sub-question statement..."
                                value={q.content}
                                onChange={e => updatePoolAQuestion(idx, 'content', e.target.value)}
                              />
                              <button
                                type="button"
                                className="spell-clean-btn"
                                style={{ padding: '6px 10px', fontSize: 11, whiteSpace: 'nowrap', marginTop: 2 }}
                                onClick={() => runLiveSpellcheck(q.content, 'A', idx)}
                                title="Auto-Correct Spelling Typos"
                              >
                                ✨ Fix
                              </button>
                            </div>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <select
                              className="inp"
                              style={{ width: 80, textAlign: 'center', fontWeight: 800, color: 'var(--amber)', padding: '6px 4px' }}
                              value={Number(q.marks) || 2}
                              onChange={e => updatePoolAQuestion(idx, 'marks', Number(e.target.value))}
                            >
                              <option value={1}>1 M</option>
                              <option value={2}>2 M</option>
                              <option value={0.5}>0.5 M</option>
                            </select>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <select
                              className="inp"
                              style={{ width: 90, color: 'var(--emerald)', fontWeight: 800, padding: '6px 4px', fontSize: 12 }}
                              value={q.co_mapping || 'CO1'}
                              onChange={e => updatePoolAQuestion(idx, 'co_mapping', e.target.value)}
                            >
                              {coOption === 'custom' && customCos.length > 0 ? (
                                customCos.map((c, ci) => {
                                  const tag = c.split(':')[0].trim();
                                  return <option key={ci} value={tag}>{tag}</option>;
                                })
                              ) : (
                                ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                                  <option key={c} value={c}>{c}</option>
                                ))
                              )}
                            </select>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <select
                              className="inp"
                              style={{ width: 120, fontSize: 11, fontWeight: 700, padding: '6px 4px' }}
                              value={q.bloom_level || 'L3-Apply'}
                              onChange={e => updatePoolAQuestion(idx, 'bloom_level', e.target.value)}
                            >
                              <option value="L1-Remember">L1-Remember</option>
                              <option value="L2-Understand">L2-Understand</option>
                              <option value="L3-Apply">L3-Apply</option>
                              <option value="L4-Analyze">L4-Analyze</option>
                              <option value="L5-Evaluate">L5-Evaluate</option>
                              <option value="L6-Create">L6-Create</option>
                            </select>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ color: 'var(--pink)', padding: '6px 10px', fontSize: 12 }}
                              onClick={() => deletePoolAQuestion(idx)}
                              disabled={poolAQuestions.length <= 1}
                              title="Delete sub-question"
                            >
                              🗑️ Delete
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                /* Cards View for Pool A */
                poolAQuestions.map((q, idx) => (
                  <div key={idx} className="builder-card" style={{ borderColor: 'rgba(6, 182, 212, 0.3)' }}>
                    <div className="builder-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        <span style={{ width: 28, height: 28, borderRadius: '50%', background: 'var(--cyan)', color: '#000', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: 800, fontSize: 12 }}>
                          {idx + 1}
                        </span>
                        <span style={{ fontWeight: 800, fontSize: 14, color: 'var(--text-primary)' }}>
                          Sub-Question Q.{q.q_label || `1.${String.fromCharCode(97 + idx)}`} ({q.marks} Marks)
                        </span>
                        <span className="tag tag-co">{q.co_mapping || 'CO1'}</span>
                        <span className="badge badge-cyan" style={{ fontSize: 10 }}>{q.bloom_level || 'L3-Apply'}</span>
                      </div>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className="spell-clean-btn"
                          onClick={() => runLiveSpellcheck(q.content, 'A', idx)}
                        >
                          ✨ Auto-Fix
                        </button>
                        {poolAQuestions.length > 1 && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ color: 'var(--pink)', padding: '4px 8px' }}
                            onClick={() => deletePoolAQuestion(idx)}
                          >
                            🗑️
                          </button>
                        )}
                      </div>
                    </div>
                    <textarea
                      className="inp"
                      rows={2}
                      style={{ width: '100%', resize: 'vertical' }}
                      value={q.content}
                      onChange={e => updatePoolAQuestion(idx, 'content', e.target.value)}
                      placeholder="Enter Q.1 sub-question statement..."
                    />
                  </div>
                ))
              )}
            </div>

            {/* ══════════════════════════════════════════════════════════════
                SECTION 2: POOL PART B (DESCRIPTIVE Q.2 TO Q.5: 5 MARKS EACH)
               ══════════════════════════════════════════════════════════════ */}
            <div className="pool-section-card pool-b">
              <div className="pool-header-strip">
                <div className="pool-title-group">
                  <div className="pool-title" style={{ color: 'var(--violet)' }}>
                    <span>🟣</span> Pool Part B: Main Descriptive Questions (5 Marks Each — Q.2 to Q.5)
                    <span className="badge badge-violet" style={{ fontSize: 11, padding: '2px 8px' }}>
                      Pool Size: {poolBQuestions.length} Questions
                    </span>
                  </div>
                  <div className="pool-desc">
                    These questions feed into <strong>Questions 2 to 5</strong>. Each question carries <strong>05 Marks</strong>. Students attempt <strong>any 3 out of 4 (15 Marks total)</strong>. Add extra 5-mark questions to provide pool variety.
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ border: '1px solid rgba(139, 92, 246, 0.6)', background: 'rgba(139, 92, 246, 0.08)', color: 'var(--violet)', fontSize: 12, padding: '6px 12px', display: 'flex', alignItems: 'center', gap: 6 }}
                    onClick={() => poolBPdfRef.current?.click()}
                    disabled={uploadLoading}
                    title="Upload a PDF specifically with 5-mark descriptive questions into Pool Part B"
                  >
                    <span>📁</span> Upload 5M PDF for Pool B
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ border: '1px solid rgba(139, 92, 246, 0.4)', color: 'var(--violet)', fontSize: 12, padding: '6px 12px' }}
                    onClick={addPoolBQuestion}
                    title="Add another 5-Mark question to Pool B"
                  >
                    ➕ Add 5-Mark Main Question
                  </button>
                </div>
              </div>

              {/* ── INLINE DROPZONE & QUICK PASTE FOR POOL PART B ── */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, margin: '4px 0 10px 0' }}>
                <div
                  className="pool-drop-zone pool-b-drop"
                  onClick={() => poolBPdfRef.current?.click()}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={(e) => {
                    e.preventDefault();
                    if (e.dataTransfer.files?.length) {
                      handlePoolBPdfUpload({ target: { files: e.dataTransfer.files } });
                    }
                  }}
                  title="Click or drag PDF/file here to extract questions for Pool Part B"
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span style={{ fontSize: 24 }}>📥</span>
                    <span style={{ fontSize: 13.5, fontWeight: 800, color: 'var(--violet)' }}>
                      Upload Question Bank PDF / Word / Image for Pool Part B (5 Marks)
                    </span>
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    Drop files here or click to browse. 5-mark descriptive questions are auto-extracted into rows below without manual typing.
                  </div>
                </div>

                {/* Quick Paste Accordion Toggle */}
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11.5, color: 'var(--violet)', padding: '2px 8px' }}
                    onClick={() => setShowPoolBPaste(!showPoolBPaste)}
                  >
                    {showPoolBPaste ? '▲ Hide Quick Paste' : '✍️ Or Quick Paste multiple questions for Pool B'}
                  </button>
                </div>

                {showPoolBPaste && (
                  <div style={{ background: 'var(--bg-deep)', padding: 12, borderRadius: 10, border: '1px solid rgba(139, 92, 246, 0.3)', display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <textarea
                      rows={3}
                      className="inp"
                      placeholder="Paste 5-mark questions here (e.g.&#10;1. Explain Vector Space Model with diagram&#10;2. Discuss taxonomy of classic IR models)..."
                      value={poolBPasteText}
                      onChange={e => setPoolBPasteText(e.target.value)}
                      style={{ fontSize: 13, resize: 'vertical' }}
                    />
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{ padding: '6px 14px', fontSize: 12 }}
                        onClick={handleQuickPasteToPoolB}
                        disabled={uploadLoading}
                      >
                        ⚡ Extract & Add to Pool Part B
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Pool B Render: Table or Cards */}
              {builderViewMode === 'table' ? (
                <div className="builder-grid-wrapper">
                  <table className="builder-grid-table">
                    <thead>
                      <tr>
                        <th style={{ width: 85, textAlign: 'center' }}>Q. No</th>
                        <th>Question Statement (5 Marks Pool)</th>
                        <th style={{ width: 95, textAlign: 'center' }}>Marks</th>
                        <th style={{ width: 100, textAlign: 'center' }}>CO</th>
                        <th style={{ width: 130, textAlign: 'center' }}>BL (Bloom)</th>
                        <th style={{ width: 90, textAlign: 'center' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {poolBQuestions.map((q, idx) => (
                        <tr key={idx}>
                          <td style={{ textAlign: 'center' }}>
                            <input
                              type="text"
                              className="inp"
                              style={{ width: 70, textAlign: 'center', fontWeight: 800, padding: '6px 4px', fontSize: 13, color: 'var(--violet)' }}
                              value={q.q_label !== undefined ? q.q_label : `${idx + 2}`}
                              onChange={e => updatePoolBQuestion(idx, 'q_label', e.target.value)}
                              title="Question Label (e.g. 2, 3, 4, 5, 6)"
                            />
                          </td>
                          <td>
                            <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
                              <textarea
                                rows={2}
                                style={{
                                  width: '100%',
                                  resize: 'vertical',
                                  padding: '8px 10px',
                                  fontSize: 13,
                                  lineHeight: 1.45,
                                  background: 'var(--bg-deep)',
                                  color: 'var(--text-primary)',
                                  border: '1px solid var(--border)',
                                  borderRadius: 8
                                }}
                                placeholder="Enter 5-mark descriptive question statement..."
                                value={q.content}
                                onChange={e => updatePoolBQuestion(idx, 'content', e.target.value)}
                              />
                              <button
                                type="button"
                                className="spell-clean-btn"
                                style={{ padding: '6px 10px', fontSize: 11, whiteSpace: 'nowrap', marginTop: 2 }}
                                onClick={() => runLiveSpellcheck(q.content, 'B', idx)}
                                title="Auto-Correct Spelling Typos"
                              >
                                ✨ Fix
                              </button>
                            </div>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <span className="badge badge-amber" style={{ fontSize: 12, padding: '4px 8px', fontWeight: 800 }}>
                              5 Marks
                            </span>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <select
                              className="inp"
                              style={{ width: 90, color: 'var(--emerald)', fontWeight: 800, padding: '6px 4px', fontSize: 12 }}
                              value={q.co_mapping || 'CO2'}
                              onChange={e => updatePoolBQuestion(idx, 'co_mapping', e.target.value)}
                            >
                              {coOption === 'custom' && customCos.length > 0 ? (
                                customCos.map((c, ci) => {
                                  const tag = c.split(':')[0].trim();
                                  return <option key={ci} value={tag}>{tag}</option>;
                                })
                              ) : (
                                ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                                  <option key={c} value={c}>{c}</option>
                                ))
                              )}
                            </select>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <select
                              className="inp"
                              style={{ width: 120, fontSize: 11, fontWeight: 700, padding: '6px 4px' }}
                              value={q.bloom_level || 'L2-Understand'}
                              onChange={e => updatePoolBQuestion(idx, 'bloom_level', e.target.value)}
                            >
                              <option value="L1-Remember">L1-Remember</option>
                              <option value="L2-Understand">L2-Understand</option>
                              <option value="L3-Apply">L3-Apply</option>
                              <option value="L4-Analyze">L4-Analyze</option>
                              <option value="L5-Evaluate">L5-Evaluate</option>
                              <option value="L6-Create">L6-Create</option>
                            </select>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ color: 'var(--pink)', padding: '6px 10px', fontSize: 12 }}
                              onClick={() => deletePoolBQuestion(idx)}
                              disabled={poolBQuestions.length <= 1}
                              title="Delete question"
                            >
                              🗑️ Delete
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                /* Cards View for Pool B */
                poolBQuestions.map((q, idx) => (
                  <div key={idx} className="builder-card" style={{ borderColor: 'rgba(139, 92, 246, 0.3)' }}>
                    <div className="builder-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        <span style={{ width: 28, height: 28, borderRadius: '50%', background: 'var(--violet)', color: '#fff', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: 800, fontSize: 12 }}>
                          {idx + 1}
                        </span>
                        <span style={{ fontWeight: 800, fontSize: 14, color: 'var(--text-primary)' }}>
                          Main Question Q.{q.q_label || `${idx + 2}`} (5 Marks)
                        </span>
                        <span className="tag tag-co">{q.co_mapping || 'CO2'}</span>
                        <span className="badge badge-cyan" style={{ fontSize: 10 }}>{q.bloom_level || 'L2-Understand'}</span>
                      </div>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className="spell-clean-btn"
                          onClick={() => runLiveSpellcheck(q.content, 'B', idx)}
                        >
                          ✨ Auto-Fix
                        </button>
                        {poolBQuestions.length > 1 && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ color: 'var(--pink)', padding: '4px 8px' }}
                            onClick={() => deletePoolBQuestion(idx)}
                          >
                            🗑️
                          </button>
                        )}
                      </div>
                    </div>
                    <textarea
                      className="inp"
                      rows={2}
                      style={{ width: '100%', resize: 'vertical' }}
                      value={q.content}
                      onChange={e => updatePoolBQuestion(idx, 'content', e.target.value)}
                      placeholder="Enter 5-mark question statement..."
                    />
                  </div>
                ))
              )}
            </div>

            {/* Combined Footer Strip */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'var(--bg-card)', padding: '14px 20px', borderRadius: 14, border: '1px solid var(--border)', flexWrap: 'wrap', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                  Total Pool: {poolAQuestions.length + poolBQuestions.length} Questions
                </span>
                <span className="tag tag-easy">🔵 {poolAQuestions.length} in Part A (Q.1)</span>
                <span className="tag tag-medium">🟣 {poolBQuestions.length} in Part B (Q.2-Q.5)</span>
              </div>
              <button
                type="button"
                className="btn btn-primary"
                style={{ padding: '10px 20px', fontSize: 13, fontWeight: 800 }}
                onClick={openLastGlimpsePreview}
                disabled={previewLoading || running}
              >
                👁️ Proceed to Step 2: Review & Verify Pool ({poolAQuestions.length + poolBQuestions.length} Questions) →
              </button>
            </div>
          </div>
        )}

        {/* ── MODE 2: MULTI-PAGE / BATCH DOCUMENT UPLOAD ── */}
        {inputMode === 'files' && (
          <div>
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileChange}
              multiple
              accept=".pdf,.docx,.doc,image/*,.txt"
              style={{ display: 'none' }}
            />

            <div
              className="drop-zone"
              onClick={() => fileInputRef.current?.click()}
              style={{ cursor: running || previewLoading ? 'not-allowed' : 'pointer' }}
            >
              <div style={{ fontSize: 48, marginBottom: 12 }}>
                📚
              </div>
              <h3 style={{ color: 'var(--text-primary)', marginBottom: 6, fontSize: 17 }}>
                {selectedFiles.length > 0
                  ? `Selected ${selectedFiles.length} file(s) for Question Pool`
                  : 'Click or Drag to Upload Multi-Page Exam Paper (PDF, Word DOCX, Images)'}
              </h3>
              <p style={{ color: 'var(--text-muted)', fontSize: 13 }}>
                Supports multi-page PDFs or selecting multiple exam question sheets at once · AI OCR and Auto-Spellcheck active
              </p>
              <button
                type="button"
                className="btn btn-primary mt-12"
                style={{ fontSize: 12, padding: '6px 16px' }}
                onClick={(e) => { e.stopPropagation(); fileInputRef.current?.click(); }}
              >
                + Choose Files
              </button>
            </div>

            {/* List of Uploaded Files */}
            {selectedFiles.length > 0 && (
              <div style={{ marginTop: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-secondary)' }}>
                  Selected Document Files ({selectedFiles.length}):
                </div>
                {selectedFiles.map((f, i) => (
                  <div key={i} className="multi-file-item">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span>{getFileIcon(f)}</span>
                      <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{f.name}</span>
                      <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>({(f.size / 1024).toFixed(1)} KB)</span>
                    </div>
                    <button
                      type="button"
                      style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 14 }}
                      onClick={() => removeFile(i)}
                      title="Remove file"
                    >
                      ✕
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* ── MODE 3: QUICK PASTE FULL PAPER (TWO DEDICATED SECTIONS FOR 2M & 5M) ── */}
        {inputMode === 'text' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {/* Header with Sub-mode Toggle (Two Pools vs Single Combined) */}
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 10,
              padding: '12px 16px',
              background: 'var(--bg-glass)',
              borderRadius: 12,
              border: '1px solid var(--border)'
            }}>
              <div>
                <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>
                  📋 Quick Paste Question Input Format
                </span>
                <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                  Paste questions into two separate sections: one for 2 & 1 Marks (Q.1), and one for 5 Marks (Q.2–Q.5).
                </div>
              </div>

              <div style={{ display: 'flex', gap: 6, background: 'rgba(255,255,255,0.04)', padding: '3px', borderRadius: 10, border: '1px solid var(--border)' }}>
                <button
                  type="button"
                  className={`filter-btn ${quickPasteMode === 'pools' ? 'active' : ''}`}
                  style={{ padding: '5px 14px', fontSize: 11.5, borderRadius: 8 }}
                  onClick={() => setQuickPasteMode('pools')}
                >
                  🔀 Two Separate Sections (2M / 1M & 5M)
                </button>
                <button
                  type="button"
                  className={`filter-btn ${quickPasteMode === 'combined' ? 'active' : ''}`}
                  style={{ padding: '5px 14px', fontSize: 11.5, borderRadius: 8 }}
                  onClick={() => setQuickPasteMode('combined')}
                >
                  📄 Single Combined Box
                </button>
              </div>
            </div>

            {quickPasteMode === 'pools' ? (
              /* TWO DEDICATED PASTE SECTIONS */
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                {/* ── SECTION 1: PASTE 2 MARKS & 1 MARK QUESTIONS (POOL PART A) ── */}
                <div style={{
                  background: 'rgba(0, 242, 254, 0.03)',
                  border: '1px solid rgba(0, 242, 254, 0.25)',
                  borderRadius: 14,
                  padding: '16px 18px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 12
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 13.5 }}>
                        📌 Section 1: Paste 2 Marks & 1 Mark Questions (Q.1 Compulsory Pool)
                      </span>
                      <span className="badge badge-cyan" style={{ fontSize: 10.5 }}>
                        2 & 1 MARKS
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 11, padding: '3px 9px', borderColor: 'var(--cyan)', color: 'var(--cyan)' }}
                        onClick={() => {
                          setTypedContent2M(
                            `1. Explain the purpose of True Random Number Generation in cryptography.\n` +
                            `2. State the difference between blind signature and conventional digital signature.\n` +
                            `3. (1 mark) Define hardware isolation in tamper-proof exam roll printing.`
                          );
                          toast.success('Pasted sample 2M & 1M questions!');
                        }}
                      >
                        📋 Sample 2M/1M
                      </button>
                      <button
                        type="button"
                        className="spell-clean-btn"
                        style={{ fontSize: 11, padding: '3px 9px' }}
                        onClick={() => runLiveSpellcheck(typedContent2M, '2M')}
                        title="Check typos in 2M questions"
                      >
                        ✨ Live Auto-Correct
                      </button>
                    </div>
                  </div>

                  <textarea
                    className="inp"
                    rows={6}
                    style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.6, fontSize: 13 }}
                    placeholder={`Paste 2 Marks & 1 Mark questions here (one question per line or numbered).\nQuestions will automatically be assigned 2 Marks each (or 1 Mark if tagged).\nExample:\n1. State the role of physical hardware key switch in secure printing.\n2. Define ephemeral RAM decryption sandbox.\n3. (1 mark) What is the function of HMAC verification?`}
                    value={typedContent2M}
                    onChange={e => setTypedContent2M(e.target.value)}
                  />
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    💡 Questions in this section automatically populate Pool Part A (used for Q.1 compulsory subparts 1.a, 1.b, 1.c).
                  </div>
                </div>

                {/* ── SECTION 2: PASTE 5 MARKS QUESTIONS (POOL PART B) ── */}
                <div style={{
                  background: 'rgba(245, 158, 11, 0.03)',
                  border: '1px solid rgba(245, 158, 11, 0.25)',
                  borderRadius: 14,
                  padding: '16px 18px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 12
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 13.5 }}>
                        📌 Section 2: Paste 5 Marks Questions (Q.2 to Q.5 Descriptive Pool)
                      </span>
                      <span className="badge badge-amber" style={{ fontSize: 10.5 }}>
                        5 MARKS EACH
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 11, padding: '3px 9px', borderColor: 'var(--amber)', color: 'var(--amber)' }}
                        onClick={() => {
                          setTypedContent5M(
                            `1. Explain with a neat block diagram how Zero-Knowledge Blind Vault ensures zero key custody.\n` +
                            `2. Describe the thermal receipt print engine architecture and write-once memory shredding algorithm.\n` +
                            `3. Demonstrate how threshold Shamir Secret Sharing splits the master decryption key among faculty.\n` +
                            `4. Analyze the cryptographic integrity verification pipeline using SHA-256 and HMAC.`
                          );
                          toast.success('Pasted sample 5M questions!');
                        }}
                      >
                        📋 Sample 5M
                      </button>
                      <button
                        type="button"
                        className="spell-clean-btn"
                        style={{ fontSize: 11, padding: '3px 9px' }}
                        onClick={() => runLiveSpellcheck(typedContent5M, '5M')}
                        title="Check typos in 5M questions"
                      >
                        ✨ Live Auto-Correct
                      </button>
                    </div>
                  </div>

                  <textarea
                    className="inp"
                    rows={6}
                    style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.6, fontSize: 13 }}
                    placeholder={`Paste 5 Marks descriptive questions here.\nQuestions will automatically be assigned 5 Marks each.\nExample:\n1. Explain with a neat block diagram the Zero-Trust architecture in autonomous exams.\n2. Describe memory shredding and USB key zero-custody protocol.\n3. Compare AES-GCM-256 authenticated encryption with RSA-4096.\n4. Design an air-gapped thermal printing workflow for confidential question papers.`}
                    value={typedContent5M}
                    onChange={e => setTypedContent5M(e.target.value)}
                  />
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    💡 Questions in this section automatically populate Pool Part B (used for Q.2 to Q.5 choice questions where students attempt 2 or 3).
                  </div>
                </div>
              </div>
            ) : (
              /* SINGLE COMBINED BOX */
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <label className="input-label" style={{ margin: 0 }}>Paste Full Paper Statement (Auto-Extracts Marks)</label>
                  <button
                    type="button"
                    className="spell-clean-btn"
                    onClick={() => runLiveSpellcheck(typedContent)}
                    title="Automatically fix typing typos in text"
                  >
                    ✨ Live Auto-Correct Spelling
                  </button>
                </div>
                <textarea
                  className="inp"
                  rows={8}
                  style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.6, fontSize: 13.5 }}
                  placeholder={`Paste questions here. Auto-spellcheck and OCR cleanup will run automatically.\nExample:\n1. (2 marks) [CO1, L2] Explain how Zero-Trust architecture prevents quetions leaks in autonomous exams.\n2. (5 marks) [CO2, L4] Describe the memory shredding algorithm.\n3. (5 marks) [CO3, L1] State the role of physical hardware key switch.`}
                  value={typedContent}
                  onChange={e => setTypedContent(e.target.value)}
                />
              </div>
            )}

            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: 6 }}>
              <span>✨</span> Intelligent Spellcheck automatically catches and corrects typos like "quetions" → "questions", "compalsury" → "compulsory", "defeclt" → "difficult".
            </div>
          </div>
        )}

        {/* ── COURSE OUTCOME CONFIGURATION ── */}
        <div style={{ marginTop: 20, padding: '14px 18px', background: 'var(--bg-glass)', borderRadius: 14, border: '1px solid var(--border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10, flexWrap: 'wrap', gap: 10 }}>
            <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>
              🎯 Course Outcome (CO) System Configuration
            </span>
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className={`filter-btn ${coOption === 'default' ? 'active' : ''}`}
                style={{ padding: '4px 12px', fontSize: 11.5 }}
                onClick={() => setCoOption('default')}
              >
                Default OBE (CO1-CO6)
              </button>
              <button
                type="button"
                className={`filter-btn ${coOption === 'custom' ? 'active' : ''}`}
                style={{ padding: '4px 12px', fontSize: 11.5 }}
                onClick={() => setCoOption('custom')}
              >
                Custom Course Outcomes
              </button>
            </div>
          </div>

          {coOption === 'custom' ? (
            <div>
              <p style={{ fontSize: 11.5, color: 'var(--text-muted)', marginBottom: 8 }}>
                Define course outcomes tailored to this syllabus for NBA accreditation attainment:
              </p>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 10 }}>
                {customCos.map((c, i) => (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(16,185,129,0.08)', border: '1px solid rgba(16,185,129,0.25)', padding: '6px 12px', borderRadius: 8, fontSize: 12 }}>
                    <span style={{ color: 'var(--emerald)', fontWeight: 600 }}>{c}</span>
                    <button
                      type="button"
                      style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 12 }}
                      onClick={() => handleRemoveCustomCo(i)}
                    >
                      ✕
                    </button>
                  </div>
                ))}
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <input
                  type="text"
                  className="inp"
                  style={{ flex: 1, fontSize: 12, padding: '6px 10px' }}
                  placeholder="e.g. CO5: Formulate intrusion detection strategies"
                  value={newCoText}
                  onChange={e => setNewCoText(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 12, padding: '6px 14px' }}
                  onClick={handleAddCustomCo}
                >
                  + Add CO
                </button>
              </div>
            </div>
          ) : (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              {['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                <span key={c} className="tag tag-co">🎯 {c}</span>
              ))}
              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 6 }}>
                Standard Mumbai University OBE Outcomes
              </span>
            </div>
          )}
        </div>

        {/* Active Uploaded Paper Confirmation Badge */}
        {uploadedMeta && (
          <div className="proof-card mt-16" style={{ borderColor: 'rgba(16,185,129,0.4)', background: 'rgba(16,185,129,0.08)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 26 }}>📄</span>
                <div style={{ textAlign: 'left' }}>
                  <div style={{ fontWeight: 800, fontSize: 13, color: 'var(--emerald)' }}>
                    Active Vaulted Exam Pool: {uploadedMeta.subject}
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                    {uploadedMeta.count} Verified Questions · {uploadedMeta.marks} Total Marks ({uploadedMeta.filename})
                  </div>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="badge badge-online">VAULT LOCKED</span>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ fontSize: 12, padding: '8px 16px' }}
                  onClick={() => onGoToBlueprint ? onGoToBlueprint() : onVaultSuccess && onVaultSuccess(uploadedMeta.subject)}
                >
                  📐 Configure Examination Blueprint & Pattern →
                </button>
              </div>
            </div>
          </div>
        )}

        {/* PRIMARY ACTION BUTTON: REVIEW & VERIFY */}
        <button
          className={`btn btn-primary w-full mt-20 ${previewLoading || running ? 'btn-disabled' : ''}`}
          style={{ padding: '16px 24px', fontSize: 15, fontWeight: 800 }}
          onClick={openLastGlimpsePreview}
          disabled={previewLoading || running}
        >
          {previewLoading
            ? '↻  Extracting Questions & Checking Spelling...'
            : '⚡ Extract & Review Questions (Proceed to Step 2) →'}
        </button>
      </div>
      )}

      {/* ── STEP 2: IN-PAGE REVIEW & VERIFY QUESTION POOL (NO POPUP MODAL) ── */}
      {wizardStep === 2 && (
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {/* Header with Dual View Mode Toggle */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <div>
              <h2 className="section-title" style={{ fontSize: 20, fontWeight: 800, display: 'flex', alignItems: 'center', gap: 10 }}>
                <span>👁️</span> Step 2: Review & Verify Question Pool
              </h2>
              <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 4 }}>
                Review extracted questions, edit marks/difficulty/COs, revert auto-spellchecks, or split composite questions.
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              {/* Dual View Mode Toggle: Cards vs Excel Grid */}
              <div className="view-mode-toggle">
                <button
                  type="button"
                  className={`view-mode-btn ${reviewViewMode === 'cards' ? 'active' : ''}`}
                  onClick={() => setReviewViewMode('cards')}
                  title="Visual question cards layout"
                >
                  <span>🗂️</span> Cards View
                </button>
                <button
                  type="button"
                  className={`view-mode-btn ${reviewViewMode === 'table' ? 'active' : ''}`}
                  onClick={() => setReviewViewMode('table')}
                  title="Compact Excel spreadsheet grid layout"
                >
                  <span>📊</span> Excel Grid View
                </button>
              </div>

              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 12, padding: '6px 12px' }}
                onClick={() => setWizardStep(1)}
              >
                ← Back to Step 1
              </button>
            </div>
          </div>

          {/* Auto-Spellcheck Banner with Delete / Revert Controls */}
          {spellingCorrections.length > 0 && (
            <div className="spell-banner" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 20 }}>✨</span>
                  <div>
                    <div style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 13.5 }}>
                      Auto-Spellcheck Suggestions ({spellingCorrections.filter(c => !c.reverted).length} Active, {spellingCorrections.filter(c => c.reverted).length} Reverted):
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                      If the AI made an incorrect change, click <strong>"✕ Keep Original"</strong> to delete that change and restore the teacher's original word.
                    </div>
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '4px 10px', color: 'var(--pink)' }}
                    onClick={handleRevertAllCorrections}
                    title="Discard all AI corrections and restore original teacher text"
                  >
                    ↩️ Revert All to Original
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '4px 10px', color: 'var(--emerald)' }}
                    onClick={handleAcceptAllCorrections}
                    title="Accept all AI corrections"
                  >
                    ✓ Accept All AI Fixes
                  </button>
                </div>
              </div>

              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {spellingCorrections.map((c, i) => (
                  <div
                    key={i}
                    className="spell-chip"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                      padding: '5px 10px',
                      borderRadius: 8,
                      background: c.reverted ? 'rgba(100, 116, 139, 0.15)' : 'rgba(245, 158, 11, 0.12)',
                      border: `1px solid ${c.reverted ? 'rgba(100, 116, 139, 0.3)' : 'rgba(245, 158, 11, 0.35)'}`,
                      fontSize: 12
                    }}
                  >
                    {c.reverted ? (
                      <>
                        <span style={{ color: 'var(--text-muted)' }}>Kept Original:</span>
                        <strong style={{ color: 'var(--text-primary)' }}>{c.original}</strong>
                        <button
                          type="button"
                          onClick={() => handleRevertCorrection(i)}
                          title={`Apply AI fix: "${c.original}" → "${c.corrected}"`}
                          style={{
                            background: 'rgba(16, 185, 129, 0.2)',
                            border: '1px solid rgba(16, 185, 129, 0.4)',
                            color: 'var(--emerald)',
                            borderRadius: 4,
                            padding: '2px 6px',
                            fontSize: 10,
                            cursor: 'pointer',
                            fontWeight: 700,
                            marginLeft: 4
                          }}
                        >
                          ↺ Use AI "{c.corrected}"
                        </button>
                      </>
                    ) : (
                      <>
                        <span style={{ textDecoration: 'line-through', opacity: 0.65, color: 'var(--text-muted)' }}>{c.original}</span>
                        <span>→</span>
                        <strong style={{ color: 'var(--amber)' }}>{c.corrected}</strong>
                        <button
                          type="button"
                          onClick={() => handleRevertCorrection(i)}
                          title={`Revert this word and keep original "${c.original}"`}
                          style={{
                            background: 'rgba(239, 68, 68, 0.15)',
                            border: '1px solid rgba(239, 68, 68, 0.35)',
                            color: 'var(--pink)',
                            borderRadius: 4,
                            padding: '2px 6px',
                            fontSize: 10,
                            cursor: 'pointer',
                            fontWeight: 700,
                            marginLeft: 4
                          }}
                        >
                          ✕ Keep "{c.original}"
                        </button>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Summary Metrics Bar */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'var(--bg-panel)', padding: '12px 18px', borderRadius: 12, border: '1px solid var(--border)', flexWrap: 'wrap', gap: 12 }}>
            <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
              <div>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Subject: </span>
                <strong style={{ color: 'var(--cyan)' }}>{typedSubject}</strong>
              </div>
              <div>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Total Questions: </span>
                <strong style={{ color: 'var(--emerald)' }}>{reviewedQuestions.length}</strong>
              </div>
              <div>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Total Marks: </span>
                <strong style={{ color: 'var(--amber)' }}>{totalPreviewMarks}M</strong>
              </div>
            </div>

            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <span className="tag tag-easy">🟢 {easyCount} Easy</span>
              <span className="tag tag-medium">🟡 {medCount} Medium</span>
              <span className="tag tag-hard">🔴 {hardCount} Hard</span>
            </div>
          </div>

          {/* VIEW MODE 1: CARDS VIEW */}
          {reviewViewMode === 'cards' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {reviewedQuestions.map((q, idx) => {
                const lineCount = (q.content || '').split('\n').map(l => l.trim()).filter(l => l.length > 5).length;
                return (
                  <div key={idx} className="glimpse-card">
                    <div className="glimpse-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 14 }}>
                          {q.q_label ? `Q.${q.q_label}` : `Question #${idx + 1}`} [{q.question_id || `Q-${idx+1}`}]
                        </span>
                        <span className="tag tag-lang">{q.source_lang || 'English'}</span>
                        {lineCount >= 2 && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{
                              padding: '3px 8px',
                              fontSize: 11,
                              fontWeight: 700,
                              color: 'var(--cyan)',
                              border: '1px solid rgba(0,242,254,0.4)',
                              background: 'rgba(0,242,254,0.08)',
                              borderRadius: 6
                            }}
                            onClick={() => handleSplitQuestion(idx)}
                            title="Split each line into a separate question card"
                          >
                            ✂️ Split ({lineCount} Questions)
                          </button>
                        )}
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        {/* Marks selector */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Marks:</span>
                          <input
                            type="number"
                            className="inp"
                            style={{ width: 60, padding: '4px 8px', fontSize: 12, textAlign: 'center', fontWeight: 700, color: 'var(--amber)' }}
                            value={q.marks}
                            onChange={e => updateQuestion(idx, 'marks', Math.max(1, parseInt(e.target.value) || 1))}
                            min={1}
                          />
                        </div>

                        {/* Difficulty Selector */}
                        <select
                          className="inp"
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto' }}
                          value={q.difficulty || 'Medium'}
                          onChange={e => updateQuestion(idx, 'difficulty', e.target.value)}
                        >
                          <option value="Easy">🟢 Easy</option>
                          <option value="Medium">🟡 Medium</option>
                          <option value="Hard">🔴 Hard</option>
                        </select>

                        {/* Bloom Level Selector */}
                        <select
                          className="inp"
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto' }}
                          value={q.bloom_level || 'L2-Understand'}
                          onChange={e => updateQuestion(idx, 'bloom_level', e.target.value)}
                        >
                          <option value="L1-Remember">L1-Remember</option>
                          <option value="L2-Understand">L2-Understand</option>
                          <option value="L3-Apply">L3-Apply</option>
                          <option value="L4-Analyze">L4-Analyze</option>
                          <option value="L5-Evaluate">L5-Evaluate</option>
                          <option value="L6-Create">L6-Create</option>
                        </select>

                        {/* Course Outcome Selector */}
                        <select
                          className="inp"
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto', borderColor: 'var(--emerald)', color: 'var(--emerald)' }}
                          value={q.co_mapping || 'CO1'}
                          onChange={e => updateQuestion(idx, 'co_mapping', e.target.value)}
                        >
                          {coOption === 'custom' && customCos.length > 0 ? (
                            customCos.map((c, ci) => {
                              const tag = c.split(':')[0].trim();
                              return <option key={ci} value={tag}>{tag}</option>;
                            })
                          ) : (
                            ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                              <option key={c} value={c}>{c}</option>
                            ))
                          )}
                        </select>

                        {/* Delete Question */}
                        <button
                          className="btn btn-ghost"
                          style={{ padding: '4px 8px', color: 'var(--pink)', fontSize: 14 }}
                          onClick={() => deleteQuestion(idx)}
                          title="Delete question"
                        >
                          🗑️
                        </button>
                      </div>
                    </div>

                    <textarea
                      className="glimpse-textarea"
                      rows={lineCount >= 3 ? Math.min(8, lineCount + 1) : 3}
                      value={q.content}
                      onChange={e => updateQuestion(idx, 'content', e.target.value)}
                      placeholder="Question text..."
                    />

                    {lineCount >= 2 && (
                      <div style={{ marginTop: 8, display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(0,242,254,0.06)', border: '1px dashed rgba(0,242,254,0.25)', borderRadius: 8, padding: '6px 12px', fontSize: 11.5, color: 'var(--cyan)' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span>💡</span>
                          <span><strong>{lineCount} question statements</strong> detected in this card.</span>
                        </div>
                        <button
                          type="button"
                          style={{
                            background: 'rgba(0,242,254,0.15)',
                            border: '1px solid rgba(0,242,254,0.4)',
                            color: 'var(--cyan)',
                            padding: '3px 10px',
                            borderRadius: 6,
                            fontSize: 11,
                            fontWeight: 700,
                            cursor: 'pointer'
                          }}
                          onClick={() => handleSplitQuestion(idx)}
                        >
                          ✂️ Separate into {lineCount} Individual Question Cards →
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {/* VIEW MODE 2: EXCEL SPREADSHEET GRID VIEW */}
          {reviewViewMode === 'table' && (
            <div className="excel-table-wrap">
              <table className="excel-grid-table">
                <thead>
                  <tr>
                    <th style={{ width: 45, textAlign: 'center' }}>#</th>
                    <th style={{ minWidth: 280 }}>Question Statement / Text</th>
                    <th style={{ width: 80, textAlign: 'center' }}>Marks</th>
                    <th style={{ width: 110 }}>Difficulty</th>
                    <th style={{ width: 130 }}>Bloom Level</th>
                    <th style={{ width: 100 }}>Outcome (CO)</th>
                    <th style={{ width: 90, textAlign: 'center' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {reviewedQuestions.map((q, idx) => {
                    const lineCount = (q.content || '').split('\n').map(l => l.trim()).filter(l => l.length > 5).length;
                    return (
                      <tr key={idx}>
                        <td style={{ textAlign: 'center', fontWeight: 800, color: 'var(--cyan)' }}>
                          {q.q_label ? `Q.${q.q_label}` : `${idx + 1}`}
                        </td>
                        <td>
                          <textarea
                            className="excel-cell-input"
                            rows={lineCount >= 2 ? Math.min(5, lineCount) : 2}
                            value={q.content}
                            onChange={e => updateQuestion(idx, 'content', e.target.value)}
                            placeholder="Enter question statement..."
                            style={{ resize: 'vertical' }}
                          />
                          {lineCount >= 2 && (
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ padding: '2px 6px', fontSize: 10, color: 'var(--cyan)', marginTop: 2 }}
                              onClick={() => handleSplitQuestion(idx)}
                            >
                              ✂️ Split ({lineCount})
                            </button>
                          )}
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <input
                            type="number"
                            className="excel-cell-input excel-marks-input"
                            value={q.marks}
                            onChange={e => updateQuestion(idx, 'marks', Math.max(1, parseInt(e.target.value) || 1))}
                            min={1}
                          />
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            value={q.difficulty || 'Medium'}
                            onChange={e => updateQuestion(idx, 'difficulty', e.target.value)}
                          >
                            <option value="Easy">🟢 Easy</option>
                            <option value="Medium">🟡 Medium</option>
                            <option value="Hard">🔴 Hard</option>
                          </select>
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            value={q.bloom_level || 'L2-Understand'}
                            onChange={e => updateQuestion(idx, 'bloom_level', e.target.value)}
                          >
                            <option value="L1-Remember">L1-Remember</option>
                            <option value="L2-Understand">L2-Understand</option>
                            <option value="L3-Apply">L3-Apply</option>
                            <option value="L4-Analyze">L4-Analyze</option>
                            <option value="L5-Evaluate">L5-Evaluate</option>
                            <option value="L6-Create">L6-Create</option>
                          </select>
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            style={{ color: 'var(--emerald)', fontWeight: 700 }}
                            value={q.co_mapping || 'CO1'}
                            onChange={e => updateQuestion(idx, 'co_mapping', e.target.value)}
                          >
                            {coOption === 'custom' && customCos.length > 0 ? (
                              customCos.map((c, ci) => {
                                const tag = c.split(':')[0].trim();
                                return <option key={ci} value={tag}>{tag}</option>;
                              })
                            ) : (
                              ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                                <option key={c} value={c}>{c}</option>
                              ))
                            )}
                          </select>
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '4px 8px', color: 'var(--pink)', fontSize: 13 }}
                            onClick={() => deleteQuestion(idx)}
                            title="Delete this row"
                          >
                            🗑️
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Add Another Question Button */}
          <button
            type="button"
            className="btn btn-ghost w-full"
            style={{ border: '1px dashed var(--border)', padding: '10px' }}
            onClick={addNewQuestion}
          >
            + Add Another Question to Pool
          </button>

          {/* Verification Bar and Confirm Action */}
          <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: 14, padding: '16px 20px', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <label className="verify-box">
              <input
                type="checkbox"
                checked={verifiedChecked}
                onChange={e => setVerifiedChecked(e.target.checked)}
              />
              <span style={{ fontSize: 13, fontWeight: 600, color: verifiedChecked ? 'var(--emerald)' : 'var(--text-primary)' }}>
                I have reviewed, verified, and approved all questions, marks distribution, and CO mappings for zero-knowledge vault encryption.
              </span>
            </label>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setWizardStep(1)}
              >
                ← Return to Step 1 & Edit
              </button>
              <button
                type="button"
                className={`btn btn-primary ${!verifiedChecked || running ? 'btn-disabled' : ''}`}
                disabled={!verifiedChecked || running}
                onClick={handleConfirmAndVault}
                style={{ padding: '12px 24px', fontSize: 14, fontWeight: 800 }}
              >
                {running ? '🔒 Encrypting into Blind Vault...' : '🔒 Confirm & Vault Questions (Zero-Knowledge) →'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── STEP 3: VAULT LOCKED CONFIRMATION & BLUEPRINT SHORTCUT ── */}
      {wizardStep === 3 && (
        <div className="glass-card" style={{ textAlign: 'center', padding: '36px 24px' }}>
          <div style={{ fontSize: 52, marginBottom: 12 }}>🔒</div>
          <h2 style={{ fontSize: 22, fontWeight: 800, color: 'var(--emerald)', marginBottom: 8 }}>
            Questions Successfully Encrypted & Locked in Blind Vault!
          </h2>
          <p style={{ fontSize: 14, color: 'var(--text-secondary)', maxWidth: 540, margin: '0 auto 24px auto', lineHeight: 1.6 }}>
            {uploadedMeta?.count || reviewedQuestions.length} questions for <strong>{uploadedMeta?.subject || typedSubject}</strong> have been encrypted using AES-256-GCM and wrapped with RSA-2048 keys. Plaintext has been completely wiped from system memory.
          </p>

          <div style={{ display: 'inline-flex', gap: 16, background: 'var(--bg-panel)', padding: '12px 24px', borderRadius: 12, border: '1px solid var(--border)', marginBottom: 28, flexWrap: 'wrap', justifyContent: 'center' }}>
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Subject</div>
              <div style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 14 }}>{uploadedMeta?.subject || typedSubject}</div>
            </div>
            <div style={{ width: 1, background: 'var(--border)' }} />
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Verified Questions</div>
              <div style={{ fontWeight: 800, color: 'var(--emerald)', fontSize: 14 }}>{uploadedMeta?.count || reviewedQuestions.length}</div>
            </div>
            <div style={{ width: 1, background: 'var(--border)' }} />
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Total Pool Marks</div>
              <div style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 14 }}>{uploadedMeta?.marks || totalPreviewMarks}M</div>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'center', gap: 12, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              style={{ padding: '14px 28px', fontSize: 14, fontWeight: 800 }}
              onClick={() => onGoToBlueprint ? onGoToBlueprint() : onVaultSuccess && onVaultSuccess(uploadedMeta?.subject || typedSubject)}
            >
              📐 Configure Examination Blueprint & Pattern →
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '14px 20px', fontSize: 13 }}
              onClick={() => {
                setWizardStep(1);
                setReviewedQuestions([]);
                setVerifiedChecked(false);
              }}
            >
              ➕ Add Another Question Pool
            </button>
          </div>
        </div>
      )}

      {/* ── MINIMIZED ZERO-KNOWLEDGE SECURITY PIPELINE DRAWER ── */}
      <div className="mini-security-strip">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 20 }}>🛡️</span>
            <div>
              <div style={{ fontWeight: 700, fontSize: 13, color: 'var(--text-primary)' }}>
                Zero-Knowledge Blind Security Engine Active
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                RSA-2048 keywrapping, AES-256-GCM question encryption, and post-print RAM memory shredding.
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="badge badge-online" style={{ fontSize: 11 }}>ALL 7 STAGES SECURE</span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 11, padding: '4px 10px' }}
              onClick={() => setShowSecurityDetails(!showSecurityDetails)}
            >
              {showSecurityDetails ? '▲ Hide Details' : '⚙️ View Cryptographic Pipeline ▼'}
            </button>
          </div>
        </div>

        {showSecurityDetails && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            {stages.map(s => (
              <div key={s.id} className={`encrypt-stage stage-${s.status}`} style={{ padding: '8px 12px' }}>
                <span style={{ fontSize: 16 }}>{s.icon}</span>
                <span style={{ flex: 1, fontSize: 11, color: 'var(--text-primary)' }}>{s.label}</span>
                <span style={{ fontSize: 10, fontWeight: 700 }}>
                  {s.status === 'done' ? '✅ DONE' : s.status === 'active' ? '⟳ ACTIVE' : '○ PENDING'}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

// ── DYNAMIC EXAM DURATION & OFFICIAL FORMAT HELPER ─────────────────────────────
export function getAutoExamFormatByMarks(marks) {
  const m = Number(marks) || 20;
  if (m <= 20) {
    return {
      duration: '1 Hour',
      durationMinutes: 60,
      timeSlot: '2:00 PM to 3:00 PM',
      examTitle: 'INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '20M Autonomous IA Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Answer any three out of remaining four questions.',
        '3. Each question carries 05 marks.',
        '4. Assume suitable data wherever required but justify the same.'
      ].join('\n')
    };
  } else if (m <= 40) {
    return {
      duration: '1 Hour 30 Minutes',
      durationMinutes: 90,
      timeSlot: '10:30 AM to 12:00 PM',
      examTitle: 'MID-SEMESTER ASSESSMENT EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '40M Mid-Semester Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any TWO questions from Question No. 2, 3 and 4.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary and state it clearly.'
      ].join('\n')
    };
  } else if (m <= 60) {
    return {
      duration: '2 Hours',
      durationMinutes: 120,
      timeSlot: '11:00 AM to 1:00 PM',
      examTitle: 'SEMESTER ASSESSMENT EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '60M Autonomous Exam Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any THREE questions from Question No. 2 to 6.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary.'
      ].join('\n')
    };
  } else {
    return {
      duration: '3 Hours',
      durationMinutes: 180,
      timeSlot: '10:30 AM to 1:30 PM',
      examTitle: 'END SEMESTER AUTONOMOUS EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '80M End-Semester University Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any FOUR questions out of remaining questions.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary and state it clearly.'
      ].join('\n')
    };
  }
}

// ── QUESTION SANITIZER (STRIP WATERMARKS, MARKS DIGITS, FOOTERS, & OCR TYPOS) ──
export function cleanExamQuestionStatement(text) {
  if (!text) return '';
  let t = String(text);
  // Remove hex security watermarks and Mumbai University diagonal barcodes
  t = t.replace(/[A-F0-9]{16,}/g, '');
  t = t.replace(/XS2SY[A-Z0-9]+|96DB[A-Z0-9]+/g, '');
  // Remove leaked instruction footers
  t = t.replace(/(?:Page\s*\d+\s*of\.?.*|Time:?\.?\s*Hours.*|Max\.?\s*Marks:?.*|Draw neat diagrams.*|Question 1 is compulsory.*)/gi, '');
  // Strip trailing marks numbers at end of questions (e.g. '. 10', '. 6', '. 05')
  t = t.replace(/\.\s*\d{1,2}\s*$/, '.');
  t = t.replace(/\s+\d{1,2}\s*$/, '');
  // Common OCR typo corrections
  t = t.replace(/\b0f\b/g, 'of');
  t = t.replace(/\b1n\b/g, 'in');
  t = t.replace(/\bt0\b/g, 'to');
  t = t.replace(/\b0n\b/g, 'on');
  t = t.replace(/\b0r\b/g, 'or');
  t = t.replace(/\btWo\b/g, 'two');
  t = t.replace(/\bth1s\b/g, 'this');
  t = t.replace(/\bth4t\b/g, 'that');
  t = t.replace(/\bwh1ch\b/g, 'which');
  t = t.replace(/\bcxamples_?\b/g, 'examples');
  t = t.replace(/\bbetwccn\b/g, 'between');
  t = t.replace(/\bscts\b/g, 'sets');
  t = t.replace(/\bde,\s*aling\b/g, 'dealing');
  t = t.replace(/\bAdaBoost\.i\b/g, 'AdaBoost.');
  t = t.replace(/\bIJesign\b/g, 'Design');
  t = t.replace(/\bardaptability\b/g, 'adaptability');
  t = t.replace(/\ba architectures\b/g, 'architectures');
  t = t.replace(/['"]\.of\b/g, ' of');
  t = t.replace(/a[-_'\s]+$/g, '');
  t = t.replace(/\s{2,}/g, ' ');
  return t.trim();
}

// ── OFFICIAL AUTONOMOUS QUESTION PAPER (A4 / UNIVERSITY FORMAT) ────────────────
function AutonomousPaperView({
  paperResult,
  paperLines,
  instituteName,
  autonomousStatus,
  departmentName,
  examTitle,
  branchName,
  semesterName,
  durationStr,
  selectedMarks,
  activeSubject,
  includeInstructions,
  customInstructions,
  printing
}) {
  if (!paperResult && (!paperLines || paperLines.length === 0)) {
    return (
      <div className="autonomous-paper-container" style={{ textAlign: 'center', padding: '60px 20px', color: '#64748B' }}>
        <span style={{ fontSize: 44, display: 'block', marginBottom: 12 }}>🏛️</span>
        <div style={{ fontSize: 16, fontWeight: 800, color: '#1E293B', marginBottom: 6 }}>
          {printing ? '⟳ Decrypting & Spooling Paper in tmpfs_sandbox RAM...' : 'Autonomous Paper Ready for Decryption'}
        </div>
        <div style={{ fontSize: 12, maxWidth: 360, margin: '0 auto', color: '#475569' }}>
          Engage GPIO Pin 17 Key Switch and authenticate physical USB token (PIN 1234), then click <strong>Thermal Print</strong> to spool decrypted questions.
        </div>
      </div>
    );
  }

  const rawQuestions = paperResult?.questions || [];
  const questions = rawQuestions.filter(q => {
    const txt = (q.content || '').toLowerCase();
    return !['figures to right', 'figure to the right', 'indicate full marks', 'assume suitable data', 'question no. 1 is compulsory', 'each question carries', 'solve any three', 'answer any three', 'out of remaining'].some(bp => txt.includes(bp));
  });
  const paperId = paperResult?.paper_id || 'SECURESTAMP-AUTONOMOUS-2026';
  const entropySeed = paperResult?.entropy_seed || '';

  // Format 5-column table rows matching official photo media_1791312393928.png
  let tableRows = [];
  if (questions.length > 0) {
    const is20M = Number(selectedMarks) <= 25;
    const shortQs = questions.filter(q => (Number(q.marks) || 0) <= 2);
    const regularQs = questions.filter(q => (Number(q.marks) || 0) > 2);

    if (is20M) {
      // Q.1 ALWAYS has 3 sub-questions: a (2 Marks), b (2 Marks), c (1 Mark) = 5 Marks Compulsory
      tableRows.push({
        isHeaderGroup: true,
        qLabel: 'Q.1',
        text: 'Answer the following questions (Compulsory):',
        marks: '-',
        co: '',
        bl: ''
      });

      const subpartTargets = [
        { label: 'a.', marks: 2, defaultCo: 'CO1', defaultBl: 'L2' },
        { label: 'b.', marks: 2, defaultCo: 'CO2', defaultBl: 'L2' },
        { label: 'c.', marks: 1, defaultCo: 'CO3', defaultBl: 'L1' }
      ];

      let subpartSources = [];
      let remRegular = [...regularQs];

      if (shortQs.length >= 3) {
        subpartSources = shortQs.slice(0, 3);
        remRegular = [...regularQs, ...shortQs.slice(3)];
      } else if (shortQs.length > 0) {
        subpartSources = [...shortQs];
        while (subpartSources.length < 3) {
          if (remRegular.length > 1) {
            subpartSources.push(remRegular.shift());
          } else {
            subpartSources.push({
              content: `State the fundamental principle and operational definition for ${activeSubject}.`,
              co_mapping: `CO${subpartSources.length + 1}`,
              bloom_level: subpartSources.length === 2 ? 'L1-Remember' : 'L2-Understand'
            });
          }
        }
      } else {
        // shortQs is empty (e.g. all vaulted questions were 5M)
        // Adapt the first question or provide 3 crisp short subparts
        const q1Base = remRegular.shift();
        const rawLines = (q1Base?.content || '').split('\n').filter(l => l.trim().length > 0);

        subpartSources = [
          {
            content: rawLines[0] || q1Base?.content || `Explain key architectural principles in ${activeSubject}.`,
            co_mapping: q1Base?.co_mapping || 'CO1',
            bloom_level: q1Base?.bloom_level || 'L2-Understand'
          },
          {
            content: rawLines[1] || `Differentiate core components and protocols in ${activeSubject}.`,
            co_mapping: q1Base?.co_mapping || 'CO2',
            bloom_level: 'L2-Understand'
          },
          {
            content: rawLines[2] || `State the primary advantages and constraints of the system.`,
            co_mapping: q1Base?.co_mapping || 'CO3',
            bloom_level: 'L1-Remember'
          }
        ];
      }

      subpartTargets.forEach((target, sIdx) => {
        const src = subpartSources[sIdx] || {};
        tableRows.push({
          isSub: true,
          qLabel: target.label,
          text: cleanExamQuestionStatement(src.content) || `Answer short question (${target.label.replace('.', '')})`,
          marks: target.marks, // Enforced 2, 2, 1
          co: src.co_mapping || target.defaultCo,
          bl: (src.bloom_level || target.defaultBl).slice(0, 2)
        });
      });

      // Add remaining descriptive questions Q.2 to Q.5 (STRICTLY each 5 Marks only, NO 10 marks)
      remRegular.slice(0, 4).forEach((rq, idx) => {
        tableRows.push({
          qLabel: `Q.${idx + 2}`,
          text: cleanExamQuestionStatement(rq.content || ''),
          marks: 5, // Strictly 5 Marks only for IA examination
          co: rq.co_mapping || `CO${(idx % 4) + 1}`,
          bl: (rq.bloom_level || 'L2').slice(0, 2)
        });
      });
    } else {
      questions.forEach((q, idx) => {
        tableRows.push({
          qLabel: `Q.${idx + 1}`,
          text: cleanExamQuestionStatement(q.content || ''),
          marks: q.marks || 5,
          co: q.co_mapping || `CO${(idx % 4) + 1}`,
          bl: (q.bloom_level || 'L2').slice(0, 2)
        });
      });
    }
  }

  return (
    <div className="autonomous-paper-container">
      {/* ── College Crest & Top Header ── */}
      <div className="autonomous-header">
        <div className="autonomous-crest-row">
          <img
            src="/college_header_logo.png"
            alt="College Logo"
            className="autonomous-logo"
            onError={e => { e.target.style.display = 'none'; }}
          />
          <div>
            <h1 className="autonomous-college-name">
              {instituteName || "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS"}
            </h1>
            <div className="autonomous-college-badge">
              {autonomousStatus || "(An Autonomous Institute - Affiliated to University of Mumbai)"}
            </div>
            <div className="autonomous-accreditation">
              NAAC Accredited with 'A' Grade · ISO 9001:2015 Certified
            </div>
            <div className="autonomous-nba">
              NBA Accredited Programs: COMPUTER ENGG. | INFORMATION TECHNOLOGY
            </div>
            <div className="autonomous-address">
              Eastern Express Highway, Near Everard Nagar, Sion, Chunabhatti, Mumbai - 400 022
            </div>
          </div>
        </div>

        <div className="autonomous-dept-title">
          {departmentName || "Department of Information Technology"}
        </div>

        <div className="autonomous-exam-bar">
          <span>{examTitle || "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026"}</span>
          <span>Academic Year: 2026-27</span>
        </div>
      </div>

      {/* ── Meta Grid ── */}
      <div className="autonomous-meta-grid">
        <div className="autonomous-meta-cell">
          <strong>Course Code:</strong> {activeSubject.toLowerCase().includes('comp') ? 'CSC701' : 'ITC701'}
        </div>
        <div className="autonomous-meta-cell">
          <strong>{semesterName || 'Class / Sem: BE / VII'}</strong>
        </div>
        <div className="autonomous-meta-cell">
          <strong>Subject:</strong> {activeSubject}
        </div>
        <div className="autonomous-meta-cell">
          <strong>Date:</strong> {new Date().toISOString().slice(0, 10)}
        </div>
        <div className="autonomous-meta-cell">
          <strong>Time:</strong> {durationStr === '1 Hour' ? '2:00 PM to 3:00 PM (1 Hour)' : `${durationStr}`}
        </div>
        <div className="autonomous-meta-cell highlight-marks">
          <strong>Max Marks:</strong> {selectedMarks}
        </div>
      </div>

      {/* ── Instructions (N.B.) ── */}
      {includeInstructions && (
        <div className="autonomous-instructions">
          <div className="autonomous-instructions-title">N.B. / General Instructions:</div>
          <ol className="autonomous-instructions-list">
            {(customInstructions || '').split('\n').filter(Boolean).map((inst, i) => (
              <li key={i}>{inst.replace(/^\d+[\.\)]\s*/, '')}</li>
            ))}
          </ol>
        </div>
      )}

      {/* ── Official 5-Column Question Table matching official photo media_1791312393928.png ── */}
      {tableRows.length > 0 ? (
        <table className="autonomous-table">
          <thead>
            <tr>
              <th style={{ width: '70px', textAlign: 'center' }}>Q. No</th>
              <th style={{ textAlign: 'left' }}>Questions</th>
              <th style={{ width: '65px', textAlign: 'center' }}>Marks</th>
              <th style={{ width: '55px', textAlign: 'center' }}>CO</th>
              <th style={{ width: '55px', textAlign: 'center' }}>BL</th>
            </tr>
          </thead>
          <tbody>
            {tableRows.map((row, idx) => (
              <tr key={idx} style={{ background: row.isHeaderGroup ? '#F1F5F9' : undefined }}>
                <td style={{ textAlign: 'center', fontWeight: 800, paddingLeft: row.isSub ? 20 : 8 }}>
                  {row.qLabel}
                </td>
                <td style={{ fontWeight: row.isHeaderGroup ? 700 : 400, whiteSpace: 'pre-wrap', lineHeight: 1.45 }}>
                  {row.text}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.marks !== '-' ? (
                    <span className="autonomous-table-badge" style={{ background: '#EEF2FF', color: '#4338CA' }}>
                      {row.marks}
                    </span>
                  ) : '-'}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.co && (
                    <span className="autonomous-table-badge" style={{ background: '#ECFDF5', color: '#047857' }}>
                      {row.co}
                    </span>
                  )}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.bl && (
                    <span className="autonomous-table-badge" style={{ background: '#FEF3C7', color: '#B45309' }}>
                      {row.bl}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div style={{ padding: '16px', background: '#F8FAFC', borderRadius: 8, border: '1px dashed #CBD5E1', marginBottom: 14 }}>
          {paperLines.map((line, i) => (
            <div key={i} style={{ fontFamily: 'Fira Code, monospace', fontSize: 11, lineHeight: 1.5 }}>
              {line || ' '}
            </div>
          ))}
        </div>
      )}

      {/* ── OBE Course Outcome Matrix ── */}
      {questions.length > 0 && (
        <div style={{ marginTop: 14, paddingTop: 10, borderTop: '1px dashed #94A3B8', fontSize: 10.5, color: '#334155' }}>
          <strong>Academic Attainment Matrix (OBE): </strong>
          {['CO1', 'CO2', 'CO3', 'CO4'].map(co => {
            const coMarks = questions.filter(q => q.co_mapping === co).reduce((s, q) => s + (q.marks || 0), 0);
            if (coMarks === 0) return null;
            return (
              <span key={co} style={{ marginRight: 12, display: 'inline-block' }}>
                <span style={{ fontWeight: 800 }}>{co}:</span> {coMarks}M
              </span>
            );
          })}
        </div>
      )}

      {/* ── Document Control Footer matching official photo ── */}
      <div className="autonomous-footer">
        <div style={{ fontWeight: 800, letterSpacing: 0.5 }}>
          VPPCOE&VA-DM-ES-FF-02-00-29/12/2023
        </div>
        <div style={{ fontSize: 9, color: '#64748B' }}>
          PROJECT SECURESTAMP · ZERO-KNOWLEDGE RAM DECRYPT · SEED: {entropySeed.slice(0, 12)}...
        </div>
        <div style={{ fontWeight: 700 }}>
          Page 1 of 1
        </div>
      </div>
    </div>
  );
}

// ── BLUEPRINT TAB (SECTIONS & DIFFICULTY BALANCE) ──────────────────────────────
function BlueprintTab({ addLog, serverOnline, vaultStats }) {
  const [subject, setSubject] = useState(vaultStats?.subjects?.[0] || 'Computer Science');
  const [saving, setSaving] = useState(false);
  const [difficultyMix, setDifficultyMix] = useState({ Easy: 2, Medium: 4, Hard: 2 });
  const [bloomMix, setBloomMix] = useState({
    'L1-Remember': 2,
    'L2-Understand': 3,
    'L3-Apply': 3,
    'L4-Analyze': 2,
    'L5-Evaluate': 1,
    'L6-Create': 1,
  });
  const [coMix, setCoMix] = useState({
    'CO1': 15,
    'CO2': 15,
    'CO3': 15,
    'CO4': 15,
    'CO5': 10,
    'CO6': 10,
  });
  const [sections, setSections] = useState([
    {
      section_id: 'sec_1',
      name: 'Q.1',
      title: 'COMPULSORY SHORT QUESTIONS',
      instructions: 'Question No. 1 is compulsory. Answer all sub-parts (a, b, c) [2M + 2M + 1M = 5 Marks].',
      compulsory: true,
      has_subparts: true,
      subparts: [
        { label: 'a', marks: 2 },
        { label: 'b', marks: 2 },
        { label: 'c', marks: 1 }
      ],
      total_questions: 3,
      marks_per_question: 2
    },
    {
      section_id: 'sec_2',
      name: 'Q.2 – Q.5',
      title: 'DESCRIPTIVE / MODULE QUESTIONS (CHOICE)',
      instructions: 'Answer ANY THREE questions out of Q.2 to Q.5 (Each carries 5 Marks).',
      compulsory: false,
      has_subparts: false,
      total_questions: 4,
      attempt_questions: 3,
      marks_per_question: 5
    }
  ]);

  useEffect(() => {
    if (serverOnline && subject) {
      api.getBlueprint(subject)
        .then(res => {
          if (res.blueprint) {
            if (res.blueprint.sections) setSections(res.blueprint.sections);
            if (res.blueprint.difficulty_mix) setDifficultyMix(res.blueprint.difficulty_mix);
            if (res.blueprint.bloom_mix) setBloomMix(res.blueprint.bloom_mix);
            if (res.blueprint.co_mix) setCoMix(res.blueprint.co_mix);
          }
        })
        .catch(() => {});
    }
  }, [serverOnline, subject]);

  const updateSection = (idx, field, val) => {
    setSections(prev => prev.map((s, i) => i === idx ? { ...s, [field]: val } : s));
  };

  const removeSection = (idx) => {
    setSections(prev => prev.filter((_, i) => i !== idx));
  };

  const addSection = () => {
    const nextNum = sections.length + 1;
    setSections(prev => [
      ...prev,
      {
        section_id: `sec_${nextNum}`,
        name: `Q.${nextNum}`,
        title: `SECTION ${nextNum}`,
        instructions: 'Attempt questions from this section.',
        has_subparts: false,
        marks_per_question: 5,
        total_questions: 1,
        attempt_questions: 1,
        compulsory: false
      }
    ]);
  };

  const toggleSubpartsMode = (idx) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== idx) return s;
      const willHaveSubparts = !s.has_subparts;
      if (willHaveSubparts) {
        const defaultSubparts = s.subparts && s.subparts.length > 0
          ? s.subparts
          : [
              { label: 'a', marks: 2 },
              { label: 'b', marks: 2 },
              { label: 'c', marks: 1 }
            ];
        return {
          ...s,
          has_subparts: true,
          subparts: defaultSubparts,
          total_questions: defaultSubparts.length
        };
      } else {
        return {
          ...s,
          has_subparts: false
        };
      }
    }));
  };

  const updateSubpartMarks = (secIdx, spIdx, marks) => {
    const numericMarks = Math.max(1, parseInt(marks) || 1);
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      const updated = (s.subparts || []).map((sp, j) => j === spIdx ? { ...sp, marks: numericMarks } : sp);
      return { ...s, subparts: updated, total_questions: updated.length };
    }));
  };

  const addSubpart = (secIdx) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      const curr = s.subparts || [];
      const nextLetter = String.fromCharCode(97 + curr.length);
      const updated = [...curr, { label: nextLetter, marks: 2 }];
      return { ...s, subparts: updated, total_questions: updated.length };
    }));
  };

  const removeSubpart = (secIdx, spIdx) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      const filtered = (s.subparts || []).filter((_, j) => j !== spIdx);
      const updated = filtered.map((sp, idx) => ({ ...sp, label: String.fromCharCode(97 + idx) }));
      return { ...s, subparts: updated, total_questions: updated.length };
    }));
  };

  const applySubpartsPreset = (secIdx, presetType) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      let newSubparts = [];
      let newInst = s.instructions;
      if (presetType === '2_2_1') {
        newSubparts = [
          { label: 'a', marks: 2 },
          { label: 'b', marks: 2 },
          { label: 'c', marks: 1 }
        ];
        newInst = 'Question No. 1 is compulsory. Answer all sub-parts (a, b, c) [2M + 2M + 1M = 5 Marks].';
      } else if (presetType === '2_2') {
        newSubparts = [
          { label: 'a', marks: 2 },
          { label: 'b', marks: 2 }
        ];
        newInst = 'Answer both sub-questions (a, b) [2M + 2M = 4 Marks].';
      } else if (presetType === '1_1_1') {
        newSubparts = [
          { label: 'a', marks: 1 },
          { label: 'b', marks: 1 },
          { label: 'c', marks: 1 }
        ];
        newInst = 'Answer all sub-parts (a, b, c) [1M + 1M + 1M = 3 Marks].';
      }
      return {
        ...s,
        has_subparts: true,
        subparts: newSubparts,
        total_questions: newSubparts.length,
        instructions: newInst
      };
    }));
  };

  const applyChoicePreset = (secIdx, attemptCount = 2, totalCount = 4) => {
    const isAttempt2 = attemptCount === 2;
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      return {
        ...s,
        name: 'Q.2 – Q.5',
        title: `DESCRIPTIVE QUESTIONS (CHOICE: ATTEMPT ${attemptCount} OF ${totalCount})`,
        compulsory: false,
        has_subparts: false,
        total_questions: totalCount,
        attempt_questions: attemptCount,
        marks_per_question: 5,
        instructions: `Answer ANY ${isAttempt2 ? 'TWO' : 'THREE'} questions out of Q.2, Q.3, Q.4, Q.5 (Each carries 5 Marks).`
      };
    }));
    toast.success(`⚡ Set Q.2–Q.5: Attempt any ${attemptCount} of ${totalCount} questions (${attemptCount * 5} Marks)!`);
  };

  const loadIaPreset = (attemptCount = 2) => {
    const isAttempt2 = attemptCount === 2;
    const choiceWeight = attemptCount * 5;
    const totalExam = 5 + choiceWeight;

    setSections([
      {
        section_id: 'sec_1',
        name: 'Q.1',
        title: 'COMPULSORY SHORT QUESTIONS',
        instructions: 'Question No. 1 is compulsory. Answer all sub-parts (a, b, c) [2M + 2M + 1M = 5 Marks].',
        compulsory: true,
        has_subparts: true,
        subparts: [
          { label: 'a', marks: 2 },
          { label: 'b', marks: 2 },
          { label: 'c', marks: 1 }
        ],
        total_questions: 3,
        marks_per_question: 2
      },
      {
        section_id: 'sec_2',
        name: 'Q.2 – Q.5',
        title: `DESCRIPTIVE / MODULE QUESTIONS (CHOICE: ATTEMPT ${isAttempt2 ? '2' : '3'} OF 4)`,
        instructions: `Answer ANY ${isAttempt2 ? 'TWO' : 'THREE'} questions out of Q.2, Q.3, Q.4, Q.5 (Each carries 5 Marks).`,
        compulsory: false,
        has_subparts: false,
        total_questions: 4,
        attempt_questions: attemptCount,
        marks_per_question: 5
      }
    ]);
    setDifficultyMix(isAttempt2 ? { Easy: 2, Medium: 2, Hard: 1 } : { Easy: 2, Medium: 3, Hard: 1 });
    setBloomMix({
      'L1-Remember': 1,
      'L2-Understand': isAttempt2 ? 2 : 3,
      'L3-Apply': 2,
      'L4-Analyze': 0,
      'L5-Evaluate': 0,
      'L6-Create': 0,
    });
    setCoMix({
      'CO1': 40,
      'CO2': 35,
      'CO3': 25,
      'CO4': 0,
      'CO5': 0,
      'CO6': 0,
    });
    toast.success(`⚡ Loaded Autonomous IA Pattern: Q.1 (5M) + Attempt ${attemptCount} of Q.2-Q.5 @ 5M = ${totalExam} Marks Total!`);
  };

  const load20MarkIaPreset = () => loadIaPreset(3);
  const load15MarkIaPreset = () => loadIaPreset(2);

  const saveBlueprint = async () => {
    if (!serverOnline) { toast.error('Server offline'); return; }
    setSaving(true);
    try {
      const bp = {
        subject,
        difficulty_mix: difficultyMix,
        bloom_mix: bloomMix,
        co_mix: coMix,
        sections
      };
      await api.saveBlueprint(subject, bp);
      toast.success(`Blueprint saved for ${subject}!`);
      addLog('SYSTEM', `Examination blueprint saved for '${subject}' (${sections.length} sections, Bloom L1-L6 & COs configured).`);
    } catch (e) {
      toast.error(`Failed to save blueprint: ${e.message}`);
    } finally {
      setSaving(false);
    }
  };

  const getSectionMarks = (s) => {
    if (s.has_subparts && Array.isArray(s.subparts) && s.subparts.length > 0) {
      return s.subparts.reduce((sum, sp) => sum + (Number(sp.marks) || 0), 0);
    }
    const qCount = s.attempt_questions ? Number(s.attempt_questions) : (Number(s.total_questions) || 0);
    return (Number(s.marks_per_question) || 0) * qCount;
  };

  const getSectionMaxMarks = (s) => {
    if (s.has_subparts && Array.isArray(s.subparts) && s.subparts.length > 0) {
      return s.subparts.reduce((sum, sp) => sum + (Number(sp.marks) || 0), 0);
    }
    return (Number(s.marks_per_question) || 0) * (Number(s.total_questions) || 0);
  };

  const totalCalculatedMarks = sections.reduce((sum, s) => sum + getSectionMarks(s), 0);
  const totalMaxWithChoice = sections.reduce((sum, s) => sum + getSectionMaxMarks(s), 0);

  const bloomDetails = [
    { key: 'L1-Remember', icon: '📖', label: 'L1 - Remember', desc: 'Recall & Definitions (define, state, list)', color: 'var(--emerald)' },
    { key: 'L2-Understand', icon: '💡', label: 'L2 - Understand', desc: 'Explanations & Contrasts (explain, describe)', color: 'var(--cyan)' },
    { key: 'L3-Apply', icon: '⚙️', label: 'L3 - Apply', desc: 'Calculations & Algorithms (solve, compute, apply)', color: 'var(--amber)' },
    { key: 'L4-Analyze', icon: '🔍', label: 'L4 - Analyze', desc: 'Deconstruct & Differentiate (analyze, compare)', color: 'var(--violet)' },
    { key: 'L5-Evaluate', icon: '⚖️', label: 'L5 - Evaluate', desc: 'Critique & Justify (evaluate, assess, defend)', color: 'var(--pink)' },
    { key: 'L6-Create', icon: '🚀', label: 'L6 - Create', desc: 'Architect & Formulate (design, build, compose)', color: 'var(--rose)' },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Subject & Difficulty Balance Card */}
      <div className="glass-card">
        <div className="section-header">
          <div>
            <h2 className="section-title"><span className="icon">📐</span> Examination Paper Blueprint & Pattern</h2>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
              Faculty / Paper Setter Portal · Outcome-Based Education (OBE) Cognitive & Outcome Matrix
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ borderColor: 'var(--cyan)', color: 'var(--cyan)', fontSize: 12, padding: '6px 12px' }}
              onClick={load15MarkIaPreset}
              title="Loads Q.1 (5M) + Attempt any 2 of Q.2-Q.5 (10M) = 15 Marks Total"
            >
              ⚡ 15M IA (Attempt 2 of Q.2-Q.5)
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ borderColor: 'var(--amber)', color: 'var(--amber)', fontSize: 12, padding: '6px 12px' }}
              onClick={load20MarkIaPreset}
              title="Loads Q.1 (5M) + Attempt any 3 of Q.2-Q.5 (15M) = 20 Marks Total"
            >
              ⚡ 20M IA (Attempt 3 of Q.2-Q.5)
            </button>
            <button className="btn btn-primary" onClick={saveBlueprint} disabled={saving}>
              {saving ? '↻ Saving...' : '💾 Save Blueprint Pattern'}
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 16 }}>
          <div className="form-group">
            <label className="input-label">Subject</label>
            <input
              className="inp"
              value={subject}
              onChange={e => setSubject(e.target.value)}
              placeholder="e.g. Cryptography & Network Security"
            />
          </div>

          <div className="form-group">
            <label className="input-label">Cognitive Difficulty Balance Target (Questions)</label>
            <div style={{ display: 'flex', gap: 10 }}>
              <div style={{ flex: 1, background: 'rgba(16,185,129,0.08)', padding: '8px 12px', borderRadius: 10, border: '1px solid rgba(16,185,129,0.2)' }}>
                <div style={{ fontSize: 11, color: 'var(--emerald)', fontWeight: 700 }}>🟢 Easy Questions</div>
                <input
                  type="number"
                  className="inp mt-4"
                  style={{ textAlign: 'center', padding: '4px', fontWeight: 800 }}
                  value={difficultyMix.Easy}
                  onChange={e => setDifficultyMix({ ...difficultyMix, Easy: Math.max(0, parseInt(e.target.value) || 0) })}
                  min={0}
                />
              </div>
              <div style={{ flex: 1, background: 'rgba(245,158,11,0.08)', padding: '8px 12px', borderRadius: 10, border: '1px solid rgba(245,158,11,0.2)' }}>
                <div style={{ fontSize: 11, color: 'var(--amber)', fontWeight: 700 }}>🟡 Medium Questions</div>
                <input
                  type="number"
                  className="inp mt-4"
                  style={{ textAlign: 'center', padding: '4px', fontWeight: 800 }}
                  value={difficultyMix.Medium}
                  onChange={e => setDifficultyMix({ ...difficultyMix, Medium: Math.max(0, parseInt(e.target.value) || 0) })}
                  min={0}
                />
              </div>
              <div style={{ flex: 1, background: 'rgba(244,63,94,0.08)', padding: '8px 12px', borderRadius: 10, border: '1px solid rgba(244,63,94,0.2)' }}>
                <div style={{ fontSize: 11, color: 'var(--pink)', fontWeight: 700 }}>🔴 Hard Questions</div>
                <input
                  type="number"
                  className="inp mt-4"
                  style={{ textAlign: 'center', padding: '4px', fontWeight: 800 }}
                  value={difficultyMix.Hard}
                  onChange={e => setDifficultyMix({ ...difficultyMix, Hard: Math.max(0, parseInt(e.target.value) || 0) })}
                  min={0}
                />
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* ── BLOOM'S TAXONOMY & COURSE OUTCOMES (CO) TARGET MATRIX ── */}
      <div className="glass-card">
        <div className="section-header">
          <div>
            <h2 className="section-title"><span className="icon">🧠</span> Bloom's Taxonomy Cognitive Level Target (L1 – L6)</h2>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
              Set target question allocations across Revised Bloom's Taxonomy Levels for NBA accreditation.
            </div>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 12, marginTop: 10 }}>
          {bloomDetails.map(b => (
            <div
              key={b.key}
              style={{
                background: 'var(--bg-glass)',
                border: '1px solid var(--border)',
                borderRadius: 12,
                padding: '12px 14px',
                display: 'flex',
                flexDirection: 'column',
                gap: 6
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ fontSize: 16 }}>{b.icon}</span>
                  <span style={{ fontWeight: 800, fontSize: 12.5, color: b.color }}>{b.label}</span>
                </div>
                <input
                  type="number"
                  className="inp"
                  style={{ width: 48, padding: '3px 6px', textAlign: 'center', fontSize: 12, fontWeight: 800 }}
                  value={bloomMix[b.key] || 0}
                  onChange={e => setBloomMix({ ...bloomMix, [b.key]: Math.max(0, parseInt(e.target.value) || 0) })}
                  min={0}
                />
              </div>
              <div style={{ fontSize: 10.5, color: 'var(--text-muted)', lineHeight: 1.3 }}>
                {b.desc}
              </div>
            </div>
          ))}
        </div>

        {/* ── COURSE OUTCOMES (CO) ATTAINMENT MARKS DISTRIBUTION ── */}
        <div style={{ marginTop: 20, paddingTop: 16, borderTop: '1px solid var(--border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10, flexWrap: 'wrap', gap: 10 }}>
            <div>
              <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                🎯 Course Outcomes (CO) Marks Target Distribution
              </span>
              <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                Target mark weightage per Course Outcome (CO1 through CO6) for attainment calculations.
              </div>
            </div>
            <span className="badge badge-emerald" style={{ fontSize: 11 }}>
              Total CO Marks: {Object.values(coMix).reduce((a, b) => a + (Number(b) || 0), 0)}M
            </span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 10 }}>
            {['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(co => (
              <div
                key={co}
                style={{
                  background: 'rgba(16,185,129,0.06)',
                  border: '1px solid rgba(16,185,129,0.25)',
                  borderRadius: 10,
                  padding: '10px 12px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between'
                }}
              >
                <div>
                  <div style={{ fontWeight: 800, color: 'var(--emerald)', fontSize: 13 }}>{co}</div>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Target Marks</div>
                </div>
                <input
                  type="number"
                  className="inp"
                  style={{ width: 50, padding: '4px 6px', textAlign: 'center', fontSize: 12, fontWeight: 800, color: 'var(--amber)' }}
                  value={coMix[co] || 0}
                  onChange={e => setCoMix({ ...coMix, [co]: Math.max(0, parseInt(e.target.value) || 0) })}
                  min={0}
                />
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Sections Division Builder */}
      <div className="glass-card">
        <div className="section-header">
          <div>
            <h2 className="section-title"><span className="icon">📑</span> Section Division (Compulsory vs Choice Rules)</h2>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
              Configure paper structure. Supports mixed sub-question marks (e.g. Q.1 with 2M + 2M + 1M = 5M) and choice rules (e.g. Q.2–Q.5 Attempt 2 of 4 @ 5M = 10M, or Attempt 3 of 4 @ 5M = 15M).
              <span style={{ marginLeft: 8, fontWeight: 700, color: (totalCalculatedMarks === 15 || totalCalculatedMarks === 20) ? 'var(--emerald)' : 'var(--amber)' }}>
                Target Attempt Marks: {totalCalculatedMarks} Marks
              </span>
              {totalMaxWithChoice !== totalCalculatedMarks && (
                <span style={{ marginLeft: 6, color: 'var(--text-muted)' }}>
                  (Total with options: {totalMaxWithChoice} Marks)
                </span>
              )}
              {totalCalculatedMarks === 15 && (
                <span className="badge badge-online" style={{ marginLeft: 8, fontSize: 10.5 }}>
                  ✓ Official 15M IA (Attempt 2 of Q.2-Q.5)
                </span>
              )}
              {totalCalculatedMarks === 20 && (
                <span className="badge badge-online" style={{ marginLeft: 8, fontSize: 10.5 }}>
                  ✓ Official 20M IA (Attempt 3 of Q.2-Q.5)
                </span>
              )}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ borderColor: 'var(--cyan)', color: 'var(--cyan)', fontSize: 11, padding: '4px 10px' }}
              onClick={load15MarkIaPreset}
            >
              ⚡ 15M IA (Attempt 2 of 4)
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ borderColor: 'var(--amber)', color: 'var(--amber)', fontSize: 11, padding: '4px 10px' }}
              onClick={load20MarkIaPreset}
            >
              ⚡ 20M IA (Attempt 3 of 4)
            </button>
            <button className="btn btn-ghost" onClick={addSection}>
              + Add Section
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {sections.map((sec, idx) => (
            <div
              key={idx}
              className="glimpse-card"
              style={{
                borderColor: sec.compulsory ? 'rgba(0,242,254,0.35)' : 'rgba(255,255,255,0.08)',
                background: sec.compulsory ? 'rgba(0,242,254,0.02)' : 'var(--bg-glass)'
              }}
            >
              {/* Header row: Name, Title, Badges, Compulsory toggle, Subparts toggle, Delete */}
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <input
                    type="text"
                    className="inp"
                    style={{ width: 85, padding: '5px 8px', fontWeight: 800, color: 'var(--cyan)' }}
                    value={sec.name}
                    onChange={e => updateSection(idx, 'name', e.target.value)}
                    placeholder="e.g. Q.1"
                  />
                  <input
                    type="text"
                    className="inp"
                    style={{ width: 270, padding: '5px 8px', fontWeight: 700 }}
                    value={sec.title}
                    onChange={e => updateSection(idx, 'title', e.target.value)}
                    placeholder="Section Title"
                  />
                  <span className={`badge ${sec.compulsory ? 'badge-online' : 'badge-violet'}`}>
                    {sec.compulsory ? 'COMPULSORY (ATTEMPT ALL)' : 'CHOICE SECTION'}
                  </span>
                  {sec.has_subparts && (
                    <span className="badge badge-amber" style={{ fontSize: 11 }}>
                      🔀 Sub-parts: {(sec.subparts || []).map(sp => `${sp.label}:${sp.marks}M`).join(' + ')} = {getSectionMarks(sec)}M
                    </span>
                  )}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, cursor: 'pointer', userSelect: 'none' }}>
                    <input
                      type="checkbox"
                      checked={sec.compulsory}
                      onChange={e => updateSection(idx, 'compulsory', e.target.checked)}
                    />
                    <span style={{ fontWeight: 600 }}>Compulsory?</span>
                  </label>

                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{
                      fontSize: 11,
                      padding: '4px 9px',
                      borderColor: sec.has_subparts ? 'var(--amber)' : 'var(--border)',
                      color: sec.has_subparts ? 'var(--amber)' : 'var(--text-muted)'
                    }}
                    onClick={() => toggleSubpartsMode(idx)}
                    title="Toggle between mixed sub-part marks (e.g. 2, 2, 1 M) and fixed marks per question"
                  >
                    {sec.has_subparts ? '✓ Subparts Mode (2,2,1)' : '🔀 Enable Subparts (2,2,1)'}
                  </button>

                  <button
                    className="btn btn-ghost"
                    style={{ color: 'var(--pink)', padding: '4px 8px' }}
                    onClick={() => removeSection(idx)}
                    title="Remove section"
                  >
                    🗑️
                  </button>
                </div>
              </div>

              {/* Mixed Subparts Breakdown Panel (Active when sec.has_subparts is true) */}
              {sec.has_subparts ? (
                <div style={{
                  marginTop: 12,
                  padding: '12px 14px',
                  background: 'rgba(245, 158, 11, 0.05)',
                  border: '1px solid rgba(245, 158, 11, 0.25)',
                  borderRadius: 10,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--amber)' }}>
                        📌 Sub-questions Marks Distribution:
                      </span>
                      <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        (Configure individual marks for 1.a, 1.b, 1.c)
                      </span>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Presets:</span>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 10.5, padding: '2px 8px', background: 'rgba(0,242,254,0.1)', borderColor: 'var(--cyan)', color: 'var(--cyan)' }}
                        onClick={() => applySubpartsPreset(idx, '2_2_1')}
                      >
                        ⚡ 2 + 2 + 1 M (5M Compulsory)
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 10.5, padding: '2px 8px', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
                        onClick={() => applySubpartsPreset(idx, '2_2')}
                      >
                        2 + 2 M (4M)
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 10.5, padding: '2px 8px', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
                        onClick={() => applySubpartsPreset(idx, '1_1_1')}
                      >
                        1 + 1 + 1 M (3M)
                      </button>
                    </div>
                  </div>

                  {/* Subparts Chips Row */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                    {(sec.subparts || []).map((sp, spIdx) => (
                      <div
                        key={spIdx}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 6,
                          background: 'var(--bg-glass)',
                          border: '1px solid rgba(0, 242, 254, 0.3)',
                          borderRadius: 8,
                          padding: '5px 10px'
                        }}
                      >
                        <span style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 13 }}>
                          ({sp.label})
                        </span>
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Marks:</span>
                        <input
                          type="number"
                          className="inp"
                          style={{
                            width: 48,
                            textAlign: 'center',
                            padding: '3px 4px',
                            fontWeight: 800,
                            color: 'var(--amber)',
                            fontSize: 13
                          }}
                          value={sp.marks}
                          onChange={e => updateSubpartMarks(idx, spIdx, e.target.value)}
                          min={1}
                        />
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>M</span>
                        {(sec.subparts || []).length > 1 && (
                          <button
                            type="button"
                            onClick={() => removeSubpart(idx, spIdx)}
                            title="Remove this subpart"
                            style={{
                              background: 'none',
                              border: 'none',
                              color: 'var(--pink)',
                              cursor: 'pointer',
                              fontWeight: 800,
                              fontSize: 13,
                              marginLeft: 2,
                              padding: '0 2px'
                            }}
                          >
                            ×
                          </button>
                        )}
                      </div>
                    ))}

                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 11, padding: '5px 10px', borderColor: 'var(--cyan)', color: 'var(--cyan)' }}
                      onClick={() => addSubpart(idx)}
                    >
                      + Add Sub-question
                    </button>

                    <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Section Total:</span>
                      <span className="badge badge-emerald" style={{ fontSize: 12.5, fontWeight: 800 }}>
                        {getSectionMarks(sec)} Marks
                      </span>
                    </div>
                  </div>
                </div>
              ) : (
                /* Uniform Marks / Choice Row */
                <div style={{
                  marginTop: 10,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
                  padding: '12px 14px',
                  background: 'rgba(255,255,255,0.02)',
                  border: '1px solid var(--border)',
                  borderRadius: 10
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Questions in Pool:</span>
                        <input
                          type="number"
                          className="inp"
                          style={{ width: 55, textAlign: 'center', padding: '4px 6px', fontWeight: 800 }}
                          value={sec.total_questions}
                          onChange={e => updateSection(idx, 'total_questions', Math.max(1, parseInt(e.target.value) || 1))}
                          min={1}
                        />
                      </div>

                      {!sec.compulsory && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span style={{ fontSize: 11, color: 'var(--cyan)', fontWeight: 700 }}>Attempt Any:</span>
                          <input
                            type="number"
                            className="inp"
                            style={{ width: 50, textAlign: 'center', padding: '4px 6px', color: 'var(--cyan)', fontWeight: 800 }}
                            value={sec.attempt_questions || sec.total_questions}
                            onChange={e => {
                              const val = Math.max(1, Math.min(sec.total_questions, parseInt(e.target.value) || 1));
                              updateSection(idx, 'attempt_questions', val);
                            }}
                            min={1}
                            max={sec.total_questions}
                          />
                        </div>
                      )}

                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Marks/Q:</span>
                        <input
                          type="number"
                          className="inp"
                          style={{ width: 55, textAlign: 'center', padding: '4px 6px', color: 'var(--amber)', fontWeight: 800 }}
                          value={sec.marks_per_question}
                          onChange={e => updateSection(idx, 'marks_per_question', Math.max(1, parseInt(e.target.value) || 1))}
                          min={1}
                        />
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>M</span>
                      </div>

                      {/* 1-Click Choice Preset Pills */}
                      {!sec.compulsory && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Preset:</span>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{
                              fontSize: 10.5,
                              padding: '3px 8px',
                              background: (sec.total_questions === 4 && (sec.attempt_questions === 2 || (!sec.attempt_questions && sec.total_questions === 2))) ? 'rgba(0,242,254,0.12)' : 'transparent',
                              borderColor: 'var(--cyan)',
                              color: 'var(--cyan)'
                            }}
                            onClick={() => applyChoicePreset(idx, 2, 4)}
                          >
                            ⚡ Attempt 2 of 4 (10 Marks)
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{
                              fontSize: 10.5,
                              padding: '3px 8px',
                              background: (sec.total_questions === 4 && sec.attempt_questions === 3) ? 'rgba(245,158,11,0.12)' : 'transparent',
                              borderColor: 'var(--amber)',
                              color: 'var(--amber)'
                            }}
                            onClick={() => applyChoicePreset(idx, 3, 4)}
                          >
                            ⚡ Attempt 3 of 4 (15 Marks)
                          </button>
                        </div>
                      )}
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Section Weight:</span>
                      <span className="badge badge-emerald" style={{ fontSize: 12.5, fontWeight: 800 }}>
                        {getSectionMarks(sec)} Marks
                      </span>
                      {!sec.compulsory && sec.attempt_questions && sec.attempt_questions < sec.total_questions && (
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          (Total Options: {getSectionMaxMarks(sec)}M)
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Visual Question Pool Bracket representation mirroring notebook diagram */}
                  {!sec.compulsory && sec.total_questions >= 2 && (
                    <div style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      padding: '6px 12px',
                      background: 'rgba(0,242,254,0.04)',
                      border: '1px dashed rgba(0,242,254,0.25)',
                      borderRadius: 8,
                      flexWrap: 'wrap'
                    }}>
                      <span style={{ fontSize: 11, color: 'var(--cyan)', fontWeight: 700 }}>
                        📝 Question Pool ({sec.total_questions} Questions):
                      </span>
                      {Array.from({ length: sec.total_questions }, (_, qIdx) => {
                        const qNum = 2 + qIdx;
                        return (
                          <span
                            key={qIdx}
                            style={{
                              fontSize: 11,
                              fontWeight: 700,
                              background: 'var(--bg-glass)',
                              border: '1px solid var(--border)',
                              borderRadius: 6,
                              padding: '2px 8px',
                              color: 'var(--text-primary)'
                            }}
                          >
                            Q.{qNum} ({sec.marks_per_question}M)
                          </span>
                        );
                      })}
                      <span style={{ fontSize: 11.5, color: 'var(--amber)', fontWeight: 800, marginLeft: 4 }}>
                        ❵ Attempt Any {sec.attempt_questions || sec.total_questions} = {getSectionMarks(sec)} Marks
                      </span>
                    </div>
                  )}
                </div>
              )}

              {/* Instructions input */}
              <div className="mt-8">
                <input
                  type="text"
                  className="inp"
                  style={{ width: '100%', fontSize: 12, padding: '6px 12px', color: 'var(--text-secondary)' }}
                  value={sec.instructions}
                  onChange={e => updateSection(idx, 'instructions', e.target.value)}
                  placeholder="Section instructions for students (e.g. Question No. 1 is compulsory. Answer all sub-parts...)"
                />
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ── ACADEMIC CURRICULUM HIERARCHY (DEPARTMENT -> YEAR -> SEMESTER -> SUBJECT) ──
export const ACADEMIC_CURRICULUM = {
  "Department of Information Technology": {
    code: "IT",
    icon: "💻",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Programming in C", "Professional Communication"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures & Algorithms", "Database Management Systems", "Digital Logic & Computer Architecture", "Discrete Mathematics"],
          "Semester IV": ["Operating Systems", "Automata Theory", "Computer Networks", "Computer Organization & Architecture"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Software Engineering", "Internet Programming", "Advanced Database Systems", "Cryptography & System Security"],
          "Semester VI": ["Data Mining & Business Intelligence", "Cloud Computing", "Wireless Networks", "AI & Knowledge Representation"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Information Retrieval", "Computer Science", "Network Security", "Artificial Intelligence & Soft Computing", "Mobile Application Development"],
          "Semester VIII": ["Big Data Analytics", "Deep Learning", "Blockchain Technology", "Internet of Everything", "Cyber Forensics"]
        }
      }
    }
  },
  "Department of Computer Engineering": {
    code: "CE",
    icon: "🖥️",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Programming in C", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures", "Digital Logic Design", "Discrete Structures", "Object Oriented Programming Java"],
          "Semester IV": ["Analysis of Algorithms", "Database Management Systems", "Operating Systems", "Microprocessors"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Theoretical Computer Science", "Software Engineering", "Computer Networks", "Data Warehousing & Mining"],
          "Semester VI": ["System Programming & Compiler Construction", "Cryptography & Network Security", "Mobile Computing", "Artificial Intelligence"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Machine Learning", "Big Data Analytics", "Distributed Computing", "Computer Science", "Natural Language Processing"],
          "Semester VIII": ["High Performance Computing", "Social Media Analytics", "Robotics & Automation", "Cloud Computing"]
        }
      }
    }
  },
  "Department of Artificial Intelligence & Data Science": {
    code: "AIDS",
    icon: "🧠",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electronics", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Python for Data Science", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures & Algorithms", "Discrete Mathematics", "Database Systems", "Foundations of AI"],
          "Semester IV": ["Operating Systems", "Design & Analysis of Algorithms", "Computer Networks", "Probability & Statistics for AI"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Machine Learning Algorithms", "Big Data Engineering", "Natural Language Processing", "Computer Vision"],
          "Semester VI": ["Deep Learning & Neural Networks", "Data Mining & Business Intelligence", "Cloud AI Services", "Ethics in AI"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Reinforcement Learning", "Generative AI & LLMs", "AI in Healthcare", "Computer Science", "Cognitive Computing"],
          "Semester VIII": ["Autonomous Systems", "MLOps & AI Deployment", "Quantum Machine Learning", "Predictive Analytics"]
        }
      }
    }
  },
  "Department of Electronics & Telecommunication": {
    code: "EXTC",
    icon: "📡",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "C Programming", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Electronic Devices & Circuits", "Digital System Design", "Network Theory", "Signals & Systems"],
          "Semester IV": ["Microcontrollers & Embedded Systems", "Analog Communication", "Electromagnetic Fields", "Linear Integrated Circuits"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Digital Communication", "Digital Signal Processing", "Microprocessor Interfacing", "Antenna & Wave Propagation"],
          "Semester VI": ["VLSI Design", "Optical Fiber Communication", "Computer Communication Networks", "IoT Systems"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Microwave Engineering", "Wireless Communication (5G)", "Embedded Systems Design", "Computer Science"],
          "Semester VIII": ["Satellite Communication", "Telecom Network Management", "Radar Engineering", "Nano Electronics"]
        }
      }
    }
  }
};

// ── REUSABLE ACADEMIC HIERARCHY SELECTOR COMPONENT ──
function AcademicHierarchySelector({
  selectedDept,
  setSelectedDept,
  selectedYear,
  setSelectedYear,
  selectedSem,
  setSelectedSem,
  selectedSubject,
  setSelectedSubject,
  vaultStats,
  title = "🏛️ Academic Curriculum Navigator (Controller Console)",
  subtitle = "Navigate questions & prepare examination papers: Department → Year → Semester → Subject",
  onActionClick,
  actionButtonText,
  showAllToggle = false,
  isAllSelected = false,
  onToggleAll
}) {
  const deptData = ACADEMIC_CURRICULUM[selectedDept] || Object.values(ACADEMIC_CURRICULUM)[0];
  const availableYears = Object.keys(deptData?.years || {});
  
  const currentYearData = deptData?.years?.[selectedYear] || deptData?.years?.[availableYears[availableYears.length - 1]];
  const availableSems = Object.keys(currentYearData?.semesters || {});

  const currentSemSubjects = currentYearData?.semesters?.[selectedSem] || [];
  
  // Include any custom subjects vaulted in the database that match or exist
  const vaultedSubjects = (vaultStats?.subjects || []);
  const allDisplaySubjects = Array.from(new Set([...currentSemSubjects, ...vaultedSubjects]));

  const getSubjectStats = (subj) => {
    const recs = (vaultStats?.records || []).filter(r => (r.subject || '').toLowerCase() === (subj || '').toLowerCase());
    const totalMarks = recs.reduce((acc, r) => acc + (r.marks || 0), 0);
    return { count: recs.length, marks: totalMarks };
  };

  return (
    <div className="glass-card academic-hierarchy-card" style={{ border: '1px solid rgba(139, 92, 246, 0.3)', background: 'var(--bg-glass)', marginBottom: 16 }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12, marginBottom: 16 }}>
        <div>
          <h3 style={{ fontSize: 16, fontWeight: 800, color: 'var(--text-primary)', margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <span>{title}</span>
            <span className="badge badge-cyan" style={{ fontSize: 10 }}>COE CURRICULUM CONTROLLER</span>
          </h3>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: '4px 0 0' }}>
            {subtitle}
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {showAllToggle && (
            <button
              className={`filter-btn ${isAllSelected ? 'active' : ''}`}
              onClick={onToggleAll}
              style={{ fontSize: 12, padding: '7px 12px' }}
            >
              🌐 All Vault Subjects
            </button>
          )}
          {onActionClick && (
            <button className="btn btn-primary" onClick={onActionClick} style={{ padding: '7px 14px', fontSize: 12 }}>
              <span>⚡</span> {actionButtonText || 'Apply Selection'}
            </button>
          )}
        </div>
      </div>

      {/* 4-Step Interactive Grid */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {/* ── STEP 1: DEPARTMENT ── */}
        <div>
          <div className="academic-step-title" style={{ color: 'var(--cyan)' }}>
            <span>🏢 Step 1: Select Department</span>
            <span style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'none', marginLeft: 'auto' }}>
              Active: <strong>{selectedDept.replace('Department of ', '')}</strong>
            </span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 8 }}>
            {Object.entries(ACADEMIC_CURRICULUM).map(([deptName, d]) => {
              const isSelected = selectedDept === deptName && !isAllSelected;
              return (
                <button
                  key={deptName}
                  type="button"
                  onClick={() => {
                    setSelectedDept(deptName);
                    const years = Object.keys(d.years);
                    const yr = years[years.length - 1] || years[0];
                    setSelectedYear(yr);
                    const sems = Object.keys(d.years[yr]?.semesters || {});
                    const sm = sems[0];
                    setSelectedSem(sm);
                    const subjs = d.years[yr]?.semesters?.[sm] || [];
                    if (subjs.length > 0) setSelectedSubject(subjs[0]);
                  }}
                  className={`academic-dept-btn ${isSelected ? 'selected' : ''}`}
                >
                  <span style={{ fontSize: 20 }}>{d.icon}</span>
                  <div style={{ overflow: 'hidden' }}>
                    <div style={{ fontSize: 12.5, fontWeight: 700, whiteSpace: 'nowrap', textOverflow: 'ellipsis', overflow: 'hidden' }}>
                      {deptName.replace('Department of ', '')}
                    </div>
                    <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                      Code: {d.code} · B.Tech 4 Years
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* ── STEP 2 & STEP 3: YEAR & SEMESTER (TWO COLUMNS) ── */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 14 }}>
          {/* Year */}
          <div>
            <div className="academic-step-title" style={{ color: 'var(--amber)' }}>
              <span>📅 Step 2: Select Academic Year</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 8 }}>
              {availableYears.map(yr => {
                const isSelected = selectedYear === yr && !isAllSelected;
                return (
                  <button
                    key={yr}
                    type="button"
                    onClick={() => {
                      setSelectedYear(yr);
                      const sems = Object.keys(deptData.years[yr]?.semesters || {});
                      const sm = sems[0];
                      setSelectedSem(sm);
                      const subjs = deptData.years[yr]?.semesters?.[sm] || [];
                      if (subjs.length > 0) setSelectedSubject(subjs[0]);
                    }}
                    className={`academic-year-btn ${isSelected ? 'selected' : ''}`}
                  >
                    <span>📅</span> {yr}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Semester */}
          <div>
            <div className="academic-step-title" style={{ color: 'var(--emerald)' }}>
              <span>📑 Step 3: Select Semester ({selectedYear})</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 8 }}>
              {availableSems.map(sm => {
                const isSelected = selectedSem === sm && !isAllSelected;
                return (
                  <button
                    key={sm}
                    type="button"
                    onClick={() => {
                      setSelectedSem(sm);
                      const subjs = currentYearData?.semesters?.[sm] || [];
                      if (subjs.length > 0) setSelectedSubject(subjs[0]);
                    }}
                    className={`academic-sem-btn ${isSelected ? 'selected' : ''}`}
                  >
                    <span>📑</span> {sm}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* ── STEP 4: SUBJECTS ── */}
        <div>
          <div className="academic-step-title" style={{ color: 'var(--violet)' }}>
            <span>📚 Step 4: Select Subject in {selectedSem}</span>
            <span style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'none', marginLeft: 'auto' }}>
              Shows syllabus subjects + vaulted subjects in database
            </span>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            {allDisplaySubjects.map(subj => {
              const isSelected = selectedSubject === subj && !isAllSelected;
              const stats = getSubjectStats(subj);
              const inVault = stats.count > 0;

              return (
                <button
                  key={subj}
                  type="button"
                  onClick={() => setSelectedSubject(subj)}
                  className={`academic-subject-pill ${isSelected ? 'selected' : inVault ? 'has-vault' : ''}`}
                >
                  <span>{isSelected ? '🎯' : inVault ? '📘' : '📖'}</span>
                  <span>{subj}</span>
                  {inVault && (
                    <span className="badge badge-emerald" style={{ fontSize: 10, padding: '2px 6px' }}>
                      {stats.count} Qs ({stats.marks}M)
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Active Path Breadcrumb Banner */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 10,
            padding: '10px 16px',
            background: 'rgba(0,0,0,0.25)',
            borderRadius: 12,
            border: '1px solid rgba(255,255,255,0.08)',
            fontSize: 12
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Active COE Path:</span>
            <span className="badge badge-cyan">{selectedDept.replace('Department of ', '')}</span>
            <span style={{ color: 'var(--text-muted)' }}>›</span>
            <span className="badge badge-amber">{selectedYear}</span>
            <span style={{ color: 'var(--text-muted)' }}>›</span>
            <span className="badge badge-emerald">{selectedSem}</span>
            <span style={{ color: 'var(--text-muted)' }}>›</span>
            <strong style={{ color: 'var(--cyan)', fontWeight: 800 }}>{selectedSubject}</strong>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {getSubjectStats(selectedSubject).count > 0 ? (
              <span style={{ color: 'var(--emerald)', fontWeight: 700, fontSize: 11 }}>
                ✓ {getSubjectStats(selectedSubject).count} questions ({getSubjectStats(selectedSubject).marks} marks) ready in vault
              </span>
            ) : (
              <span style={{ color: 'var(--amber)', fontSize: 11 }}>
                ⚠️ No questions uploaded yet for this subject
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── VAULT TAB ──────────────────────────────────────────────────────────────────
function VaultTab({
  vaultStats,
  refreshVault,
  addLog,
  controllerDept,
  setControllerDept,
  controllerYear,
  setControllerYear,
  controllerSem,
  setControllerSem,
  controllerSubject,
  setControllerSubject,
  onGoToEdge
}) {
  const [loading, setLoading] = useState(false);
  const [filterLevel, setFilterLevel] = useState('All');
  const [filterCo, setFilterCo] = useState('All');
  const [showAllVault, setShowAllVault] = useState(false);

  const refresh = async () => {
    setLoading(true);
    addLog('VAULT', 'Querying vault.db for encrypted block metadata...');
    await refreshVault();
    setLoading(false);
  };

  const diffColor = { Hard: 'tag-hard', Medium: 'tag-medium', Easy: 'tag-easy' };

  const records = vaultStats.records || [];
  const easyCount = records.filter(r => r.difficulty?.toLowerCase() === 'easy').length;
  const mediumCount = records.filter(r => r.difficulty?.toLowerCase() === 'medium').length;
  const hardCount = records.filter(r => r.difficulty?.toLowerCase() === 'hard').length;
  const totalCount = records.length;

  const coKeys = Object.keys(vaultStats.by_co || {}).length > 0
    ? Object.keys(vaultStats.by_co).sort()
    : ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'];

  const filteredRecords = records.filter(r => {
    const matchLevel = filterLevel === 'All' || r.difficulty?.toLowerCase() === filterLevel.toLowerCase();
    const matchSubject = showAllVault || !controllerSubject || (r.subject || '').toLowerCase() === (controllerSubject || '').toLowerCase();
    const matchCo = filterCo === 'All' || (r.co_mapping || 'CO1').toUpperCase() === filterCo.toUpperCase();
    return matchLevel && matchSubject && matchCo;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Controller of Examinations Academic Hierarchy Navigator */}
      <AcademicHierarchySelector
        selectedDept={controllerDept}
        setSelectedDept={setControllerDept}
        selectedYear={controllerYear}
        setSelectedYear={setControllerYear}
        selectedSem={controllerSem}
        setSelectedSem={setControllerSem}
        selectedSubject={controllerSubject}
        setSelectedSubject={setControllerSubject}
        vaultStats={vaultStats}
        title="🏛️ Academic Hierarchy & Question Filter (Controller Console)"
        subtitle="Filter encrypted questions in vault: Department → Year → Semester → Subject"
        showAllToggle={true}
        isAllSelected={showAllVault}
        onToggleAll={() => setShowAllVault(!showAllVault)}
        onActionClick={onGoToEdge}
        actionButtonText={`⚡ Prepare Exam for ${controllerSubject}`}
      />
      {/* Zero-Knowledge Proof Panel */}
      <div className="glass-card" style={{ border: '1px solid rgba(139,92,246,0.25)' }}>
        <div className="section-header">
          <h2 className="section-title"><span className="icon">🛡️</span> Zero-Knowledge Blind Vault Proof</h2>
          <button className="btn btn-ghost" onClick={refresh} disabled={loading}>
            {loading ? '↻ Loading...' : '🔄 Refresh'}
          </button>
        </div>
        <div className="proof-row">
          {[
            { color: '#8B5CF6', icon: '🗄️', label: 'Total Encrypted Blocks', value: vaultStats.total },
            { color: '#F43F5E', icon: '🔑', label: 'Private Keys on Server',  value: '0  (USB ONLY)' },
            { color: '#00F2FE', icon: '📄', label: 'Plaintext Questions',      value: '0  (ZERO)' },
            { color: '#10B981', icon: '🌐', label: 'Subjects Indexed',         value: vaultStats.subjects?.length || 0 },
          ].map((p, i) => (
            <div key={i} className="proof-card" style={{ borderColor: p.color + '33' }}>
              <span style={{ fontSize: 28 }}>{p.icon}</span>
              <div className="proof-value" style={{ color: p.color }}>{p.value}</div>
              <div className="proof-label">{p.label}</div>
            </div>
          ))}
        </div>
      </div>

      {/* CO & Bloom Taxonomy Attainment Matrix Card */}
      {vaultStats.by_co && Object.keys(vaultStats.by_co).length > 0 && (
        <div className="glass-card" style={{ border: '1px solid rgba(16,185,129,0.3)', background: 'rgba(16,185,129,0.03)' }}>
          <div className="section-header" style={{ marginBottom: 12 }}>
            <h2 className="section-title" style={{ color: 'var(--emerald)' }}>
              <span className="icon">📊</span> Academic CO & Bloom Taxonomy Matrix
            </h2>
            <span className="badge badge-online">OBE / NBA ACCREDITATION READY</span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 14 }}>
            Outcome-Based Education distribution across Course Outcomes (CO1..CO6) and cognitive levels. Click any CO to filter records.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 10 }}>
            {Object.entries(vaultStats.by_co).sort().map(([co, data]) => (
              <div
                key={co}
                onClick={() => setFilterCo(filterCo === co ? 'All' : co)}
                style={{
                  background: filterCo === co ? 'rgba(16,185,129,0.18)' : 'rgba(255,255,255,0.03)',
                  border: filterCo === co ? '1px solid var(--emerald)' : '1px solid rgba(255,255,255,0.08)',
                  borderRadius: 12,
                  padding: '10px 14px',
                  cursor: 'pointer',
                  transition: 'var(--transition)'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 800, color: 'var(--emerald)', fontSize: 14 }}>{co}</span>
                  <span style={{ fontSize: 12, color: 'var(--amber)', fontWeight: 800 }}>{data.marks}M</span>
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                  {data.count} Question{data.count > 1 ? 's' : ''}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Vault Records Table */}
      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title"><span className="icon">🗄️</span> Encrypted Question Registry</h2>
          <span className="badge badge-violet">{filteredRecords.length} / {vaultStats.total} shown · BLIND</span>
        </div>

        {/* Cognitive Difficulty & Subject Filter Tabs */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, marginBottom: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-muted)' }}>Difficulty Level:</span>
            <button
              className={`filter-btn ${filterLevel === 'All' ? 'active' : ''}`}
              onClick={() => setFilterLevel('All')}
            >
              All Levels ({totalCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Easy' ? 'active' : ''}`}
              style={{ color: filterLevel === 'Easy' ? '#10B981' : undefined }}
              onClick={() => setFilterLevel('Easy')}
            >
              🟢 Easy ({easyCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Medium' ? 'active' : ''}`}
              style={{ color: filterLevel === 'Medium' ? '#F59E0B' : undefined }}
              onClick={() => setFilterLevel('Medium')}
            >
              🟡 Medium ({mediumCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Hard' ? 'active' : ''}`}
              style={{ color: filterLevel === 'Hard' ? '#F43F5E' : undefined }}
              onClick={() => setFilterLevel('Hard')}
            >
              🔴 Hard ({hardCount})
            </button>
          </div>

          {vaultStats.subjects?.length > 1 && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-muted)' }}>Subject:</span>
              <select
                className="inp"
                style={{ padding: '6px 12px', fontSize: 12, width: 'auto' }}
                value={filterSubject}
                onChange={e => setFilterSubject(e.target.value)}
              >
                <option value="All">All Subjects</option>
                {vaultStats.subjects.map(s => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
          )}
        </div>

        {/* Course Outcome (CO) Filters */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 16, borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 10 }}>
          <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-muted)' }}>Course Outcome (CO):</span>
          <button
            className={`filter-btn ${filterCo === 'All' ? 'active' : ''}`}
            onClick={() => setFilterCo('All')}
          >
            All COs
          </button>
          {coKeys.map(co => {
            const count = (vaultStats.by_co && vaultStats.by_co[co]?.count) || records.filter(r => (r.co_mapping || 'CO1') === co).length;
            return (
              <button
                key={co}
                className={`filter-btn ${filterCo === co ? 'active' : ''}`}
                style={{ color: filterCo === co ? 'var(--emerald)' : undefined }}
                onClick={() => setFilterCo(co)}
              >
                🎯 {co} {count > 0 ? `(${count})` : ''}
              </button>
            );
          })}
        </div>

        <div className="table-wrapper">
          <table className="vault-table">
            <thead>
              <tr>
                <th>Question ID</th>
                <th>Subject</th>
                <th>Topic</th>
                <th>Difficulty / Bloom</th>
                <th>CO</th>
                <th>Marks</th>
                <th>Lang</th>
                <th>RSA-OAEP Wrapped Key</th>
                <th>AES-256-GCM Ciphertext</th>
              </tr>
            </thead>
            <tbody>
              {filteredRecords.length > 0 ? filteredRecords.map((r, i) => (
                <tr key={i}>
                  <td className="mono text-cyan">{r.question_id}</td>
                  <td>{r.subject}</td>
                  <td className="text-secondary">{r.topic}</td>
                  <td>
                    <span className={`tag ${diffColor[r.difficulty] || 'tag-medium'}`}>{r.difficulty}</span>
                    {r.bloom_level && <span className="tag tag-bloom">{r.bloom_level}</span>}
                  </td>
                  <td>
                    <span className="tag tag-co">{r.co_mapping || 'CO1'}</span>
                  </td>
                  <td className="text-amber mono">{r.marks}M</td>
                  <td>
                    {r.source_lang && r.source_lang !== 'en' ? (
                      <span className="tag tag-lang" title={`Auto-translated from ${r.source_lang}`}>🌐 {r.source_lang} → en</span>
                    ) : (
                      <span className="mono text-muted" style={{ fontSize: 11 }}>EN</span>
                    )}
                  </td>
                  <td><span className="blob-preview">{r.enc_key_blob_preview}</span></td>
                  <td><span className="blob-preview blob-violet">{r.ciphertext_blob_preview}</span></td>
                </tr>
              )) : (
                <tr>
                  <td colSpan={9} className="empty-row">
                    No matching encrypted blocks found for this filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ── ENTROPY TAB ────────────────────────────────────────────────────────────────
function EntropyTab({ addLog, entropy, setEntropy, serverOnline, vaultStats }) {
  const [loading, setLoading] = useState(false);
  const [entropyMeta, setEntropyMeta] = useState(null);
  const [subject, setSubject] = useState(vaultStats?.subjects?.[0] || 'Computer Science');
  const [marks, setMarks] = useState(vaultStats?.records?.reduce((s, r) => s + (r.marks || 0), 0) || 20);
  const [paperResult, setPaperResult] = useState(null);
  const [fetching, setFetching] = useState(false);
  const [diffFilter, setDiffFilter] = useState('All');
  const [coFilter, setCoFilter] = useState('All');

  useEffect(() => {
    if (vaultStats?.subjects?.length > 0) {
      setSubject(vaultStats.subjects[0]);
      const total = vaultStats.records?.reduce((s, r) => s + (r.marks || 0), 0) || 20;
      setMarks(total);
    }
  }, [vaultStats]);

  const generateEntropy = async () => {
    if (!serverOnline) { toast.error('Server offline'); return; }
    setLoading(true);
    try {
      const data = await api.getEntropy();
      setEntropy(data.entropy_seed);
      setEntropyMeta(data);
      addLog('SERVER', `Physical entropy seed generated: ${data.entropy_seed.slice(0, 16)}...`);
      addLog('SERVER', `Sources: ${data.sources.join(' + ')}`);
    } catch (e) {
      toast.error(e.message);
    } finally {
      setLoading(false);
    }
  };

  const fetchPaper = async () => {
    if (!serverOnline) { toast.error('Server offline'); return; }
    setFetching(true);
    try {
      await generateEntropy();
      const data = await api.fetchPaper({
        subject,
        total_marks: marks,
        difficulty: diffFilter === 'All' ? null : diffFilter,
        co: coFilter === 'All' ? null : coFilter
      });
      setPaperResult(data);
      addLog('SERVER', `Blind encrypted payload served. Paper: ${data.paper_id} (${data.blocks?.length} blocks, Level: ${data.difficulty || 'All'}, CO: ${data.co || 'All'})`);
      addLog('VAULT', `Non-deterministic selection via entropy seed — Server has ZERO decryption ability.`);
      toast.success(`Encrypted paper payload generated: ${data.paper_id}`);
    } catch (e) {
      toast.error(e.message);
      addLog('ERROR', e.message);
    } finally {
      setFetching(false);
    }
  };

  return (
    <div className="grid-2">
      {/* Entropy Generator */}
      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title"><span className="icon">📡</span> Physical Noise Entropy Generator</h2>
        </div>

        <div className="entropy-sources">
          {[
            { icon: '⏱️', label: 'CPU Clock Micro-Jitter', color: '#00F2FE' },
            { icon: '🎲', label: 'os.urandom(64) System Entropy', color: '#8B5CF6' },
            { icon: '🆔', label: 'Process PID Noise', color: '#F59E0B' },
            { icon: '#️⃣', label: 'SHA-256 Hash Digest', color: '#10B981' },
          ].map((s, i) => (
            <div key={i} className="entropy-source">
              <span style={{ fontSize: 20 }}>{s.icon}</span>
              <span style={{ fontSize: 13, color: s.color }}>{s.label}</span>
              <span className="entropy-arrow">→</span>
            </div>
          ))}
        </div>

        <div className="entropy-display mt-16">
          <div className="entropy-header">SHA-256 ENTROPY SEED</div>
          <div className="entropy-value mono">
            {entropy || '─'.repeat(64)}
          </div>
        </div>

        {entropyMeta && (
          <div className="entropy-meta mt-12">
            <span className="mono text-muted" style={{ fontSize: 11 }}>
              Generated at {new Date(entropyMeta.timestamp).toLocaleTimeString()} UTC
            </span>
          </div>
        )}

        <button
          className="btn btn-primary w-full mt-16"
          onClick={generateEntropy}
          disabled={loading}
        >
          {loading ? '↻  Sampling Noise...' : '⚡  Generate Physical Entropy'}
        </button>
      </div>

      {/* Fetch Paper Panel */}
      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title"><span className="icon">🌐</span> Blind Server — Fetch Encrypted Paper</h2>
        </div>

        <div className="form-group">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
            <label className="input-label" style={{ margin: 0 }}>Examination Subject</label>
            {vaultStats?.subjects?.length > 0 && (
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                {vaultStats.subjects.length} subject{vaultStats.subjects.length > 1 ? 's' : ''} in vault
              </span>
            )}
          </div>
          {vaultStats?.subjects?.length > 0 ? (
            <select
              className="inp"
              value={subject}
              onChange={e => {
                const s = e.target.value;
                setSubject(s);
                const sTotal = vaultStats.records?.filter(r => r.subject === s).reduce((acc, r) => acc + (r.marks || 0), 0);
                if (sTotal && sTotal > 0) setMarks(sTotal);
              }}
            >
              {vaultStats.subjects.map(s => {
                const sTotal = vaultStats.records?.filter(r => r.subject === s).reduce((acc, r) => acc + (r.marks || 0), 0) || 0;
                return <option key={s} value={s}>{s} ({sTotal} Marks in Vault)</option>;
              })}
            </select>
          ) : (
            <input className="inp" value={subject} onChange={e => setSubject(e.target.value)} placeholder="Computer Science" />
          )}
        </div>

        <div className="form-group mt-12">
          <label className="input-label">Cognitive Difficulty Level</label>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {['All', 'Easy', 'Medium', 'Hard'].map(d => (
              <button
                key={d}
                type="button"
                className={`filter-btn ${diffFilter === d ? 'active' : ''}`}
                style={{ padding: '4px 12px', fontSize: 12 }}
                onClick={() => setDiffFilter(d)}
              >
                {d === 'All' ? 'All Levels' : d}
              </button>
            ))}
          </div>
        </div>

        <div className="form-group mt-12">
          <label className="input-label">Target Course Outcome (CO)</label>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {['All', 'CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
              <button
                key={c}
                type="button"
                className={`filter-btn ${coFilter === c ? 'active' : ''}`}
                style={{
                  padding: '4px 12px',
                  fontSize: 12,
                  borderColor: coFilter === c ? 'var(--emerald)' : undefined,
                  color: coFilter === c ? 'var(--emerald)' : undefined
                }}
                onClick={() => setCoFilter(c)}
              >
                {c === 'All' ? '🎯 All COs' : c}
              </button>
            ))}
          </div>
        </div>

        <div className="form-group mt-12">
          <label className="input-label">Total Marks to Select</label>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <input
              className="inp"
              type="number"
              value={marks}
              onChange={e => setMarks(Math.max(1, parseInt(e.target.value) || 1))}
              min={1}
              style={{ flex: 1 }}
            />
          </div>
          {/* Quick Mark Presets */}
          <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
            {[10, 20, 30, 40, 50, 60, 80].map(m => (
              <button
                key={m}
                type="button"
                className="btn btn-ghost"
                style={{
                  padding: '3px 10px',
                  fontSize: 11,
                  borderRadius: 6,
                  background: marks === m ? 'rgba(0, 242, 254, 0.2)' : 'rgba(255,255,255,0.05)',
                  borderColor: marks === m ? 'var(--cyan)' : 'rgba(255,255,255,0.1)',
                  color: marks === m ? 'var(--cyan)' : 'var(--text-muted)'
                }}
                onClick={() => setMarks(m)}
              >
                {m}M
              </button>
            ))}
          </div>
        </div>

        <button className="btn btn-primary w-full mt-16" onClick={fetchPaper} disabled={fetching}>
          {fetching ? '↻  Fetching Blind Payload...' : '🌐  Fetch Encrypted Exam Paper'}
        </button>

        {paperResult && (
          <div className="paper-result mt-16">
            <div className="result-row"><span className="result-key">Paper ID</span><span className="result-val text-cyan mono">{paperResult.paper_id}</span></div>
            <div className="result-row"><span className="result-key">Total Marks Selected</span><span className="result-val text-amber font-bold">{paperResult.total_marks} Marks</span></div>
            <div className="result-row"><span className="result-key">Difficulty Level</span><span className="result-val text-violet font-bold">{paperResult.difficulty || 'All'}</span></div>
            <div className="result-row"><span className="result-key">Course Outcome (CO)</span><span className="result-val text-emerald font-bold">{paperResult.co || 'All COs'}</span></div>
            <div className="result-row"><span className="result-key">Question Blocks</span><span className="result-val text-emerald font-bold">{paperResult.blocks?.length} Questions Fetched</span></div>
            <div className="result-row"><span className="result-key">Entropy</span><span className="result-val mono text-violet" style={{ fontSize:10 }}>{paperResult.entropy_seed?.slice(0,24)}...</span></div>
            <div className="result-row"><span className="result-key">Signature</span><span className="result-val mono text-muted" style={{ fontSize:10 }}>{paperResult.server_signature?.slice(0,24)}...</span></div>
            <div className="result-row"><span className="result-key">Decryptable?</span><span className="result-val" style={{ color:'#F43F5E', fontWeight:700 }}>❌ ZERO-KNOWLEDGE (Only at Edge Node)</span></div>

            {/* Showcase of Fetched Question Blocks */}
            {paperResult.blocks && paperResult.blocks.length > 0 && (
              <div style={{ marginTop: 16, borderTop: '1px solid var(--border)', paddingTop: 14 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, flexWrap: 'wrap', gap: 8 }}>
                  <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>
                    📦 Fetched Encrypted Question Blocks ({paperResult.blocks.length})
                  </span>
                  <span className="badge badge-cyan" style={{ fontSize: 10 }}>
                    MATCHED {paperResult.total_marks} MARKS
                  </span>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 320, overflowY: 'auto', paddingRight: 4 }}>
                  {paperResult.blocks.map((b, bIdx) => (
                    <div key={bIdx} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: 'var(--bg-card)', borderRadius: 10, border: '1px solid var(--border)', flexWrap: 'wrap', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--cyan)', fontFamily: 'monospace' }}>
                          {b.question_id}
                        </span>
                        <span className="badge badge-amber" style={{ fontSize: 10 }}>
                          {b.marks} Marks
                        </span>
                        <span className="badge badge-emerald" style={{ fontSize: 10 }}>
                          {b.difficulty || 'Medium'}
                        </span>
                        <span className="badge badge-violet" style={{ fontSize: 10 }}>
                          {b.co_mapping || 'CO1'}
                        </span>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span style={{ fontSize: 10, color: 'var(--text-muted)', fontFamily: 'monospace' }}>
                          AES-256 [blob: {b.ciphertext_blob?.slice(0, 10)}...]
                        </span>
                        <span className="badge badge-online" style={{ fontSize: 9 }}>
                          ✓ READY
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ── PHYSICAL KEY PROVISIONING CARD (USB PENDRIVE WRITER) ─────────────────────
function PhysicalKeyProvisioningCard({ addLog, serverOnline, currentUser }) {
  const [drives, setDrives] = useState([]);
  const [selectedDrive, setSelectedDrive] = useState('');
  const [scanning, setScanning] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const [testMode, setTestMode] = useState(false);
  const [adminPassword, setAdminPassword] = useState('1234');
  const [confirmModal, setConfirmModal] = useState(false);
  const [result, setResult] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [hasScanned, setHasScanned] = useState(false);

  const handleScan = async () => {
    setScanning(true);
    setErrorMsg('');
    setResult(null);
    try {
      addLog('PROVISION', 'Scanning workstation for removable USB pendrives...');
      const res = await api.listProvisionDrives(adminPassword);
      setDrives(res.drives || []);
      setTestMode(Boolean(res.test_mode));
      setHasScanned(true);
      if (res.drives && res.drives.length > 0) {
        setSelectedDrive(res.drives[0].path);
        toast.success(`Found ${res.drives.length} removable drive(s)`);
        addLog('PROVISION', `Found ${res.drives.length} target drive(s): ${res.drives.map(d => d.path).join(', ')}`);
      } else {
        setSelectedDrive('');
        addLog('PROVISION', 'No removable USB drives detected.');
      }
    } catch (err) {
      setErrorMsg(err.message || 'Scan failed');
      toast.error(err.message || 'Scan failed');
      addLog('ERROR', `Drive scan failed: ${err.message}`);
    } finally {
      setScanning(false);
    }
  };

  const executeProvision = async () => {
    if (!selectedDrive) {
      toast.error('Select a target drive first');
      return;
    }
    setConfirmModal(false);
    setProvisioning(true);
    setErrorMsg('');
    setResult(null);

    try {
      addLog('PROVISION', `Provisioning canonical ML-KEM-768 secret key to '${selectedDrive}'...`);
      const userId = currentUser?.id || 'COE-CHIEF';
      const res = await api.provisionPhysicalKey(selectedDrive, adminPassword, userId);
      setResult(res);
      toast.success('Physical Key Provisioned & Verified!');
      addLog('PROVISION', `Physical Key Provisioned & Verified to '${selectedDrive}' (SHA-256 Checksum OK)`);
    } catch (err) {
      setErrorMsg(err.message || 'Provisioning failed');
      toast.error(err.message || 'Provisioning failed');
      addLog('ERROR', `Key provisioning aborted: ${err.message}`);
    } finally {
      setProvisioning(false);
    }
  };

  return (
    <div className="glass-card" style={{ border: '1px solid rgba(139, 92, 246, 0.35)', background: 'rgba(139, 92, 246, 0.04)' }}>
      {/* Confirmation Dialog Modal */}
      {confirmModal && (
        <div className="modal-overlay" onClick={() => setConfirmModal(false)}>
          <div className="modal" onClick={e => e.stopPropagation()} style={{ maxWidth: 480 }}>
            <div className="modal-header">
              <div className="modal-icon">⚠️</div>
              <div>
                <div className="modal-title">Confirm Physical Key Provisioning</div>
                <div className="modal-sub">Destructive write operation to external hardware</div>
              </div>
            </div>
            <div style={{ padding: '16px 0', fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.6 }}>
              This will write the canonical <strong>ML-KEM-768 secret key</strong> (<code>secret_key.json</code>) and tamper-evident metadata (<code>key_metadata.json</code>) to:
              <div style={{ marginTop: 10, padding: '10px 14px', background: 'rgba(255,255,255,0.05)', borderRadius: 8, fontFamily: 'monospace', color: 'var(--cyan)', fontWeight: 700 }}>
                {selectedDrive}
              </div>
              <div style={{ marginTop: 10, fontSize: 12, color: 'var(--amber)' }}>
                🔒 The master key in <code>keys/</code> will be copied (never moved). A full read-back SHA-256 verification will be performed automatically.
              </div>
            </div>
            <div style={{ display: 'flex', gap: 10, justifyContent: 'flex-end', marginTop: 16 }}>
              <button type="button" className="btn btn-ghost" onClick={() => setConfirmModal(false)}>
                Cancel
              </button>
              <button type="button" className="btn btn-danger" onClick={executeProvision}>
                ⚡ Write & Verify Key
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Header */}
      <div className="section-header" style={{ marginBottom: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <span style={{ fontSize: 26 }}>🗝️</span>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <h2 className="section-title" style={{ fontSize: 16, margin: 0 }}>
                Physical Key Provisioning (USB Pendrive Writer)
              </h2>
              <span className="badge badge-violet" style={{ fontSize: 10 }}>ADMIN ONLY</span>
              <span className="badge badge-cyan" style={{ fontSize: 10 }}>127.0.0.1 LOCALHOST</span>
              {testMode && <span className="badge badge-amber" style={{ fontSize: 10 }}>TEST MODE ACTIVE</span>}
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
              Writes the master ML-KEM-768 post-quantum secret key onto an inserted USB pendrive for Raspberry Pi offline decryption.
            </div>
          </div>
        </div>
        <button
          type="button"
          className="btn btn-ghost"
          style={{ fontSize: 12, padding: '6px 14px' }}
          onClick={handleScan}
          disabled={scanning || provisioning || !serverOnline}
        >
          {scanning ? '↻ Scanning...' : '🔍 Scan for Pendrives'}
        </button>
      </div>

      {/* Error state */}
      {errorMsg && (
        <div style={{ padding: '10px 14px', background: 'rgba(244, 63, 94, 0.1)', border: '1px solid rgba(244, 63, 94, 0.3)', borderRadius: 8, color: 'var(--pink)', fontSize: 12.5, marginBottom: 12 }}>
          ❌ {errorMsg}
        </div>
      )}

      {/* Drive Selection Section */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        {!hasScanned && (
          <div style={{ padding: '14px 18px', background: 'rgba(255,255,255,0.02)', border: '1px dashed rgba(255,255,255,0.1)', borderRadius: 8, fontSize: 12.5, color: 'var(--text-muted)' }}>
            Insert a USB pendrive into this workstation and click <strong>"Scan for Pendrives"</strong> to detect target storage.
          </div>
        )}

        {hasScanned && drives.length === 0 && (
          <div style={{ padding: '14px 18px', background: 'rgba(245, 158, 11, 0.05)', border: '1px solid rgba(245, 158, 11, 0.2)', borderRadius: 8, fontSize: 12.5, color: 'var(--amber)' }}>
            ⚠️ No removable USB storage drives detected on this machine. Insert a FAT32/exFAT pendrive and scan again. (For local testing without a pendrive, set <code>PROVISION_TEST_MODE=1</code> in <code>.env</code>).
          </div>
        )}

        {drives.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 10 }}>
              {drives.map(d => {
                const isSelected = selectedDrive === d.path;
                return (
                  <div
                    key={d.path}
                    onClick={() => setSelectedDrive(d.path)}
                    style={{
                      padding: '12px 14px',
                      borderRadius: 8,
                      cursor: 'pointer',
                      border: isSelected ? '1.5px solid var(--cyan)' : '1px solid rgba(255,255,255,0.08)',
                      background: isSelected ? 'rgba(0, 242, 254, 0.08)' : 'rgba(255,255,255,0.02)',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 12,
                      transition: 'all 0.2s ease'
                    }}
                  >
                    <span style={{ fontSize: 28 }}>{d.is_test_mode ? '📁' : '💾'}</span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                        <span style={{ fontWeight: 700, fontSize: 13.5, color: isSelected ? 'var(--cyan)' : 'var(--text-primary)' }}>
                          {d.path}
                        </span>
                        <span className="badge badge-emerald" style={{ fontSize: 10 }}>
                          {d.size_gb > 0 ? `${d.size_gb} GB` : d.fstype}
                        </span>
                      </div>
                      <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {d.label} · {d.fstype} · Serial: {d.serial}
                      </div>
                      {d.is_test_mode && (
                        <div style={{ fontSize: 10, color: 'var(--amber)', fontWeight: 600, marginTop: 2 }}>
                          [TEST MODE SIMULATED DRIVE]
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Action Bar */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, paddingTop: 6 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>COE Admin Key:</span>
                <input
                  type="password"
                  className="inp"
                  style={{ width: 110, padding: '5px 10px', fontSize: 13, textAlign: 'center' }}
                  value={adminPassword}
                  onChange={e => setAdminPassword(e.target.value)}
                  placeholder="Password"
                />
              </div>

              <button
                type="button"
                className="btn btn-primary"
                style={{ padding: '8px 20px', fontSize: 13.5, fontWeight: 700 }}
                onClick={() => setConfirmModal(true)}
                disabled={!selectedDrive || provisioning}
              >
                {provisioning ? '⚡ Provisioning & Verifying...' : `🗝️ Provision Key to ${selectedDrive}`}
              </button>
            </div>
          </div>
        )}

        {/* Success confirmation card */}
        {result && (
          <div style={{ marginTop: 8, padding: '16px 18px', background: 'rgba(16, 185, 129, 0.08)', border: '1px solid rgba(16, 185, 129, 0.35)', borderRadius: 10, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 24 }}>✅</span>
                <span style={{ fontWeight: 800, fontSize: 15, color: 'var(--emerald)' }}>
                  Physical Key Successfully Provisioned & Verified!
                </span>
              </div>
              <span className="badge badge-emerald">SHA-256 CHECKSUM MATCH ✓</span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 8, fontSize: 12, background: 'rgba(0,0,0,0.2)', padding: '10px 14px', borderRadius: 6 }}>
              <div><strong style={{ color: 'var(--text-muted)' }}>Key ID:</strong> <span className="mono text-cyan">{result.key_id}</span></div>
              <div><strong style={{ color: 'var(--text-muted)' }}>Target Drive:</strong> <span className="mono">{result.drive_path}</span></div>
              <div><strong style={{ color: 'var(--text-muted)' }}>Volume Serial:</strong> <span className="mono">{result.key_serial}</span> (Audit Metadata Only)</div>
              <div><strong style={{ color: 'var(--text-muted)' }}>Cloud Vault:</strong> <span>{result.supabase_logged ? 'Recorded in Supabase ✓' : 'Local Audit Log Only'}</span></div>
            </div>

            {/* Exact instruction prompt */}
            <div style={{ padding: '12px 14px', background: 'rgba(245, 158, 11, 0.12)', border: '1px solid rgba(245, 158, 11, 0.35)', borderRadius: 6, fontSize: 12.5, color: 'var(--amber)', lineHeight: 1.5 }}>
              <strong>🔒 Next Step:</strong> {result.instruction}
            </div>

            <div style={{ fontSize: 11, color: 'var(--text-muted)', fontStyle: 'italic' }}>
              ℹ️ {result.serial_note}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── EDGE NODE TAB ──────────────────────────────────────────────────────────────
function EdgeNodeTab({
  addLog,
  serverOnline,
  clock,
  vaultStats,
  controllerDept,
  setControllerDept,
  controllerYear,
  setControllerYear,
  controllerSem,
  setControllerSem,
  controllerSubject,
  setControllerSubject,
  currentUser
}) {
  const [keyOn, setKeyOn] = useState(false);
  const [usbMounted, setUsbMounted] = useState(false);
  const [showPinModal, setShowPinModal] = useState(false);
  const [pin, setPin] = useState('');
  const [pinAuthenticated, setPinAuthenticated] = useState(false);
  const [timeLockValid, setTimeLockValid] = useState(null);
  const [printing, setPrinting] = useState(false);
  const [shredding, setShredding] = useState(false);
  const [paperLines, setPaperLines] = useState([]);
  const [shredProgress, setShredProgress] = useState(0);
  const [shredDone, setShredDone] = useState(false);
  const [particles, setParticles] = useState([]);
  const [edgeLogs, setEdgeLogs] = useState([]);
  const paperRef = useRef(null);
  const printAbortedRef = useRef(false);

  const activeSubject = controllerSubject || vaultStats?.subjects?.[0] || 'Computer Science';
  const maxAvailableMarks = vaultStats?.records?.reduce((s, r) => s + (r.marks || 0), 0) || 60;
  const [selectedMarks, setSelectedMarks] = useState(20);
  const [selectedDifficulty, setSelectedDifficulty] = useState('All');
  const [selectedCo, setSelectedCo] = useState('All');

  // Paper view mode and result storage
  const [paperResult, setPaperResult] = useState(null);
  const [paperViewMode, setPaperViewMode] = useState('autonomous');
  const [autoDurationEnabled, setAutoDurationEnabled] = useState(true);

  // College Header and Print Permissions State (Defaults tailored for Autonomous 20 Marks IA)
  const [includeCollegeHeader, setIncludeCollegeHeader] = useState(true);
  const [showHeaderConfig, setShowHeaderConfig] = useState(false);
  const [instituteName, setInstituteName] = useState("Vasantdada Patil Pratishthan's College of Engineering and Visual Arts");
  const [autonomousStatus, setAutonomousStatus] = useState("An Autonomous Institute | Approved by AICTE, New Delhi | NBA Accredited");
  const [departmentName, setDepartmentName] = useState(controllerDept || "Department of Information Technology");
  const [examTitle, setExamTitle] = useState("INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026");
  const [branchName, setBranchName] = useState(controllerDept ? controllerDept.replace('Department of ', '') : "Information Technology");
  const [semesterName, setSemesterName] = useState(`Class / Sem: ${controllerYear?.match(/\((.*?)\)/)?.[1] || 'BE'} / ${controllerSem?.replace('Semester ', '') || 'VII'}`);
  const [durationStr, setDurationStr] = useState("1 Hour");
  const [includeInstructions, setIncludeInstructions] = useState(true);
  const [customInstructions, setCustomInstructions] = useState(
    "1. Question No. 1 is compulsory.\n2. Answer any three out of remaining four questions.\n3. Each question carries 05 marks.\n4. Assume suitable data wherever required but justify the same."
  );

  useEffect(() => {
    if (controllerDept) {
      setDepartmentName(controllerDept);
      setBranchName(controllerDept.replace('Department of ', ''));
    }
    if (controllerYear && controllerSem) {
      const yearCode = controllerYear.match(/\((.*?)\)/)?.[1] || 'BE';
      const semNum = controllerSem.replace('Semester ', '');
      setSemesterName(`Class / Sem: ${yearCode} / ${semNum}`);
    }
  }, [controllerDept, controllerYear, controllerSem]);

  const handleMarksChange = (newMarks) => {
    const m = Math.max(1, parseInt(newMarks) || 20);
    setSelectedMarks(m);
    if (autoDurationEnabled) {
      const fmt = getAutoExamFormatByMarks(m);
      setDurationStr(fmt.duration);
      setExamTitle(fmt.examTitle);
      setCustomInstructions(fmt.instructions);
      setSemesterName(fmt.semester);
      setBranchName(fmt.branch);
    }
  };

  const addEdgeLog = (tag, msg) => {
    setEdgeLogs(prev => [...prev, { id: Date.now() + Math.random(), time: now(), tag, msg }]);
    addLog(tag, msg);
  };

  const toggleKey = () => {
    const next = !keyOn;
    setKeyOn(next);
    printAbortedRef.current = true;
    addEdgeLog('HARDWARE', `GPIO Pin 17 Key Switch → ${next ? 'CLOSED (ACTIVE)' : 'OPEN (INACTIVE)'}`);
    if (next) {
      setShowPinModal(false);
      setUsbMounted(false);
      setPinAuthenticated(false);
      setTimeLockValid(null);
      setPaperLines([]);
      setPaperResult(null);
      setShredDone(false);
      setShredProgress(0);
      toast.success('Key Switch energized! Present USB token to continue.');
    } else {
      setPrinting(false);
      setPaperResult(null);
      toast.error('Key Switch OPEN — access denied.');
    }
  };

  const mountUSB = () => {
    if (!keyOn) { toast.error('Turn key switch ON first!'); return; }
    addEdgeLog('HARDWARE', 'USB token detected at ./simulated_usb/usb_hardware.key');
    setUsbMounted(true);
    setShowPinModal(true);
  };

  const handlePinKey = (digit) => {
    if (pin.length < 4) setPin(p => p + digit);
  };

  const handlePinBack = () => setPin(p => p.slice(0, -1));

  const submitPin = async () => {
    if (pin !== '1234') {
      toast.error('Invalid PIN! Access Denied.');
      addEdgeLog('HARDWARE', 'PIN Authentication FAILED — wrong PIN entered.');
      setPin('');
      return;
    }
    setPinAuthenticated(true);
    setShowPinModal(false);
    addEdgeLog('HARDWARE', 'RSA-2048 Private Key unwrapped from USB token via PIN ✓');

    // Time-lock verification
    await sleep(400);
    const now2 = new Date();
    setTimeLockValid(true);
    addEdgeLog('TIMELOCK', `Session window VERIFIED ✓ — ${now2.toISOString().slice(0,19)} UTC is within valid range.`);
    toast.success('USB Token authenticated! Time-lock verified.');
    setPin('');
  };

  const runPrint = async () => {
    if (!serverOnline) { toast.error('Server offline'); return; }
    if (!pinAuthenticated) { toast.error('Authenticate USB token first!'); return; }
    printAbortedRef.current = false;
    setPrinting(true);
    setPaperLines([]);
    setShredDone(false);
    setShredProgress(0);

    try {
      addEdgeLog('SERVER', `Fetching blind encrypted payload for '${activeSubject}' (${selectedMarks} Marks, Level: ${selectedDifficulty}, CO: ${selectedCo}) from vault server...`);
      
      let activeBlueprint = null;
      try {
        const bpRes = await api.getBlueprint(activeSubject);
        if (bpRes && bpRes.blueprint) {
          activeBlueprint = bpRes.blueprint;
        }
      } catch (err) {
        // blueprint optional
      }

      const header_info = {
        include_header: includeCollegeHeader,
        include_college_header: includeCollegeHeader,
        institute: instituteName,
        institute_name: instituteName,
        autonomous_status: autonomousStatus,
        department: departmentName,
        exam_title: examTitle,
        branch: branchName,
        semester: semesterName,
        duration: durationStr,
        include_instructions: includeInstructions,
        instructions: (customInstructions || '').split('\n').map(l => l.trim()).filter(Boolean)
      };

      const result = await api.edgePrint({
        subject: activeSubject,
        total_marks: Number(selectedMarks) || 20,
        difficulty: selectedDifficulty === 'All' ? null : selectedDifficulty,
        co: selectedCo === 'All' ? null : selectedCo,
        pin: '1234',
        header_info,
        blueprint: activeBlueprint
      });

      if (result.status !== 'SUCCESS') {
        throw new Error(result.logs?.slice(-1)[0]?.msg || 'Edge print failed');
      }

      setPaperResult(result);
      result.logs.forEach(l => addEdgeLog(l.tag, l.msg));

      // Stream paper lines
      addEdgeLog('HARDWARE', 'Thermal print spooler activated...');
      const rawLines = result.paper_lines || [];
      const lines = rawLines.slice(0, 150); // Cap displayed lines to avoid UI freeze

      for (let i = 0; i < lines.length; i++) {
        if (printAbortedRef.current) break;
        await sleep(25);
        if (printAbortedRef.current) break;
        setPaperLines(prev => [...prev, lines[i]]);
        if (paperRef.current) paperRef.current.scrollTop = paperRef.current.scrollHeight;
      }

      if (!printAbortedRef.current) {
        toast.success(`Exam paper printed! Paper: ${result.paper_id}`);
      }
    } catch (e) {
      toast.error(e.message);
      addEdgeLog('ERROR', e.message);
    } finally {
      setPrinting(false);
    }
  };

  const runShredder = async () => {
    printAbortedRef.current = true;
    setPrinting(false);
    if (paperLines.length === 0) { toast.error('Print an exam first before shredding!'); return; }
    setShredding(true);
    setShredProgress(0);
    addEdgeLog('SHREDDER', 'Active RAM sanitization initiated — os.urandom overwriting tmpfs_sandbox...');

    // Generate particles
    const pts = Array.from({ length: 60 }, (_, i) => ({
      id: i,
      x: Math.random() * 100,
      color: ['#F43F5E','#F59E0B','#8B5CF6','#00F2FE'][i % 4],
      delay: Math.random() * 1.5,
      duration: 1 + Math.random() * 1.5,
    }));
    setParticles(pts);

    for (let p = 0; p <= 100; p += 2) {
      await sleep(40);
      setShredProgress(p);
    }

    addEdgeLog('SHREDDER', 'tmpfs_sandbox shredded. All decrypted data DESTROYED from memory.');
    addEdgeLog('SHREDDER', 'Zero-Knowledge state restored. Private key buffers purged via gc.collect().');
    setPaperLines([]);
    setPaperResult(null);
    setShredDone(true);
    setShredProgress(0);
    setShredding(false);
    setParticles([]);
    setTimeLockValid(null);
    setPinAuthenticated(false);
    setUsbMounted(false);
    setKeyOn(false);
    toast.success('Memory shredded! SecureStamp session complete.');
  };

  const steps = [
    { icon: '🔑', label: 'GPIO Key Switch',   done: keyOn,            active: false },
    { icon: '🔌', label: 'USB Token Mount',    done: usbMounted,       active: keyOn && !usbMounted },
    { icon: '🔐', label: 'PIN Authentication', done: pinAuthenticated,  active: usbMounted && !pinAuthenticated },
    { icon: '⏰', label: 'Time-Lock Verify',   done: timeLockValid,    active: pinAuthenticated && !timeLockValid },
    { icon: '🖨️', label: 'Thermal Print',      done: paperLines.length > 0, active: timeLockValid && paperLines.length === 0 },
    { icon: '🔥', label: 'RAM Shredder',       done: shredDone,        active: paperLines.length > 0 && !shredDone },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* PIN Modal */}
      {showPinModal && (
        <div className="modal-overlay" onClick={() => setShowPinModal(false)}>
          <div className="modal" onClick={e => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-icon">🔐</div>
              <div>
                <div className="modal-title">USB Token Authentication</div>
                <div className="modal-sub">Enter PIN to unwrap RSA-2048 private key</div>
              </div>
            </div>
            <div className="pin-dots">
              {[0,1,2,3].map(i => (
                <div key={i} className={`pin-dot ${pin.length > i ? 'pin-filled' : ''}`} />
              ))}
            </div>
            <div className="pin-keypad">
              {['1','2','3','4','5','6','7','8','9','⌫','0','✓'].map((k, i) => (
                <button
                  key={i}
                  className={`pin-key ${k === '✓' ? 'pin-key-submit' : k === '⌫' ? 'pin-key-back' : ''}`}
                  onClick={() => {
                    if (k === '⌫') handlePinBack();
                    else if (k === '✓') submitPin();
                    else handlePinKey(k);
                  }}
                >{k}</button>
              ))}
            </div>
            <p style={{ textAlign:'center', fontSize:12, color:'var(--text-muted)' }}>Default PIN: 1234</p>
          </div>
        </div>
      )}

      {/* Workflow Progress */}
      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title"><span>⚡</span> Edge Node Security Workflow</h2>
        </div>
        <div className="workflow-steps">
          {steps.map((s, i) => (
            <div key={i} className={`workflow-step ${s.done ? 'step-done' : s.active ? 'step-active' : 'step-pending'}`}>
              <div className="step-icon">{s.icon}</div>
              <div className="step-label">{s.label}</div>
              <div className="step-status">
                {s.done ? '✅' : s.active ? '◉' : '○'}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* ── Controller Academic Hierarchy Selection (Department -> Year -> Sem -> Subject) ── */}
      <AcademicHierarchySelector
        selectedDept={controllerDept}
        setSelectedDept={setControllerDept}
        selectedYear={controllerYear}
        setSelectedYear={setControllerYear}
        selectedSem={controllerSem}
        setSelectedSem={setControllerSem}
        selectedSubject={controllerSubject}
        setSelectedSubject={setControllerSubject}
        vaultStats={vaultStats}
        title="🏛️ Examination Target Hierarchy (Department → Year → Semester → Subject)"
        subtitle="Select the curriculum context for live physical decryption and ephemeral printing."
      />

      {/* ── PHYSICAL KEY PROVISIONING (USB PENDRIVE WRITER) ── */}
      <PhysicalKeyProvisioningCard
        addLog={addEdgeLog}
        serverOnline={serverOnline}
        currentUser={currentUser}
      />

      {/* Active Vaulted Paper & Target Marks Configuration Banner */}
      <div className="proof-card" style={{ borderColor: 'rgba(0, 242, 254, 0.35)', background: 'rgba(0, 242, 254, 0.05)', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <span style={{ fontSize: 26 }}>📑</span>
            <div>
              <div style={{ fontWeight: 700, fontSize: 14, color: 'var(--cyan)' }}>
                Target Subject: {activeSubject}
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                {vaultStats?.total || 0} Vaulted Question Blocks · Max {maxAvailableMarks} Total Marks Available in Vault
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--amber)' }}>Target Print Marks:</span>
            <input
              type="number"
              className="inp"
              style={{ width: 80, textAlign: 'center', padding: '6px 10px', fontSize: 14, fontWeight: 800, color: 'var(--amber)' }}
              value={selectedMarks}
              onChange={e => handleMarksChange(e.target.value)}
              min={1}
              max={maxAvailableMarks || 100}
            />
          </div>
        </div>

        {/* Dynamic Duration Status Banner */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(245, 158, 11, 0.08)', border: '1px solid rgba(245, 158, 11, 0.25)', borderRadius: 8, padding: '8px 12px', fontSize: 12, flexWrap: 'wrap', gap: 8 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--amber)', fontWeight: 600 }}>
            <span>⏱️ Exam Duration:</span>
            <span style={{ color: '#fff', background: 'rgba(245, 158, 11, 0.35)', padding: '2px 8px', borderRadius: 4, fontFamily: 'monospace', fontWeight: 800 }}>
              {durationStr}
            </span>
            <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              ({selectedMarks <= 20 ? '1 Hour for 20M Autonomous IA' : selectedMarks <= 40 ? '1.5 Hours for 40M Mid-Sem' : selectedMarks <= 60 ? '2 Hours for 60M' : '3 Hours for 80+M End-Sem'})
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <label style={{ fontSize: 11, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 4, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={autoDurationEnabled}
                onChange={e => setAutoDurationEnabled(e.target.checked)}
              />
              Auto-sync duration with marks
            </label>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 11, padding: '3px 8px', color: 'var(--cyan)' }}
              onClick={() => setShowHeaderConfig(!showHeaderConfig)}
            >
              ⚙️ Customize Format
            </button>
          </div>
        </div>

        {/* Quick Presets */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 8 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600 }}>Quick Mark Presets:</span>
          {[10, 20, 30, 40, 50, 60, 80, maxAvailableMarks].filter((m, i, arr) => m > 0 && arr.indexOf(m) === i).map(m => (
            <button
              key={m}
              type="button"
              className="btn btn-ghost"
              style={{
                padding: '3px 10px',
                fontSize: 11,
                borderRadius: 6,
                background: selectedMarks === m ? 'rgba(0, 242, 254, 0.2)' : 'rgba(255,255,255,0.05)',
                borderColor: selectedMarks === m ? 'var(--cyan)' : 'rgba(255,255,255,0.1)',
                color: selectedMarks === m ? 'var(--cyan)' : 'var(--text-muted)',
                fontWeight: selectedMarks === m ? 700 : 500
              }}
              onClick={() => handleMarksChange(m)}
            >
              {m === 20 ? `⭐ 20M (Autonomous IA)` : m === maxAvailableMarks ? `Full Vault (${m}M)` : `${m} Marks`}
            </button>
          ))}
        </div>

        {/* Difficulty Level Selector */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 8 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600 }}>Target Difficulty Level:</span>
          {['All', 'Easy', 'Medium', 'Hard'].map(d => (
            <button
              key={d}
              type="button"
              className={`filter-btn ${selectedDifficulty === d ? 'active' : ''}`}
              style={{
                padding: '3px 10px',
                fontSize: 11,
                borderRadius: 6,
                borderColor: selectedDifficulty === d ? 'var(--cyan)' : 'rgba(255,255,255,0.1)'
              }}
              onClick={() => setSelectedDifficulty(d)}
            >
              {d === 'All' ? '⚡ All Levels' : d === 'Easy' ? '🟢 Easy' : d === 'Medium' ? '🟡 Medium' : '🔴 Hard'}
            </button>
          ))}
        </div>

        {/* Target Course Outcome (CO) Selector */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 8 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600 }}>Target Course Outcome (CO):</span>
          {['All', 'CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
            <button
              key={c}
              type="button"
              className={`filter-btn ${selectedCo === c ? 'active' : ''}`}
              style={{
                padding: '3px 10px',
                fontSize: 11,
                borderRadius: 6,
                borderColor: selectedCo === c ? 'var(--emerald)' : 'rgba(255,255,255,0.1)',
                color: selectedCo === c ? 'var(--emerald)' : undefined
              }}
              onClick={() => setSelectedCo(c)}
            >
              {c === 'All' ? '🎯 All COs' : c}
            </button>
          ))}
        </div>
      </div>

      {/* College Header & Print Permissions Card */}
      <div className="glass-card" style={{ border: '1px solid rgba(139, 92, 246, 0.3)', background: 'rgba(139, 92, 246, 0.04)' }}>
        <div className="section-header" style={{ marginBottom: 8 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 22 }}>🎓</span>
            <div>
              <h2 className="section-title" style={{ fontSize: 15, margin: 0 }}>
                College Header & Print Permissions
              </h2>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                Official Institute banner, accreditation badges, and exam instructions for thermal roll
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, cursor: 'pointer', fontWeight: 600, color: 'var(--cyan)' }}>
              <input
                type="checkbox"
                checked={includeCollegeHeader}
                onChange={e => setIncludeCollegeHeader(e.target.checked)}
                style={{ width: 16, height: 16, cursor: 'pointer' }}
              />
              Enable College Header
            </label>
            <button
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '4px 10px' }}
              onClick={() => setShowHeaderConfig(!showHeaderConfig)}
            >
              {showHeaderConfig ? '▲ Hide Header Config' : '⚙️ Customize Header'}
            </button>
          </div>
        </div>

        {showHeaderConfig && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid rgba(255,255,255,0.08)', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
            <div>
              <label className="input-label" style={{ fontSize: 11 }}>College / Institute Name</label>
              <input
                className="inp"
                style={{ width: '100%', fontSize: 12 }}
                value={instituteName}
                onChange={e => setInstituteName(e.target.value)}
                placeholder="College name"
              />
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11 }}>Department</label>
              <input
                className="inp"
                style={{ width: '100%', fontSize: 12 }}
                value={departmentName}
                onChange={e => setDepartmentName(e.target.value)}
                placeholder="Department"
              />
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11 }}>Autonomous / Accreditation Status</label>
              <input
                className="inp"
                style={{ width: '100%', fontSize: 12 }}
                value={autonomousStatus}
                onChange={e => setAutonomousStatus(e.target.value)}
                placeholder="Accreditation status"
              />
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11 }}>Examination Title</label>
              <input
                className="inp"
                style={{ width: '100%', fontSize: 12 }}
                value={examTitle}
                onChange={e => setExamTitle(e.target.value)}
                placeholder="Exam title"
              />
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11 }}>Duration</label>
              <input
                className="inp"
                style={{ width: '100%', fontSize: 12 }}
                value={durationStr}
                onChange={e => setDurationStr(e.target.value)}
                placeholder="e.g. 2 Hours"
              />
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11 }}>Branch & Semester</label>
              <div style={{ display: 'flex', gap: 8 }}>
                <input
                  className="inp"
                  style={{ flex: 1, fontSize: 12 }}
                  value={branchName}
                  onChange={e => setBranchName(e.target.value)}
                  placeholder="Branch"
                />
                <input
                  className="inp"
                  style={{ flex: 1, fontSize: 12 }}
                  value={semesterName}
                  onChange={e => setSemesterName(e.target.value)}
                  placeholder="Semester"
                />
              </div>
            </div>
            <div style={{ gridColumn: '1 / -1' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                <label className="input-label" style={{ fontSize: 11 }}>Student Exam Instructions</label>
                <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: 4, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={includeInstructions}
                    onChange={e => setIncludeInstructions(e.target.checked)}
                  />
                  Print instructions block
                </label>
              </div>
              <textarea
                className="inp"
                rows={3}
                style={{ width: '100%', fontSize: 12, resize: 'vertical' }}
                value={customInstructions}
                onChange={e => setCustomInstructions(e.target.value)}
                placeholder="Enter instructions to print on the receipt roll..."
              />
            </div>
          </div>
        )}
      </div>

      <div className="grid-2">
        {/* Left column: Controls */}
        <div style={{ display:'flex', flexDirection:'column', gap:16 }}>
          {/* GPIO Key Switch */}
          <div className="glass-card">
            <h2 className="section-title mb-16"><span className="icon">🔑</span> GPIO Pin 17 — Key Switch</h2>
            <div style={{ display:'flex', flexDirection:'column', alignItems:'center', gap:20, padding:'16px 0' }}>
              <div
                className={`key-ring ${keyOn ? 'key-on' : 'key-off'}`}
                onClick={toggleKey}
                title="Click to toggle key switch"
              >
                <div className="key-inner">🔑</div>
              </div>
              <div style={{ textAlign:'center' }}>
                <div style={{ fontSize:14, fontWeight:700, color: keyOn ? 'var(--cyan)' : 'var(--pink)' }}>
                  {keyOn ? 'CIRCUIT CLOSED — ACTIVE' : 'CIRCUIT OPEN — INACTIVE'}
                </div>
                <div style={{ fontSize:12, color:'var(--text-muted)', marginTop:4 }}>Click switch to toggle</div>
              </div>
              <button className={`btn w-full ${keyOn ? 'btn-danger' : 'btn-primary'}`} onClick={toggleKey}>
                {keyOn ? '⛔  Disengage Key Switch' : '🔑  Engage Key Switch (GPIO 17)'}
              </button>
            </div>
          </div>

          {/* USB Token */}
          <div className="glass-card">
            <h2 className="section-title mb-16"><span className="icon">🔌</span> Physical USB Token</h2>
            <div className={`usb-slot ${usbMounted ? 'usb-mounted' : ''}`}>
              <span style={{ fontSize:36, filter: usbMounted ? 'drop-shadow(0 0 10px #10B981)' : 'none' }}>🔌</span>
              <div>
                <div style={{ fontWeight:600, fontSize:14, color: usbMounted ? 'var(--emerald)' : 'var(--text-muted)' }}>
                  {usbMounted ? 'USB HARDWARE TOKEN MOUNTED' : 'Token not mounted'}
                </div>
                <div style={{ fontSize:12, color:'var(--text-muted)', marginTop:3 }}>
                  {usbMounted ? './simulated_usb/usb_hardware.key' : 'Insert USB token to continue'}
                </div>
              </div>
            </div>
            <button className="btn btn-success w-full mt-12" onClick={mountUSB} disabled={!keyOn || usbMounted}>
              {usbMounted ? '✅  Token Authenticated' : '🔌  Mount USB Token & Authenticate'}
            </button>
          </div>

          {/* Time-Lock */}
          <div className="glass-card">
            <h2 className="section-title mb-16"><span className="icon">⏰</span> Time-Lock Verification</h2>
            {timeLockValid === null ? (
              <div className="timelock-status timelock-pending">⏳ Awaiting authentication...</div>
            ) : timeLockValid ? (
              <div className="timelock-status timelock-valid">✅ SESSION WINDOW VALID</div>
            ) : (
              <div className="timelock-status timelock-invalid">❌ SESSION EXPIRED</div>
            )}
            <div className="time-rows mt-12">
              <div className="time-row"><span className="time-label">System Clock</span><span className="time-val mono">{clock} UTC</span></div>
              <div className="time-row"><span className="time-label">Valid From</span><span className="time-val mono text-emerald">Session Start −1h</span></div>
              <div className="time-row"><span className="time-label">Valid Until</span><span className="time-val mono text-amber">Session Start +24h</span></div>
            </div>
          </div>

          {/* Print & Shred buttons */}
          <div style={{ display:'flex', gap:12 }}>
            <button
              className="btn btn-primary flex-1"
              onClick={runPrint}
              disabled={!pinAuthenticated || printing}
            >
              {printing ? '↻  Printing...' : '🖨️  Thermal Print'}
            </button>
            <button
              className="btn btn-danger flex-1"
              onClick={runShredder}
              disabled={shredding || paperLines.length === 0}
            >
              {shredding ? '↻  Shredding...' : '🔥  RAM Shredder'}
            </button>
          </div>
        </div>

        {/* Right column: Printer + Shredder */}
        <div style={{ display:'flex', flexDirection:'column', gap:16 }}>
          {/* Format Switcher & Paper Controls */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
            <div className="view-mode-tabs">
              <button
                type="button"
                className={`view-mode-btn ${paperViewMode === 'autonomous' ? 'active' : ''}`}
                onClick={() => setPaperViewMode('autonomous')}
              >
                📄 Official Autonomous Paper (A4)
              </button>
              <button
                type="button"
                className={`view-mode-btn ${paperViewMode === 'thermal' ? 'active' : ''}`}
                onClick={() => setPaperViewMode('thermal')}
              >
                🧾 Thermal Receipt Spool
              </button>
            </div>
            {paperLines.length > 0 && (
              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 11, padding: '5px 12px', borderColor: 'var(--amber)', color: 'var(--amber)', display: 'flex', alignItems: 'center', gap: 6 }}
                onClick={() => window.print()}
                title="Print Paper or Save as PDF"
              >
                🖨️ Print / Save PDF
              </button>
            )}
          </div>

          {/* Paper View Container */}
          {paperViewMode === 'autonomous' ? (
            <AutonomousPaperView
              paperResult={paperResult}
              paperLines={paperLines}
              instituteName={instituteName}
              autonomousStatus={autonomousStatus}
              departmentName={departmentName}
              examTitle={examTitle}
              branchName={branchName}
              semesterName={semesterName}
              durationStr={durationStr}
              selectedMarks={selectedMarks}
              activeSubject={activeSubject}
              includeInstructions={includeInstructions}
              customInstructions={customInstructions}
              printing={printing}
            />
          ) : (
            <div className="printer-shell">
              <div className="printer-top">
                <span className="printer-label">SECURESTAMP THERMAL PRINTER</span>
                <div className="printer-leds">
                  <div className={`p-led ${pinAuthenticated ? 'p-led-green' : 'p-led-off'}`} />
                  <div className={`p-led ${printing ? 'p-led-amber' : 'p-led-off'}`} style={{ animation: printing ? 'blink 0.8s infinite' : 'none' }} />
                  <div className="p-led p-led-off" />
                </div>
              </div>
              <div className="paper-slot" ref={paperRef}>
                {paperLines.length === 0 ? (
                  <div style={{ textAlign:'center', padding:'40px 0', color:'#999', fontSize:13 }}>
                    {printing ? '⟳ Printing...' : 'No paper loaded. Press Thermal Print to begin.'}
                  </div>
                ) : (
                  <>
                    {includeCollegeHeader && (
                      <div style={{ textAlign: 'center', marginBottom: 12, paddingBottom: 10, borderBottom: '2px dashed #444' }}>
                        <img
                          src="/college_header_logo.png"
                          alt="College Logo"
                          className="thermal-banner-img"
                          onError={(e) => { e.target.style.display = 'none'; }}
                        />
                        <div style={{ fontSize: 10.5, fontWeight: 800, color: '#111', marginTop: 4, textTransform: 'uppercase', letterSpacing: 0.5 }}>
                          {instituteName}
                        </div>
                        <div style={{ fontSize: 9.5, color: '#333', fontWeight: 600 }}>
                          {departmentName}
                        </div>
                        <div style={{ fontSize: 9, color: '#555', marginTop: 2 }}>
                          {examTitle} • {durationStr}
                        </div>
                      </div>
                    )}
                    {paperLines.map((line, i) => (
                      <div key={i} className="paper-line" style={{ animationDelay:`${i * 0.02}s` }}>
                        {line || ' '}
                      </div>
                    ))}
                  </>
                )}
              </div>
              <div className="printer-bottom">
                <div className="paper-exit" />
              </div>
            </div>
          )}

          {/* RAM Shredder */}
          <div className="shredder-card" style={{ position:'relative', overflow:'hidden' }}>
            <h2 className="section-title mb-12"><span className="icon">🔥</span> os.urandom RAM Shredder</h2>

            {/* Particles */}
            {particles.map(p => (
              <div
                key={p.id}
                className="shred-particle"
                style={{
                  left: `${p.x}%`,
                  background: p.color,
                  animationDelay: `${p.delay}s`,
                  animationDuration: `${p.duration}s`,
                }}
              />
            ))}

            {shredDone ? (
              <div style={{ textAlign:'center', padding:'20px 0' }}>
                <div style={{ fontSize:40, marginBottom:12 }}>✅</div>
                <div style={{ color:'var(--emerald)', fontWeight:700, fontSize:16 }}>RAM SANDBOX DESTROYED</div>
                <div style={{ color:'var(--text-muted)', fontSize:12, marginTop:4 }}>All decrypted data overwritten with os.urandom</div>
              </div>
            ) : shredding || shredProgress > 0 ? (
              <div>
                <div style={{ textAlign:'center', fontSize:32, marginBottom:12 }}>🔥</div>
                <div className="progress-label">
                  <span>Overwriting with os.urandom...</span>
                  <span className="text-pink">{shredProgress}%</span>
                </div>
                <div className="progress-bar">
                  <div className="progress-fill" style={{ width:`${shredProgress}%` }} />
                </div>
                <div style={{ marginTop:12, fontSize:11, color:'var(--text-muted)', fontFamily:'Fira Code, monospace', height:40, overflow:'hidden' }}>
                  {Array.from({length:3},()=>Array.from({length:32},()=>Math.floor(Math.random()*256).toString(16).padStart(2,'0')).join(' ')).join('\n')}
                </div>
              </div>
            ) : (
              <div style={{ textAlign:'center', padding:'20px 0' }}>
                <div style={{ fontSize:40, marginBottom:12, opacity:0.4 }}>🗑️</div>
                <div style={{ color:'var(--text-muted)', fontSize:13 }}>Print an exam paper first, then shred to destroy RAM contents.</div>
              </div>
            )}
          </div>

          {/* Edge Node Logs */}
          <div className="glass-card" style={{ flex:1 }}>
            <div className="section-header">
              <h2 className="section-title"><span>📋</span> Edge Node Event Log</h2>
              <button className="btn btn-ghost" style={{ fontSize:11, padding:'4px 10px' }} onClick={() => setEdgeLogs([])}>Clear</button>
            </div>
            <div className="mini-terminal">
              {edgeLogs.slice(-20).map(l => (
                <div key={l.id} className="log-line">
                  <span className="log-time">{l.time}</span>
                  <span className="log-tag" style={{ color: TAG_COLORS[l.tag] || '#94A3B8' }}>[{l.tag}]</span>
                  <span className="log-msg">{l.msg}</span>
                </div>
              ))}
              {edgeLogs.length === 0 && <span style={{ color:'var(--text-muted)', fontSize:12 }}>Awaiting edge node events...</span>}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── TERMINAL ───────────────────────────────────────────────────────────────────
function Terminal({ logs, onClear }) {
  const ref = useRef(null);
  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [logs]);

  return (
    <div className="terminal">
      <div className="terminal-header">
        <div className="t-dots">
          <div className="t-dot t-red" /><div className="t-dot t-yellow" /><div className="t-dot t-green" />
        </div>
        <span className="terminal-title">SECURESTAMP // SECURITY LOG FEED</span>
        <button className="terminal-clear" onClick={onClear}>clear</button>
      </div>
      <div className="terminal-body" ref={ref}>
        {logs.length === 0 && (
          <span style={{ color:'var(--text-muted)' }}>$ Awaiting SecureStamp events...</span>
        )}
        {logs.map(l => (
          <div key={l.id} className="log-line">
            <span className="log-time">{l.time}</span>
            <span className="log-tag" style={{ color: TAG_COLORS[l.tag] || '#94A3B8' }}>[{l.tag}]</span>
            <span className="log-msg">{l.msg}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── UTIL ───────────────────────────────────────────────────────────────────────
const sleep = ms => new Promise(r => setTimeout(r, ms));
