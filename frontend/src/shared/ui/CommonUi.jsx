import React, { useRef, useEffect } from 'react';

export const Icon = ({ name, size = 18, className = '' }) => {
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
export const now = () => new Date().toLocaleTimeString('en-US', { hour12: false });

export const TAG_COLORS = {
  HARDWARE: '#00F2FE', SERVER: '#3B82F6', VAULT: '#8B5CF6',
  TIMELOCK: '#F43F5E', SHREDDER: '#F43F5E', OCR: '#F59E0B',
  SYSTEM: '#10B981', ERROR: '#F43F5E', INFO: '#475569',
  PROVISION: '#F59E0B', AUDIT: '#10B981', PRINT: '#00F2FE',
  SECURITY: '#10B981', REARM: '#F59E0B', SPELLCHECK: '#8B5CF6',
};

export class ErrorBoundary extends React.Component {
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

// ── PRESET FACULTY WITH INSTITUTIONAL TEACHING ALLOCATIONS ────────────────────
export const PRESET_FACULTY = [
  {
    id: 'TR-101',
    name: 'Prof. S. Patil',
    dept: 'Department of Information Technology',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Assistant Professor / Paper Setter',
    assignedCourses: [
      { subject: 'Information Retrieval', year: 'BE (Final Year)', semester: 'Semester VII', code: 'ITC701' },
      { subject: 'Data Mining & Business Intelligence', year: 'BE (Final Year)', semester: 'Semester VIII', code: 'ITC801' },
      { subject: 'Internet of Things (IoT)', year: 'TE (Third Year)', semester: 'Semester V', code: 'ITC502' }
    ]
  },
  {
    id: 'TR-102',
    name: 'Prof. R. Sharma',
    dept: 'Department of Computer Engineering',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Associate Professor / Paper Setter',
    assignedCourses: [
      { subject: 'Cryptography & Network Security', year: 'BE (Final Year)', semester: 'Semester VII', code: 'CSC701' },
      { subject: 'Operating Systems', year: 'SE (Second Year)', semester: 'Semester IV', code: 'CSC402' },
      { subject: 'Cloud Computing', year: 'TE (Third Year)', semester: 'Semester VI', code: 'CSC603' }
    ]
  },
  {
    id: 'TR-103',
    name: 'DR. Omkar D Shinde',
    dept: 'Department of Artificial Intelligence & Data Science',
    qualification: 'Masters from Harvard University, USA',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Professor / Head of Department · Masters from Harvard University, USA',
    assignedCourses: [
      { subject: 'Machine Learning', year: 'TE (Third Year)', semester: 'Semester V', code: 'AID501' },
      { subject: 'Deep Learning', year: 'BE (Final Year)', semester: 'Semester VII', code: 'AID702' },
      { subject: 'Artificial Intelligence & Data Science', year: 'SE (Second Year)', semester: 'Semester IV', code: 'AID401' }
    ]
  },
  {
    id: 'TR-104',
    name: 'Prof. N. Deshmukh',
    dept: 'Department of Electronics & Telecommunication',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Assistant Professor / Paper Setter',
    assignedCourses: [
      { subject: 'Computer Networks', year: 'TE (Third Year)', semester: 'Semester V', code: 'EXT501' },
      { subject: 'Cyber Security', year: 'BE (Final Year)', semester: 'Semester VII', code: 'EXT702' },
      { subject: 'Engineering Mathematics', year: 'SE (Second Year)', semester: 'Semester III', code: 'EXT301' }
    ]
  }
];


export function StatsRow({ stats, serverOnline }) {
  const cards = [
    { color: 'cyan',   icon: '🔒', value: stats.total || 0,                            label: 'Encrypted Blocks' },
    { color: 'blue',   icon: '☁️', value: `${stats.supabase_total || 361} ⚡`,         label: 'Supabase Cloud Vault' },
    { color: 'green',  icon: '🛡️', value: 'AES-256-GCM',                              label: 'Encryption Algo' },
    { color: 'pink',   icon: '🔑', value: 'ML-KEM / RSA',                              label: 'Key Wrapping' },
    { color: 'violet', icon: '💾', value: '0',                                         label: 'Plaintext Stored' },
    { color: 'amber',  icon: '🌐', value: serverOnline ? 'ON' : 'OFF',                 label: 'Blind Server' },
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
export function SecurityFlow() {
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

// ── ANIMATED MULTI-STAGE QUESTION EXTRACTION PROGRESS BAR ────────────────────
export function ExtractionProgressBar({ progress, currentStage, currentMessage }) {
  const stages = [
    { id: 1, label: 'Document Preprocessing & High-Res Deskewing', icon: '📄' },
    { id: 2, label: 'GLM-OCR (0.9B Vision-Language Model) & Layout Transcription', icon: '🧠' },
    { id: 3, label: 'Question Boundary Segmentation & Marking Calibration', icon: '✂️' },
    { id: 4, label: "Diagram Vectorization & Bloom's Taxonomy (L1..L6)", icon: '📐' },
    { id: 5, label: 'Zero-Knowledge Verification & Vault Sealing', icon: '🔒' },
  ];

  return (
    <div className="extraction-progress-backdrop">
      <div className="extraction-progress-card">
        <div className="extraction-progress-top-glow" />

        <div className="extraction-progress-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div className="extraction-scanner-icon">
              <span className="extraction-pulse-ring" />
              <span>⚡</span>
            </div>
            <div>
              <div className="extraction-progress-title">Extracting Questions from Paper...</div>
              <div className="extraction-progress-sub">
                {currentMessage || 'Parsing question structures, equations, marks, and diagrams'}
              </div>
            </div>
          </div>
          <div className="extraction-percent-badge">
            {Math.round(progress)}%
          </div>
        </div>

        {/* Animated Glowing Progress Bar Track */}
        <div className="extraction-track">
          <div className="extraction-fill" style={{ width: `${Math.min(100, Math.max(5, progress))}%` }} />
        </div>

        {/* Multi-Stage Step Progress List */}
        <div className="extraction-stages-list">
          {stages.map((st) => {
            const isDone = progress >= st.id * 20;
            const isActive = progress >= (st.id - 1) * 20 && progress < st.id * 20;
            return (
              <div
                key={st.id}
                className={`extraction-stage-item ${isDone ? 'completed' : isActive ? 'active' : 'pending'}`}
              >
                <div className="extraction-stage-icon-text">
                  <span style={{ fontSize: 16 }}>{st.icon}</span>
                  <span>{st.label}</span>
                </div>
                <span className={`extraction-status-pill ${isDone ? 'done' : isActive ? 'active' : 'waiting'}`}>
                  {isDone ? '✓ Completed' : isActive ? '● In Progress' : 'Queued'}
                </span>
              </div>
            );
          })}
        </div>

        <div className="extraction-footer-note">
          <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span className="pulse-dot" />
            <span>AI Neural Engine Active · Zero Data Leakage</span>
          </span>
          <span className="extraction-live-ticker">
            {progress < 25 ? 'Preprocessing 200 DPI' : progress < 50 ? 'Recognizing Text' : progress < 75 ? 'Segmenting Questions' : progress < 95 ? 'Extracting Figures' : 'Finalizing Cards'}
          </span>
        </div>
      </div>
    </div>
  );
}

export function Terminal({ logs, onClear }) {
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
        <span className="terminal-title">
          SECURESTAMP // SECURITY LOG FEED
          <span style={{ fontSize: 10, color: '#10B981', marginLeft: 10, fontWeight: 700, letterSpacing: 0.5, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            ● LIVE HASH-CHAIN ({logs.length} EVENTS)
          </span>
        </span>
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
            {l.entry_hash && (
              <span
                style={{ fontSize: 9.5, opacity: 0.55, marginLeft: 'auto', fontFamily: 'monospace', color: 'var(--cyan)' }}
                title={`Tamper-Evident SHA-256 Hash: ${l.entry_hash}`}
              >
                #{l.entry_hash.slice(0, 8)}
              </span>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── UTIL ───────────────────────────────────────────────────────────────────────
export const sleep = ms => new Promise(r => setTimeout(r, ms));
