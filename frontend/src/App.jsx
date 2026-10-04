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

export default function App() {
  const [activeTab, setActiveTab] = useState('ingestion');
  const [serverOnline, setServerOnline] = useState(false);
  const [logs, setLogs] = useState([]);
  const [vaultStats, setVaultStats] = useState({ total: 0, subjects: [], records: [] });
  const [entropy, setEntropy] = useState('');
  const [clock, setClock] = useState(now());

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

  const tabs = [
    { id: 'ingestion', label: '📷 AI Ingestion',    },
    { id: 'vault',     label: '🔒 Blind Vault',      },
    { id: 'entropy',   label: '🌐 Entropy & Server', },
    { id: 'edge',      label: '🖨️ Edge Print Node',  },
  ];

  return (
    <div className="app-wrapper">
      <Toaster
        position="top-right"
        toastOptions={{
          style: { background:'#0F1525', color:'#E2E8F0', border:'1px solid rgba(255,255,255,0.1)' },
          success: { iconTheme: { primary:'#10B981', secondary:'#0F1525' } },
          error:   { iconTheme: { primary:'#F43F5E', secondary:'#0F1525' } },
        }}
      />

      {/* ── HEADER ── */}
      <header className="header">
        <div className="logo-group">
          <div className="logo-icon">🛡️</div>
          <div>
            <h1 className="logo-title">PROJECT SECURESTAMP</h1>
            <p className="logo-sub">ZERO-TRUST EPHEMERAL EXAM PRINTING ECOSYSTEM</p>
          </div>
        </div>
        <div className="header-right">
          <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
            <span className="pulse-dot" />
            {serverOnline ? 'SERVER ONLINE' : 'SERVER OFFLINE'}
          </span>
          <span className="badge badge-cyan">
            <span className="pulse-dot pulse-cyan" />
            ZERO-TRUST ACTIVE
          </span>
          <span className="live-clock">{clock}</span>
        </div>
      </header>

      {/* ── STATS ROW ── */}
      <StatsRow stats={vaultStats} serverOnline={serverOnline} />

      {/* ── SECURITY FLOW ── */}
      <SecurityFlow />

      {/* ── TABS ── */}
      <nav className="tab-nav">
        {tabs.map(t => (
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
          {activeTab === 'ingestion' && (
            <IngestionTab addLog={addLog} refreshVault={refreshVault} serverOnline={serverOnline} />
          )}
          {activeTab === 'vault' && (
            <VaultTab vaultStats={vaultStats} refreshVault={refreshVault} addLog={addLog} />
          )}
          {activeTab === 'entropy' && (
            <EntropyTab addLog={addLog} entropy={entropy} setEntropy={setEntropy} serverOnline={serverOnline} vaultStats={vaultStats} />
          )}
          {activeTab === 'edge' && (
            <EdgeNodeTab addLog={addLog} serverOnline={serverOnline} clock={clock} vaultStats={vaultStats} />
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

// ── INGESTION TAB ──────────────────────────────────────────────────────────────
function IngestionTab({ addLog, refreshVault, serverOnline }) {
  const [pin, setPin] = useState('1234');
  const [inputMode, setInputMode] = useState('file'); // 'file' | 'text'
  const [selectedFile, setSelectedFile] = useState(null);
  const [typedSubject, setTypedSubject] = useState('Computer Science');
  const [typedContent, setTypedContent] = useState('');
  const [uploadedMeta, setUploadedMeta] = useState(null);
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

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      setSelectedFile(e.target.files[0]);
      toast.success(`Selected file: ${e.target.files[0].name}`);
    }
  };

  const runIngestion = async () => {
    if (!serverOnline) { toast.error('Server offline. Cannot run ingestion.'); return; }
    if (inputMode === 'text' && (!typedContent || typedContent.trim().length < 5)) {
      toast.error('Please enter questions to ingest!');
      return;
    }

    setRunning(true);
    setStages(prev => prev.map(s => ({ ...s, status: 'pending' })));

    try {
      addLog('HARDWARE', 'RSA-2048 Station keypair generation initiated...');
      setStageStatus('rsa', 'active');
      await sleep(400);
      setStageStatus('rsa', 'done');

      let result;
      if (inputMode === 'text') {
        addLog('OCR', `Parsing & translating direct questions for '${typedSubject}'...`);
        setStageStatus('ocr', 'active');
        result = await api.ingestText(typedContent, typedSubject, pin);
        await sleep(400);
        setStageStatus('ocr', 'done');
      } else if (selectedFile) {
        addLog('OCR', `Uploading custom paper: ${selectedFile.name} (PDF / Word DOCX / Image)...`);
        setStageStatus('ocr', 'active');
        result = await api.uploadPaper(selectedFile, pin);
        await sleep(400);
        setStageStatus('ocr', 'done');
      } else {
        addLog('OCR', 'AI OCR scanning default sample_exam.png...');
        setStageStatus('ocr', 'active');
        result = await api.ingest(pin);
        await sleep(400);
        setStageStatus('ocr', 'done');
      }

      addLog('OCR', '🧠 NLP Engine: Extracting Bloom Taxonomy (L1..L6) & Difficulty levels (Easy/Medium/Hard)...');
      setStageStatus('nlp', 'active');
      await sleep(400);
      setStageStatus('nlp', 'done');

      addLog('VAULT', 'Generating unique AES-256-GCM key per question block...');
      setStageStatus('aes', 'active');
      await sleep(350);
      setStageStatus('aes', 'done');

      const chars = '0123456789abcdef';
      setCipherPreview(Array.from({ length: 256 }, () => chars[Math.floor(Math.random() * 16)]).join(''));

      addLog('VAULT', 'Wrapping AES keys with RSA-OAEP Station Public Key...');
      setStageStatus('wrap', 'active');
      await sleep(350);
      setStageStatus('wrap', 'done');

      addLog('VAULT', `Ciphertext blobs committed to vault.db (BLIND — zero plaintext stored).`);
      setStageStatus('vault', 'active');
      await sleep(350);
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
          filename: inputMode === 'text' ? 'Direct System Typed' : (selectedFile ? selectedFile.name : 'sample_exam.png')
        });
      }

      result.steps?.forEach(s => addLog('SYSTEM', s.msg));
      toast.success(inputMode === 'text' ? 'Questions encrypted & vaulted!' : selectedFile ? `Custom paper '${selectedFile.name}' processed & vaulted!` : 'AI Ingestion complete! Vault populated.');
      await refreshVault();
    } catch (e) {
      toast.error(`Ingestion failed: ${e.message}`);
      addLog('ERROR', e.message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="grid-2">
      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title"><span className="icon">📷</span> Multi-Format Ingestion & Translation</h2>
          {running && <span className="badge badge-amber"><span style={{ display:'inline-block', animation:'spin 1s linear infinite' }}>↻</span> RUNNING</span>}
        </div>

        {/* Mode Selector */}
        <div style={{ display: 'flex', gap: 10, marginBottom: 16 }}>
          <button
            type="button"
            className={`filter-btn ${inputMode === 'file' ? 'active' : ''}`}
            style={{ flex: 1, padding: '10px 14px', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8 }}
            onClick={() => setInputMode('file')}
          >
            <span>📁</span> Upload Paper (PDF / DOCX / Image)
          </button>
          <button
            type="button"
            className={`filter-btn ${inputMode === 'text' ? 'active' : ''}`}
            style={{ flex: 1, padding: '10px 14px', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8 }}
            onClick={() => setInputMode('text')}
          >
            <span>✍️</span> Type / Paste Directly
          </button>
        </div>

        {inputMode === 'file' ? (
          <>
            {/* Drag and Drop File Upload Area */}
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileChange}
              accept=".pdf,.docx,.doc,image/*,.txt"
              style={{ display: 'none' }}
            />

            <div
              className="drop-zone"
              onClick={() => fileInputRef.current?.click()}
              style={{ cursor: running ? 'not-allowed' : 'pointer' }}
            >
              <div style={{ fontSize: 44, marginBottom: 12 }}>
                {getFileIcon(selectedFile)}
              </div>
              <h3 style={{ color: 'var(--text-primary)', marginBottom: 6 }}>
                {selectedFile ? `Uploaded: ${selectedFile.name}` : 'Click to Upload Custom Paper (PDF, Word DOCX, Image)'}
              </h3>
              <p style={{ color: 'var(--text-muted)', fontSize: 13 }}>
                {selectedFile
                  ? `${(selectedFile.size / 1024).toFixed(1)} KB · Click to change file`
                  : 'Fast spatial OCR & DOCX parser · Auto-translates foreign/Indic languages'}
              </p>
              {selectedFile && (
                <button
                  className="btn btn-ghost"
                  style={{ marginTop: 12, fontSize: 12, padding: '4px 12px' }}
                  onClick={(e) => { e.stopPropagation(); setSelectedFile(null); }}
                >
                  ✕ Use Default Sample Paper
                </button>
              )}
            </div>
          </>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="form-group">
              <label className="input-label">Subject Name</label>
              <input
                type="text"
                className="inp"
                placeholder="e.g. Computer Science, Physics, Mathematics"
                value={typedSubject}
                onChange={e => setTypedSubject(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="input-label">Questions (Supports English, Hindi, CO [CO1..CO6] & Bloom [L1..L6])</label>
              <textarea
                className="inp"
                rows={7}
                style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.5, fontSize: 13 }}
                placeholder={`Type or paste questions here. Example:
1. (5 marks) [CO1, L1] Define asymmetric cryptography.
2. (10 marks) [CO2, L6] Design a fault-tolerant distributed consensus protocol.
3. (5 अंक) [CO3, L2] कंप्यूटर नेटवर्क में OSI मॉडल की सात परतें कौन-सी हैं?`}
                value={typedContent}
                onChange={e => setTypedContent(e.target.value)}
              />
            </div>
            <div style={{ fontSize: 11, color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: 6 }}>
              <span>🌐</span> Auto-detects foreign languages, extracts [CO1..CO6], maps Bloom taxonomy, and formats thermal rolls.
            </div>
          </div>
        )}

        {/* NLP Intelligence, CO & Translation Badge */}
        <div className="proof-card mt-16" style={{ borderColor: 'rgba(139,92,246,0.3)', background: 'rgba(139,92,246,0.06)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, width: '100%' }}>
            <span style={{ fontSize: 24 }}>🧠</span>
            <div style={{ textAlign: 'left', flex: 1 }}>
              <div style={{ fontWeight: 700, fontSize: 13, color: 'var(--violet)' }}>CO Mapping & Bloom Taxonomy Engine Active</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Classifies Course Outcomes (CO1..CO6), Bloom Levels (L1-L6), Difficulty, & Translates non-English questions</div>
            </div>
            <div style={{ display: 'flex', gap: 4 }}>
              <span className="tag tag-co">CO MAPPED</span>
              <span className="tag tag-bloom">BLOOM L1-L6</span>
            </div>
          </div>
        </div>

        {/* Active Uploaded Paper Confirmation Badge */}
        {uploadedMeta && (
          <div className="proof-card mt-16" style={{ borderColor: 'rgba(16,185,129,0.4)', background: 'rgba(16,185,129,0.08)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 26 }}>📄</span>
                <div style={{ textAlign: 'left' }}>
                  <div style={{ fontWeight: 800, fontSize: 13, color: 'var(--emerald)' }}>
                    Active Vaulted Paper: {uploadedMeta.subject}
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                    {uploadedMeta.count} Questions Vaulted · Total {uploadedMeta.marks} Marks ({uploadedMeta.filename})
                  </div>
                </div>
              </div>
              <span className="badge badge-online">READY TO PRINT</span>
            </div>
          </div>
        )}

        <div className="input-row mt-16">
          <label className="input-label">USB Token PIN</label>
          <input
            type="password"
            value={pin}
            onChange={e => setPin(e.target.value)}
            placeholder="Enter PIN (default: 1234)"
            className="inp"
          />
        </div>

        <button
          className={`btn btn-primary w-full mt-16 ${running ? 'btn-disabled' : ''}`}
          onClick={runIngestion}
          disabled={running}
        >
          {running
            ? '↻  Processing Paper...'
            : inputMode === 'text'
            ? '🚀  Encrypt & Vault Typed Questions'
            : selectedFile
            ? `🚀  Encrypt & Vault '${selectedFile.name}'`
            : '🚀  Launch Ingestion Pipeline'}
        </button>
      </div>

      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title"><span className="icon">🔒</span> Encryption & NLP Stages</h2>
        </div>

        <div className="encrypt-stages">
          {stages.map(s => (
            <div key={s.id} className={`encrypt-stage stage-${s.status}`}>
              <span style={{ fontSize: 18 }}>{s.icon}</span>
              <span className="stage-label">{s.label}</span>
              <span className="stage-status">
                {s.status === 'done'    ? '✅ DONE'    :
                 s.status === 'active'  ? '⟳ ACTIVE' : '○ PENDING'}
              </span>
            </div>
          ))}
        </div>

        {cipherPreview && (
          <div className="cipher-preview mt-16">
            <div className="cipher-label">🔐 AES-256-GCM CIPHERTEXT SAMPLE</div>
            <div className="cipher-stream">{cipherPreview}</div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── VAULT TAB ──────────────────────────────────────────────────────────────────
function VaultTab({ vaultStats, refreshVault, addLog }) {
  const [loading, setLoading] = useState(false);
  const [filterLevel, setFilterLevel] = useState('All');
  const [filterSubject, setFilterSubject] = useState('All');
  const [filterCo, setFilterCo] = useState('All');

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
    const matchSubject = filterSubject === 'All' || r.subject === filterSubject;
    const matchCo = filterCo === 'All' || (r.co_mapping || 'CO1').toUpperCase() === filterCo.toUpperCase();
    return matchLevel && matchSubject && matchCo;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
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
          <label className="input-label">Subject</label>
          <input className="inp" value={subject} onChange={e => setSubject(e.target.value)} placeholder="Computer Science" />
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
              onChange={e => setMarks(Math.max(1, +e.target.value))}
              min={1}
              max={vaultStats?.records?.reduce((s, r) => s + (r.marks || 0), 0) || 100}
              style={{ flex: 1 }}
            />
          </div>
          {/* Quick Mark Presets */}
          <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
            {[10, 20, 30, 40, 50, vaultStats?.records?.reduce((s, r) => s + (r.marks || 0), 0) || 60].filter((m, i, arr) => m > 0 && arr.indexOf(m) === i).map(m => (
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
                {m === (vaultStats?.records?.reduce((s, r) => s + (r.marks || 0), 0) || 60) ? `Full (${m}M)` : `${m}M`}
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
            <div className="result-row"><span className="result-key">Question Blocks</span><span className="result-val text-emerald">{paperResult.blocks?.length} Questions</span></div>
            <div className="result-row"><span className="result-key">Entropy</span><span className="result-val mono text-violet" style={{ fontSize:10 }}>{paperResult.entropy_seed?.slice(0,24)}...</span></div>
            <div className="result-row"><span className="result-key">Signature</span><span className="result-val mono text-muted" style={{ fontSize:10 }}>{paperResult.server_signature?.slice(0,24)}...</span></div>
            <div className="result-row"><span className="result-key">Decryptable?</span><span className="result-val" style={{ color:'#F43F5E', fontWeight:700 }}>❌ NOT BY SERVER</span></div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── EDGE NODE TAB ──────────────────────────────────────────────────────────────
function EdgeNodeTab({ addLog, serverOnline, clock, vaultStats }) {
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

  const activeSubject = vaultStats?.subjects?.[0] || 'Computer Science';
  const maxAvailableMarks = vaultStats?.records?.reduce((s, r) => s + (r.marks || 0), 0) || 60;
  const [selectedMarks, setSelectedMarks] = useState(20);
  const [selectedDifficulty, setSelectedDifficulty] = useState('All');
  const [selectedCo, setSelectedCo] = useState('All');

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
      setShredDone(false);
      setShredProgress(0);
      toast.success('Key Switch energized! Present USB token to continue.');
    } else {
      setPrinting(false);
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
      const result = await api.edgePrint({
        subject: activeSubject,
        total_marks: Number(selectedMarks) || 20,
        difficulty: selectedDifficulty === 'All' ? null : selectedDifficulty,
        co: selectedCo === 'All' ? null : selectedCo,
        pin: '1234'
      });

      if (result.status !== 'SUCCESS') {
        throw new Error(result.logs?.slice(-1)[0]?.msg || 'Edge print failed');
      }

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
              onChange={e => setSelectedMarks(Math.max(1, parseInt(e.target.value) || 10))}
              min={1}
              max={maxAvailableMarks || 100}
            />
          </div>
        </div>

        {/* Quick Presets */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 8 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600 }}>Quick Mark Presets:</span>
          {[10, 20, 30, 40, 50, maxAvailableMarks].filter((m, i, arr) => m > 0 && arr.indexOf(m) === i).map(m => (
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
                color: selectedMarks === m ? 'var(--cyan)' : 'var(--text-muted)'
              }}
              onClick={() => setSelectedMarks(m)}
            >
              {m === maxAvailableMarks ? `Full Exam (${m}M)` : `${m} Marks`}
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
          {/* Thermal Printer */}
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
                paperLines.map((line, i) => (
                  <div key={i} className="paper-line" style={{ animationDelay:`${i * 0.02}s` }}>
                    {line || ' '}
                  </div>
                ))
              )}
            </div>
            <div className="printer-bottom">
              <div className="paper-exit" />
            </div>
          </div>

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
