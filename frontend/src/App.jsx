import React, { useState, useEffect, useRef, useCallback, Suspense, lazy } from 'react';
import { KeyRound, LogOut } from 'lucide-react';
import { Toaster, toast } from 'react-hot-toast';
import { api, setAuthLifecycleHandlers, setSessionTransitioning } from './shared/api';
import { now } from './shared/ui/CommonUi';
import { StatusPill } from './shared/ui/FeedbackUi';
import {
  LoginPageLazy as LoginPage,
  PrintOperatorPortalLazy as PrintOperatorPortal,
  InstituteAdminPortalLazy as InstituteAdminPortal,
  TeacherPortalLazy as TeacherPortal,
  CoePortalLazy as CoePortal,
} from './features/lazyPortals';
import './App.css';

const ChangePasswordScreen = lazy(() => import('./features/auth/ChangePasswordScreen'));

const PortalFallback = () => (
  <div style={{ minHeight: '60vh', display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--muted)', fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: 15 }}>
    Loading SecureStamp portal...
  </div>
);

const DOCKET_TOAST_OPTIONS = {
  style: {
    background: '#FFFFFF',
    color: '#172554',
    border: '1px solid #172554',
    boxShadow: '4px 4px 0 #172554',
    borderRadius: '4px',
    fontFamily: 'var(--font-sans)',
    fontWeight: 600,
    fontSize: '13px',
  },
  success: { iconTheme: { primary: '#166534', secondary: '#FFFFFF' } },
  error: { iconTheme: { primary: '#A8201A', secondary: '#FFFFFF' } },
};

export default function App() {
  const [currentUser, setCurrentUser] = useState(null);
  const [sessionNotice, setSessionNotice] = useState('');
  const [changePwdModalOpen, setChangePwdModalOpen] = useState(false);
  const currentUserRef = useRef(null);
  const authEpochRef = useRef(0);
  const hasBootHydratedRef = useRef(false);

  const [teacherTab, setTeacherTab] = useState('setting'); // 'setting' | 'blueprint' | 'submissions'
  const [activeTab, setActiveTab] = useState('submissions'); // admin tabs: submissions | vault | entropy | edge
  const [serverOnline, setServerOnline] = useState(false);
  const [cloudSync, setCloudSync] = useState({ storage_backend: 'local_sqlite', sync_error: null });
  const [logs, setLogs] = useState([]);
  const [vaultStats, setVaultStats] = useState({ total: 0, subjects: [], records: [] });
  const [entropy, setEntropy] = useState('');
  const [clock, setClock] = useState(now());

  // ── Controller of Examinations (COE) Academic Hierarchy State ──
  const [controllerDept, setControllerDept] = useState("Department of Information Technology");
  const [controllerYear, setControllerYear] = useState("Final Year (BE)");
  const [controllerSem, setControllerSem] = useState("Semester VII");
  const [controllerSubject, setControllerSubject] = useState("Computer Science");

  // ── Exam Target Configuration (Managed in Entropy & Server, Executed in Edge Print) ──
  const [selectedMarks, setSelectedMarks] = useState(20);
  const [selectedDifficulty, setSelectedDifficulty] = useState('All');
  const [selectedCo, setSelectedCo] = useState('All');
  const [durationStr, setDurationStr] = useState("1 Hour");
  const [autoDurationEnabled, setAutoDurationEnabled] = useState(true);
  const [coeActivePattern, setCoeActivePattern] = useState(null);
  const [patternSyncTick, setPatternSyncTick] = useState(0);
  const [coeAdminPassword, setCoeAdminPassword] = useState('');
  const [coeAssignedOperator, setCoeAssignedOperator] = useState('');

  // Modern Interface Theme State: 'edtech' (Studyhub Mint) | 'bento' | 'light' | 'emerald' | 'indigo' | 'dark'
  const [theme, setTheme] = useState(() => {
    const saved = localStorage.getItem('securestamp_theme');
    if (!saved || saved === 'dark' || saved === 'bento') return 'edtech';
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

  const serverOnlineRef = useRef(null);

  // Server health + cloud sync status check (only logs on status transition to avoid spamming)
  useEffect(() => {
    const check = async () => {
      try {
        const h = await api.health();
        setServerOnline(true);
        if (h && h.storage_backend) {
          setCloudSync({ storage_backend: h.storage_backend, sync_error: h.sync_error || null });
        }
        if (serverOnlineRef.current === false || serverOnlineRef.current === null) {
          addLog('SYSTEM', 'SecureStamp Server ONLINE — Zero-Trust Blind Vault ready.');
        }
        serverOnlineRef.current = true;
      } catch {
        setServerOnline(false);
        if (serverOnlineRef.current === true || serverOnlineRef.current === null) {
          addLog('ERROR', 'Cannot reach SecureStamp backend. Start the server or run locally.');
        }
        serverOnlineRef.current = false;
      }
    };
    check();
    const t = setInterval(check, 15000);
    return () => clearInterval(t);
  }, [addLog]);

  // Sync live security/audit logs from backend
  const refreshSecurityLogs = useCallback(async () => {
    try {
      const res = await api.getSecurityLogs(50);
      if (res && res.logs && res.logs.length > 0) {
        setLogs(prev => {
          // If no previous logs, set directly
          if (!prev || prev.length === 0) {
            return res.logs;
          }
          // Combine server audit logs and in-memory session logs without duplication
          const auditIds = new Set(res.logs.map(l => l.id));
          const localOnlyLogs = prev.filter(l => !auditIds.has(l.id));
          const combined = [...res.logs, ...localOnlyLogs];
          // Check if identical to prev
          if (combined.length === prev.length && combined.every((l, i) => l.id === prev[i].id)) {
            return prev;
          }
          return combined.slice(-150);
        });
      }
    } catch {
      // ignore transient poll error
    }
  }, []);

  useEffect(() => {
    if (serverOnline && !currentUser?.mustChangePassword && (currentUser?.role === 'teacher' || currentUser?.role === 'admin')) {
      refreshSecurityLogs();
      const interval = setInterval(refreshSecurityLogs, 5000);
      return () => clearInterval(interval);
    }
  }, [serverOnline, currentUser, refreshSecurityLogs]);

  // Load vault stats (skip for Print Operators and unauthenticated state to respect strict RBAC)
  const refreshVault = useCallback(async () => {
    if (!currentUser || currentUser.mustChangePassword || currentUser.role === 'operator' || currentUser.role === 'institute_admin') return;
    try {
      const data = await api.getVaultStats();
      setVaultStats(data);
    } catch (e) {
      addLog('ERROR', `Vault fetch failed: ${e.message}`);
    }
  }, [addLog, currentUser]);

  useEffect(() => {
    if (serverOnline && !currentUser?.mustChangePassword && (currentUser?.role === 'teacher' || currentUser?.role === 'admin')) refreshVault();
  }, [serverOnline, currentUser, refreshVault]);

  useEffect(() => {
    currentUserRef.current = currentUser;
  }, [currentUser]);

  const handleLogout = useCallback((notice = '') => {
    authEpochRef.current += 1;
    hasBootHydratedRef.current = true;
    currentUserRef.current = null;
    setCurrentUser(null);
    setChangePwdModalOpen(false);
    setVaultStats({ total: 0, subjects: [], records: [] });
    setLogs([]);
    setCoeAdminPassword('');
    setCoeActivePattern(null);
    setEntropy('');
    setSessionNotice(typeof notice === 'string' ? notice : '');
    setSessionTransitioning(true);
    api.logout()
      .catch(() => {})
      .finally(() => setSessionTransitioning(false));
    if (notice) {
      toast.error(notice);
    } else {
      toast('Logged out of session');
    }
  }, []);

  useEffect(() => {
    setAuthLifecycleHandlers({
      onSessionExpired: (mappedErr) => {
        if (!currentUserRef.current) return;
        handleLogout(mappedErr?.userMessage || 'Your session has expired. Please sign in again.');
      },
      onMustChangePassword: () => {
        setCurrentUser((prev) => (prev ? { ...prev, mustChangePassword: true } : prev));
      },
    });
    return () => setAuthLifecycleHandlers({});
  }, [handleLogout]);

  // Verify or hydrate session strictly from backend /api/v1/auth/me (HttpOnly cookie + CSRF) (R-01 / R-02)
  useEffect(() => {
    if (!serverOnline || hasBootHydratedRef.current || currentUserRef.current) return;
    hasBootHydratedRef.current = true;
    const epoch = authEpochRef.current;
    let cancelled = false;
    api.getMe()
      .then((me) => {
        if (cancelled || epoch !== authEpochRef.current || currentUserRef.current || !me?.role) return;
        const roleMap = {
          COE: 'admin',
          TEACHER: 'teacher',
          PRINT_OPERATOR: 'operator',
          INSTITUTE_ADMIN: 'institute_admin',
        };
        const expectedUiRole = roleMap[me.role];
        if (!expectedUiRole) return;
        const mustChange = Boolean(me.must_change_password);
        const restored = {
          id: me.username,
          username: me.username,
          name: me.full_name || me.username,
          role: expectedUiRole,
          dept: me.department_code || '',
          mustChangePassword: mustChange,
        };
        currentUserRef.current = restored;
        setCurrentUser(restored);
      })
      .catch(() => {
        // Initial boot check with no active session stays silent on LoginPage
      });
    return () => { cancelled = true; };
  }, [serverOnline]);

  const handleLogin = (user) => {
    authEpochRef.current += 1;
    hasBootHydratedRef.current = true;
    currentUserRef.current = user;
    setSessionNotice('');
    setCurrentUser(user);
    if (user.role === 'teacher') {
      setTeacherTab('setting');
    } else {
      setActiveTab('submissions');
    }
    if (!user.mustChangePassword) {
      toast.success(`Welcome, ${user.name}!`);
      addLog('SYSTEM', `${user.role.toUpperCase()} authenticated: ${user.name} [${user.id}], ${user.dept}`);
    }
  };


  if (!currentUser) {
    return (
      <div className="app-wrapper">
        <Toaster position="bottom-right" toastOptions={DOCKET_TOAST_OPTIONS} />
        <Suspense fallback={<PortalFallback />}>
          <LoginPage onLogin={handleLogin} theme={theme} setTheme={setTheme} serverOnline={serverOnline} sessionNotice={sessionNotice} />
        </Suspense>
      </div>
    );
  }

  if (currentUser.mustChangePassword) {
    return (
      <div className="app-wrapper">
        <Toaster position="bottom-right" toastOptions={DOCKET_TOAST_OPTIONS} />
        <Suspense fallback={<PortalFallback />}>
          <ChangePasswordScreen
            user={currentUser}
            forced
            onCompleted={() => setCurrentUser((prev) => (prev ? { ...prev, mustChangePassword: false } : prev))}
            onLogout={() => handleLogout()}
          />
        </Suspense>
      </div>
    );
  }

  const sessionUtilityBar = (
    <div
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: 10,
        padding: '6px 18px',
        background: '#172554',
        color: '#FFFFFF',
        fontSize: 12,
        borderBottom: '2px solid #0F172A',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        <strong className="docket-mono" style={{ color: '#FFFFFF', fontSize: 12 }}>@{currentUser.username || currentUser.id}</strong>
        <StatusPill variant={serverOnline ? 'ok' : 'warn'} label={serverOnline ? 'SERVER READY' : 'OFFLINE'} />
        <span style={{ color: '#C9CDDA', fontSize: 11.5 }}>{currentUser.academicRole || currentUser.role}</span>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <button
          type="button"
          onClick={() => setChangePwdModalOpen(true)}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 6,
            padding: '4px 10px',
            borderRadius: 4,
            border: '1px solid #6B7391',
            background: '#273256',
            color: '#FFFFFF',
            fontWeight: 700,
            fontSize: 11.5,
            cursor: 'pointer',
          }}
        >
          <KeyRound size={14} strokeWidth={1.75} aria-hidden="true" />
          <span>Change Password</span>
        </button>
        <button
          type="button"
          onClick={() => handleLogout()}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 6,
            padding: '4px 10px',
            borderRadius: 4,
            border: '1px solid #FECACA',
            background: '#A8201A',
            color: '#FFFFFF',
            fontWeight: 700,
            fontSize: 11.5,
            cursor: 'pointer',
          }}
        >
          <LogOut size={14} strokeWidth={1.75} aria-hidden="true" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  const changePwdModalOverlay = changePwdModalOpen ? (
    <div
      role="presentation"
      onClick={() => setChangePwdModalOpen(false)}
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(23, 37, 84, 0.55)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 1350,
        padding: 16,
      }}
    >
      <div onClick={(e) => e.stopPropagation()} style={{ width: '100%', maxWidth: 500 }}>
        <Suspense fallback={<PortalFallback />}>
          <ChangePasswordScreen
            user={currentUser}
            forced={false}
            onCompleted={() => setChangePwdModalOpen(false)}
            onCancel={() => setChangePwdModalOpen(false)}
          />
        </Suspense>
      </div>
    </div>
  ) : null;

  if (__ENABLE_DESKTOP_OPERATOR__ && currentUser.role === 'operator') {
    return (
      <>
        {sessionUtilityBar}
        {changePwdModalOverlay}
        <div style={{ maxWidth: 1180, margin: '0 auto', padding: '20px' }}>
          <Toaster position="bottom-right" toastOptions={DOCKET_TOAST_OPTIONS} />
          <Suspense fallback={<PortalFallback />}>
            <PrintOperatorPortal user={currentUser} serverOnline={serverOnline} onLogout={handleLogout} />
          </Suspense>
        </div>
      </>
    );
  }

  if (currentUser.role === 'institute_admin') {
    return (
      <>
        {sessionUtilityBar}
        {changePwdModalOverlay}
        <Toaster position="bottom-right" toastOptions={DOCKET_TOAST_OPTIONS} />
        <Suspense fallback={<PortalFallback />}>
          <InstituteAdminPortal user={currentUser} serverOnline={serverOnline} onLogout={handleLogout} />
        </Suspense>
      </>
    );
  }

  if (currentUser.role === 'teacher') {
    return (
      <>
        {sessionUtilityBar}
        {changePwdModalOverlay}
        <Suspense fallback={<PortalFallback />}>
          <TeacherPortal
          currentUser={currentUser}
          teacherTab={teacherTab}
          setTeacherTab={setTeacherTab}
          serverOnline={serverOnline}
          clock={clock}
          handleLogout={handleLogout}
          addLog={addLog}
          refreshVault={refreshVault}
          controllerSubject={controllerSubject}
          setControllerSubject={setControllerSubject}
          controllerDept={controllerDept}
          vaultStats={vaultStats}
          selectedMarks={selectedMarks}
        />
      </Suspense>
      </>
    );
  }

  return (
    <>
      {sessionUtilityBar}
      {changePwdModalOverlay}
      <Suspense fallback={<PortalFallback />}>
        <CoePortal
        currentUser={currentUser}
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        serverOnline={serverOnline}
        cloudSync={cloudSync}
        clock={clock}
        handleLogout={handleLogout}
        addLog={addLog}
        logs={logs}
        setLogs={setLogs}
        vaultStats={vaultStats}
        refreshVault={refreshVault}
        controllerDept={controllerDept}
        setControllerDept={setControllerDept}
        controllerYear={controllerYear}
        setControllerYear={setControllerYear}
        controllerSem={controllerSem}
        setControllerSem={setControllerSem}
        controllerSubject={controllerSubject}
        setControllerSubject={setControllerSubject}
        selectedMarks={selectedMarks}
        setSelectedMarks={setSelectedMarks}
        selectedDifficulty={selectedDifficulty}
        setSelectedDifficulty={setSelectedDifficulty}
        selectedCo={selectedCo}
        setSelectedCo={setSelectedCo}
        durationStr={durationStr}
        setDurationStr={setDurationStr}
        autoDurationEnabled={autoDurationEnabled}
        setAutoDurationEnabled={setAutoDurationEnabled}
        coeActivePattern={coeActivePattern}
        setCoeActivePattern={setCoeActivePattern}
        patternSyncTick={patternSyncTick}
        setPatternSyncTick={setPatternSyncTick}
        coeAdminPassword={coeAdminPassword}
        setCoeAdminPassword={setCoeAdminPassword}
        coeAssignedOperator={coeAssignedOperator}
        setCoeAssignedOperator={setCoeAssignedOperator}
        entropy={entropy}
        setEntropy={setEntropy}
      />
    </Suspense>
    </>
  );
}
