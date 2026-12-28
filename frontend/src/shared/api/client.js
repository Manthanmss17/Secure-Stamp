// Central API layer — all calls go through here
// In development: http://localhost:8000
// In production: requires explicit VITE_API_URL (fail-closed, no localhost fallback)

import { TARGET_PLATFORM } from '../platform';
import { assertValidPdfBlob } from '../security/sanitize';
import { mapHttpError } from './errorMapper';

let _authLifecycle = {
  onSessionExpired: null,
  onMustChangePassword: null,
};

let _sessionTransitionDepth = 0;

export const setSessionTransitioning = (active) => {
  _sessionTransitionDepth = Math.max(0, _sessionTransitionDepth + (active ? 1 : -1));
};

export const setAuthLifecycleHandlers = (handlers = {}) => {
  _authLifecycle = {
    onSessionExpired: typeof handlers.onSessionExpired === 'function' ? handlers.onSessionExpired : null,
    onMustChangePassword: typeof handlers.onMustChangePassword === 'function' ? handlers.onMustChangePassword : null,
  };
};

async function _throwMappedHttpError(res, fallbackText = 'Request failed', opts = {}) {
  const errBody = await res.json().catch(() => ({ detail: res.statusText || fallbackText }));
  const mapped = mapHttpError(res.status, errBody, {
    retryAfterHeader: res.headers?.get?.('Retry-After'),
    fallbackText,
  });
  if (!opts.skipLifecycle) {
    if (mapped.status === 401 && _sessionTransitionDepth === 0 && _authLifecycle.onSessionExpired) {
      _authLifecycle.onSessionExpired(mapped);
    } else if (mapped.code === 'MUST_CHANGE_PASSWORD' && _authLifecycle.onMustChangePassword) {
      _authLifecycle.onMustChangePassword(mapped);
    }
  }
  throw mapped;
}

const _resolveApiBase = () => {
  const configured = (import.meta.env.VITE_API_URL || '').trim();
  if (configured) return configured.replace(/\/+$/, '');
  if (import.meta.env.PROD) {
    throw new Error('CONFIGURATION ERROR: VITE_API_URL is required in production builds.');
  }
  return 'http://localhost:8000';
};

const BASE = _resolveApiBase();
const _resolveStationApiBase = () => {
  const configured = (import.meta.env.VITE_STATION_AGENT_URL || '').trim();
  if (configured) return configured.replace(/\/+$/, '');
  return BASE;
};

const STATION_BASE = _resolveStationApiBase();

const OPERATOR_TOKEN_KEY = 'securestamp_operator_token';
const INSTITUTE_TOKEN_KEY = 'securestamp_institute_token';
const TEACHER_TOKEN_KEY = 'securestamp_teacher_token';
const COE_TOKEN_KEY = 'securestamp_coe_token';

// R-02: Never store Bearer tokens in localStorage; keep volatile in-memory fallback + HttpOnly cookies
let _coeTokenMem = '';
let _opTokenMem = '';
let _teacherTokenMem = '';
let _iaTokenMem = '';

// Scrub any leftover localStorage tokens from prior versions
try {
  localStorage.removeItem(OPERATOR_TOKEN_KEY);
  localStorage.removeItem(INSTITUTE_TOKEN_KEY);
  localStorage.removeItem(TEACHER_TOKEN_KEY);
  localStorage.removeItem(COE_TOKEN_KEY);
} catch {
  // ignore storage unavailability
}

const _readCookie = (name) => {
  if (typeof document === 'undefined' || !document.cookie) return '';
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return '';
};

const fetch = (url, init = {}) => {
  const method = String(init.method || 'GET').toUpperCase();
  const headers = { ...(init.headers || {}), 'X-Client-Target': TARGET_PLATFORM };
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const csrf = _readCookie('ss_csrf_token');
    if (csrf && !headers['X-CSRF-Token']) {
      headers['X-CSRF-Token'] = csrf;
    }
  }
  return globalThis.fetch(url, {
    ...init,
    credentials: 'include',
    headers,
  });
};

export const getCoeToken = () => _coeTokenMem;

export const setCoeToken = (token) => {
  _coeTokenMem = token ? String(token) : '';
  try {
    localStorage.removeItem(COE_TOKEN_KEY);
  } catch {
    // ignore
  }
};

const coeAuthHeaders = (_unused = '', extra = {}) => {
  const headers = { ...extra };
  const coeTok = getCoeToken();
  if (coeTok) {
    headers['Authorization'] = `Bearer ${coeTok}`;
  }
  return headers;
};

export const getOperatorToken = () => _opTokenMem;

export const setOperatorToken = (token) => {
  _opTokenMem = token ? String(token) : '';
  try {
    localStorage.removeItem(OPERATOR_TOKEN_KEY);
  } catch {
    // ignore
  }
};

export const getTeacherToken = () => _teacherTokenMem;

export const setTeacherToken = (token) => {
  _teacherTokenMem = token ? String(token) : '';
  try {
    localStorage.removeItem(TEACHER_TOKEN_KEY);
  } catch {
    // ignore
  }
};

export const getInstituteAdminToken = () => _iaTokenMem;

export const setInstituteAdminToken = (token) => {
  _iaTokenMem = token ? String(token) : '';
  try {
    localStorage.removeItem(INSTITUTE_TOKEN_KEY);
  } catch {
    // ignore
  }
};

const instReq = async (method, path, body = null, optsArg = {}) => {
  const headers = { 'Content-Type': 'application/json' };
  const tok = getInstituteAdminToken();
  if (tok) headers['Authorization'] = `Bearer ${tok}`;
  const opts = { method, headers };
  if (body !== null && body !== undefined) opts.body = JSON.stringify(body);
  const res = await fetch(`${BASE}${path}`, opts).catch((netErr) => {
    throw mapHttpError(0, { detail: netErr?.message || 'Network unreachable' });
  });
  if (!res.ok) {
    await _throwMappedHttpError(res, 'Request failed', optsArg);
  }
  return res.json();
};

const req = async (method, path, body = null, extraHeaders = {}, optsArg = {}) => {
  const headers = { 'Content-Type': 'application/json', ...extraHeaders };
  const roleToken = getCoeToken() || getOperatorToken() || getTeacherToken() || getInstituteAdminToken();
  if (roleToken && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${roleToken}`;
  }
  const opts = {
    method,
    headers,
  };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(`${BASE}${path}`, opts).catch((netErr) => {
    throw mapHttpError(0, { detail: netErr?.message || 'Network unreachable' });
  });
  if (!res.ok) {
    await _throwMappedHttpError(res, 'Request failed', optsArg);
  }
  return res.json();
};

const _getOperatorStationHeaders = __ENABLE_DESKTOP_OPERATOR__
  ? async (tok) => {
      try {
        const infoRes = await fetch(`${STATION_BASE}/api/v1/operator/station/local-info`, {
          headers: { ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
        });
        if (!infoRes.ok) return {};
        const info = await infoRes.json();
        if (!info?.station_configured || !info?.unlocked || !info?.station_id) {
          return {};
        }
        const chRes = await fetch(`${BASE}/api/v1/operator/station-challenge`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
          },
          body: JSON.stringify({ station_id: info.station_id }),
        });
        if (!chRes.ok) return {};
        const chData = await chRes.json();
        if (!chData?.nonce) return {};
        const signRes = await fetch(`${STATION_BASE}/api/v1/operator/station/sign-assertion`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
          },
          body: JSON.stringify({ station_id: info.station_id, nonce: chData.nonce }),
        });
        if (!signRes.ok) return {};
        const signData = await signRes.json();
        if (signData?.assertion_header) {
          return { 'X-Station-Assertion': signData.assertion_header };
        }
      } catch {
        // Fallback cleanly when station agent is offline or unlocked state unavailable
      }
      return {};
    }
  : async () => ({});

export const api = {
  health:        ()      => req('GET',  '/api/v1/health'),
  getCloudHealth: ()     => req('GET',  '/api/v1/health'),
  getEntropy:    ()      => req('GET',  '/api/v1/entropy'),
  getVaultStats: ()      => req('GET',  '/api/v1/vault-stats'),
  getSupabaseQuestions: (topic = null) =>
    req('GET', `/api/v1/supabase-vault/questions${topic ? `?topic=${encodeURIComponent(topic)}` : ''}`),
  getSecurityLogs: (limit = 50) => req('GET', `/api/v1/security-logs?limit=${limit}`),
  ingest:        ()      => Promise.reject(new Error('Legacy RSA /api/v1/ingest has been retired.')),
  fetchPaper:    (data)  => req('POST', '/api/v1/fetch-paper',         data),
  uploadPaper:   async (file, pin = '') => {
    const formData = new FormData();
    formData.append('file', file);
    if (pin) formData.append('pin', pin);
    const tok = getCoeToken() || getTeacherToken();
    const res = await fetch(`${BASE}/api/v1/upload-paper`, {
      method: 'POST',
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'File upload failed');
    }
    return res.json();
  },
  ingestText:    (content, subject = 'Computer Science', pin = '') =>
    req('POST', '/api/v1/ingest-text', { content, subject, pin }),
  spellcheck:       (text) => req('POST', '/api/v1/spellcheck', { text }),
  previewQuestions: (content, subject = 'Computer Science', custom_cos = null, paper_mode = 'theory') =>
    req('POST', '/api/v1/preview-questions', { content, subject, custom_cos, paper_mode }),
  previewUpload: async (files, subject = null, custom_cos = null, paper_mode = 'theory', timeoutMs = 120000) => {
    const formData = new FormData();
    const fileList = Array.isArray(files) ? files : [files];
    fileList.forEach(f => formData.append('files', f));
    if (subject) formData.append('subject', subject);
    if (custom_cos) formData.append('custom_cos', JSON.stringify(custom_cos));
    if (paper_mode) formData.append('paper_mode', paper_mode);
    const tok = getCoeToken() || getTeacherToken() || getOperatorToken();
    const controller = new AbortController();
    const timerId = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(`${BASE}/api/v1/preview-upload`, {
        method: 'POST',
        headers: tok ? { Authorization: `Bearer ${tok}` } : {},
        body: formData,
        signal: controller.signal,
      });
    } catch (err) {
      if (err?.name === 'AbortError') {
        throw new Error(`Document extraction timed out after ${Math.round(timeoutMs / 1000)}s. Try fewer pages or clearer images.`);
      }
      throw err;
    } finally {
      clearTimeout(timerId);
    }
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      const msg = typeof err.detail === 'string'
        ? err.detail
        : (err.detail?.message || (err.detail ? JSON.stringify(err.detail) : 'Preview upload failed'));
      throw new Error(msg || 'Preview upload failed');
    }
    return res.json();
  },
  confirmVault: (questions, subject = 'Computer Science', pin = '', verified = true, author_id = '', author_name = 'Faculty', department = '', class_year = 'BE', semester = 'Semester VII') =>
    req('POST', '/api/v1/confirm-vault', { questions, subject, pin, verified, author_id, author_name, department, class_year, semester }),
  scanDuplicates: (questions, threshold = 85.0) =>
    req('POST', '/api/v1/dedup/scan', { questions, threshold }),
  removeDuplicates: (questions, indicesToRemove = null, threshold = 85.0) =>
    req('POST', '/api/v1/dedup/remove', { questions, indices_to_remove: indicesToRemove, threshold }),
  getMySubmissions: (teacher_id) =>
    req('GET', `/api/v1/teacher/my-submissions?teacher_id=${encodeURIComponent(teacher_id)}`),
  getAllSubmissions: () =>
    req('GET', '/api/v1/controller/all-submissions'),
  saveBlueprint: (subject, blueprint) =>
    req('POST', '/api/v1/save-blueprint', { subject, blueprint }),
  getBlueprint: (subject = 'Computer Science') =>
    req('GET', `/api/v1/get-blueprint?subject=${encodeURIComponent(subject)}`),
  getBlueprintPresets: () =>
    req('GET', '/api/v1/patterns'),
  getPatterns: () =>
    req('GET', '/api/v1/patterns'),
  saveBlueprintPreset: async (subject, blueprint, adminPassword = '') => {
    const res = await fetch(`${BASE}/api/v1/patterns`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ subject, blueprint }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to save custom preset');
    }
    return res.json();
  },
  deleteBlueprintPreset: async (patternId, adminPassword = '') => {
    const res = await fetch(`${BASE}/api/v1/blueprints/presets/${encodeURIComponent(patternId)}`, {
      method: 'DELETE',
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to delete custom preset');
    }
    return res.json();
  },
  getVaultTopics: async (adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/vault-topics`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to fetch vault topics');
    }
    return res.json();
  },
  getProvisionTopics: async (adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/vault-topics`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to fetch vault topics');
    }
    return res.json();
  },
  provisionPrintJob: async (adminPassword = '', printJob = null, extra = {}) => {
    const res = await fetch(`${BASE}/admin/print-jobs`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        print_job: printJob,
        ...extra,
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Print job creation failed');
    }
    return res.json();
  },
  listOperators: async (adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/operators`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to list print operators');
    }
    return res.json();
  },
  createOperator: async ({ username, full_name = '', password }, adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/operators`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ username, full_name, password })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to create print operator');
    }
    return res.json();
  },
  deactivateOperator: async (username, adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/operators/${encodeURIComponent(username)}`, {
      method: 'DELETE',
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to deactivate print operator');
    }
    return res.json();
  },
  reactivateOperator: async (username, adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/operators/${encodeURIComponent(username)}/reactivate`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to reactivate print operator');
    }
    return res.json();
  },
  createPrintJob: async (payload, adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/print-jobs`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword, { 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to queue print job');
    }
    return res.json();
  },
  operatorLogin: async (username, password) => {
    const res = await fetch(`${BASE}/api/v1/operator/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Operator login failed');
    }
    const data = await res.json();
    if (data?.access_token) setOperatorToken(data.access_token);
    return data;
  },
  getOperatorJobs: async (token = null) => {
    const tok = token || getOperatorToken();
    const stHeaders = await _getOperatorStationHeaders(tok);
    const res = await fetch(`${BASE}/api/v1/operator/jobs`, {
      headers: {
        ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}),
        ...stHeaders,
      }
    });
    if (!res.ok) {
      await _throwMappedHttpError(res, 'Failed to load operator print jobs');
    }
    return res.json();
  },
  getOperatorPrinters: __ENABLE_DESKTOP_OPERATOR__
    ? async (token = null) => {
        const tok = token || getOperatorToken();
        const stHeaders = await _getOperatorStationHeaders(tok);
        const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = ctrl ? setTimeout(() => ctrl.abort(), 90000) : null;
        try {
          const res = await fetch(`${STATION_BASE}/api/v1/operator/printers`, {
            headers: {
              ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}),
              ...stHeaders,
            },
            ...(ctrl ? { signal: ctrl.signal } : {}),
          });
          if (!res.ok) {
            await _throwMappedHttpError(res, 'Failed to load available Windows printers');
          }
          return res.json();
        } finally {
          if (timer) clearTimeout(timer);
        }
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  getStationLocalInfo: __ENABLE_DESKTOP_OPERATOR__
    ? async (token = null) => {
        const tok = token || getOperatorToken();
        const res = await fetch(`${STATION_BASE}/api/v1/operator/station/local-info`, {
          headers: { ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
        });
        if (!res.ok) await _throwMappedHttpError(res, 'Failed reading local station status');
        return res.json();
      }
    : async () => {
        throw new Error('Station key setup is excluded from web builds.');
      },
  setupLocalStation: __ENABLE_DESKTOP_OPERATOR__
    ? async ({ station_id, operator_username, passphrase, force = false }, token = null) => {
        const tok = token || getOperatorToken();
        const res = await fetch(`${STATION_BASE}/api/v1/operator/station/setup`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
          },
          body: JSON.stringify({
            station_id,
            ...(operator_username ? { operator_username } : {}),
            passphrase,
            force: Boolean(force),
          }),
        });
        if (!res.ok) await _throwMappedHttpError(res, 'Station key generation failed');
        return res.json();
      }
    : async () => {
        throw new Error('Station key setup is excluded from web builds.');
      },
  unlockStationSession: __ENABLE_DESKTOP_OPERATOR__
    ? async ({ passphrase, station_id = null }, token = null) => {
        const tok = token || getOperatorToken();
        const res = await fetch(`${STATION_BASE}/api/v1/operator/station/unlock`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
          },
          body: JSON.stringify({ passphrase, ...(station_id ? { station_id } : {}) }),
        });
        if (!res.ok) await _throwMappedHttpError(res, 'Station unlock failed');
        return res.json();
      }
    : async () => {
        throw new Error('Station key setup is excluded from web builds.');
      },
  lockStationSession: __ENABLE_DESKTOP_OPERATOR__
    ? async (token = null) => {
        const tok = token || getOperatorToken();
        const res = await fetch(`${STATION_BASE}/api/v1/operator/station/lock`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
          },
          body: JSON.stringify({}),
        });
        if (!res.ok) await _throwMappedHttpError(res, 'Station lock failed');
        return res.json();
      }
    : async () => {
        throw new Error('Station key setup is excluded from web builds.');
      },
  executeOperatorPrint: __ENABLE_DESKTOP_OPERATOR__
    ? async (
        jobId,
        password,
        printerName = null,
        token = null,
        enableTextWatermark = false,
        previewOnly = false,
        readinessAttestation = null,
        printSettings = null,
        asyncStream = false,
      ) => {
        const tok = token || getOperatorToken();
        const stHeaders = await _getOperatorStationHeaders(tok);
        const res = await fetch(`${STATION_BASE}/api/v1/operator/jobs/${encodeURIComponent(jobId)}/print`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}),
            ...stHeaders,
          },
          body: JSON.stringify({
            password,
            printer_name: printerName || null,
            enable_text_watermark: Boolean(enableTextWatermark),
            preview_only: Boolean(previewOnly),
            readiness_attestation: readinessAttestation || null,
            print_settings: printSettings || null,
            async_stream: Boolean(asyncStream),
          })
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: res.statusText }));
          throw new Error(err.detail || 'Silent print execution failed');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  getOperatorReadiness: __ENABLE_DESKTOP_OPERATOR__
    ? async (
        printerName = null,
        requiredSheets = 1,
        expectedPaperSize = 'A4',
        autoCleanRam = false,
        token = null,
      ) => {
        const tok = token || getOperatorToken();
        const stHeaders = await _getOperatorStationHeaders(tok);
        const params = new URLSearchParams();
        if (printerName) params.set('printer_name', printerName);
        params.set('required_sheets', String(Math.max(1, Number(requiredSheets) || 1)));
        params.set('expected_paper_size', String(expectedPaperSize || 'A4'));
        params.set('auto_clean_ram', autoCleanRam ? 'true' : 'false');

        // Forward Ed25519-signed cloud server time payload for anti-rollback clock verification
        try {
          const nonceArr = new Uint8Array(12);
          if (globalThis.crypto?.getRandomValues) {
            globalThis.crypto.getRandomValues(nonceArr);
          }
          const clockNonce = Array.from(nonceArr).map(b => b.toString(16).padStart(2, '0')).join('') || `n-${Date.now()}`;
          const tRes = await fetch(`${BASE}/api/v1/health/time?nonce=${encodeURIComponent(clockNonce)}`, {
            headers: { ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
          });
          if (tRes.ok) {
            const tPayload = await tRes.json();
            params.set('server_time_payload_json', JSON.stringify(tPayload));
            params.set('clock_expected_nonce', clockNonce);
          }
        } catch {
          // Proceed to station_agent, which reports fail-closed clock status if required
        }

        const res = await fetch(`${STATION_BASE}/api/v1/operator/readiness?${params.toString()}`, {
          headers: {
            ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}),
            ...stHeaders,
          }
        });
        if (!res.ok) {
          await _throwMappedHttpError(res, 'Failed checking workstation & printer readiness');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  getOperatorJobProgress: async (jobId, token = null) => {
    const tok = token || getOperatorToken();
    const res = await fetch(`${BASE}/api/v1/operator/jobs/${encodeURIComponent(jobId)}/progress`, {
      headers: { ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}) }
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed reading live print progress');
    }
    return res.json();
  },
  abortOperatorPrintJob: __ENABLE_DESKTOP_OPERATOR__
    ? async (jobId, token = null) => {
        const tok = token || getOperatorToken();
        const stHeaders = await _getOperatorStationHeaders(tok);
        const res = await fetch(`${STATION_BASE}/api/v1/operator/jobs/${encodeURIComponent(jobId)}/abort`, {
          method: 'POST',
          headers: {
            ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}),
            ...stHeaders,
          }
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: res.statusText }));
          throw new Error(err.detail || 'Failed aborting print job');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  resumeOperatorPrintJob: __ENABLE_DESKTOP_OPERATOR__
    ? async (jobId, payload, token = null) => {
        const tok = token || getOperatorToken();
        const stHeaders = await _getOperatorStationHeaders(tok);
        const res = await fetch(`${STATION_BASE}/api/v1/operator/jobs/${encodeURIComponent(jobId)}/resume`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}),
            ...stHeaders,
          },
          body: JSON.stringify(payload || {})
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: res.statusText }));
          throw new Error(err.detail || 'Failed resuming interrupted print batch');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  reprintJammedCopy: __ENABLE_DESKTOP_OPERATOR__
    ? async (jobId, payload, token = null) => {
        const tok = token || getOperatorToken();
        const res = await fetch(`${STATION_BASE}/api/v1/operator/jobs/${encodeURIComponent(jobId)}/reprint-jammed`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { 'Authorization': `Bearer ${tok}` } : {})
          },
          body: JSON.stringify(payload || {})
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: res.statusText }));
          throw new Error(err.detail || 'Failed reprinting jammed copy');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  flushPrinterDram: __ENABLE_DESKTOP_OPERATOR__
    ? async (printerName = null, token = null) => {
        const tok = token || getOperatorToken();
        const res = await fetch(`${STATION_BASE}/api/v1/operator/printers/flush-dram`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { 'Authorization': `Bearer ${tok}` } : {})
          },
          body: JSON.stringify({ printer_name: printerName || null })
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: res.statusText }));
          throw new Error(err.detail || 'Failed flushing printer DRAM');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  freeOperatorRam: __ENABLE_DESKTOP_OPERATOR__
    ? async (token = null) => {
        const tok = token || getOperatorToken();
        const res = await fetch(`${STATION_BASE}/api/v1/operator/free-ram`, {
          method: 'POST',
          headers: {
            ...(tok ? { 'Authorization': `Bearer ${tok}` } : {})
          }
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: res.statusText }));
          throw new Error(err.detail || 'Failed stopping background applications');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  logOperatorSecurityViolation: async (violationType, jobId = '', detail = '', token = null) => {
    const tok = token || getOperatorToken();
    const res = await fetch(`${BASE}/api/v1/operator/security-violation`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(tok ? { 'Authorization': `Bearer ${tok}` } : {})
      },
      body: JSON.stringify({
        violation_type: violationType,
        job_id: jobId || '',
        detail: detail || '',
      })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed logging workspace security violation');
    }
    return res.json();
  },
  preflightOperatorJob: __ENABLE_DESKTOP_OPERATOR__
    ? async (jobId, password, token = null) => {
        const auth = token || getOperatorToken();
        const stHeaders = await _getOperatorStationHeaders(auth);
        const res = await fetch(`${STATION_BASE}/api/v1/operator/jobs/${encodeURIComponent(jobId)}/preflight`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(auth ? { Authorization: `Bearer ${auth}` } : {}),
            ...stHeaders,
          },
          body: JSON.stringify({ password })
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: res.statusText }));
          throw new Error(err.detail || 'Page estimation preflight failed');
        }
        return res.json();
      }
    : async () => {
        throw new Error('Station hardware APIs are excluded from web builds.');
      },
  listAllPrintJobs: async (adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/print-jobs`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to fetch queued print jobs');
    }
    return res.json();
  },
  unassignPrintJob: async (jobId, adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/print-jobs/${encodeURIComponent(jobId)}/unassign`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to unassign print job');
    }
    return res.json();
  },
  assignPrintJob: async (jobId, assignedOperator, adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/print-jobs/${encodeURIComponent(jobId)}/assign`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ assigned_operator: assignedOperator })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to assign print job');
    }
    return res.json();
  },
  syncCloud: async (adminPassword = '') => {
    const res = await fetch(`${BASE}/admin/sync-cloud`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Cloud sync failed');
    }
    return res.json();
  },
  getTestPaperPreviewStatus: async (adminPassword = '') => {
    const res = await fetch(`${BASE}/api/v1/papers/preview-status`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to check testing paper preview status');
    }
    return res.json();
  },
  fetchOperatorTestPaperPdfBlob: async (jobId, token = null, oneTime = true) => {
    const tok = token || getOperatorToken();
    const res = await fetch(
      `${BASE}/api/v1/papers/${encodeURIComponent(jobId)}/pdf?one_time=${oneTime ? '1' : '0'}`,
      {
        headers: {
          'Authorization': `Bearer ${tok}`
        }
      }
    );
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to fetch testing paper preview PDF');
    }
    const blob = await res.blob();
    return assertValidPdfBlob(blob);
  },
  fetchTestPaperPdfBlob: async (jobId, adminPassword = '', oneTime = true) => {
    const res = await fetch(
      `${BASE}/api/v1/papers/${encodeURIComponent(jobId)}/pdf?one_time=${oneTime ? '1' : '0'}`,
      {
        headers: coeAuthHeaders(adminPassword),
      }
    );
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to fetch testing paper PDF');
    }
    const blob = await res.blob();
    return assertValidPdfBlob(blob);
  },
  listFingerprints: async (adminPassword = '') => {
    const res = await fetch(`${BASE}/api/fingerprints`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to list registered batch fingerprints');
    }
    return res.json();
  },
  getFingerprint: async (fingerprintId, adminPassword = '') => {
    const res = await fetch(`${BASE}/api/fingerprints/${encodeURIComponent(fingerprintId)}`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to fetch fingerprint record');
    }
    return res.json();
  },
  traceForensicDocument: async (file, { enableExperimentalText = false, investigatorId = 'COE-CHIEF', persist = true } = {}, adminPassword = '') => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('enable_experimental_text', enableExperimentalText ? 'true' : 'false');
    formData.append('investigator_id', investigatorId || 'COE-CHIEF');
    formData.append('persist', persist ? 'true' : 'false');
    const res = await fetch(`${BASE}/api/forensics/trace`, {
      method: 'POST',
      headers: coeAuthHeaders(adminPassword),
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Forensic trace analysis failed');
    }
    return res.json();
  },
  deleteForensicInvestigation: async (investigationId, adminPassword = '') => {
    const res = await fetch(`${BASE}/api/forensics/${encodeURIComponent(investigationId)}`, {
      method: 'DELETE',
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to delete forensic investigation');
    }
    return res.json();
  },
  clearForensicHistory: async (verificationStatus = '', coePassword = '') => {
    const cleanPass = String(coePassword || '').trim();
    if (!cleanPass) {
      throw new Error('COE password re-entry is required to purge forensic investigation history.');
    }
    const chRes = await fetch(`${BASE}/api/v1/forensics/purge-challenge`, {
      method: 'POST',
      headers: coeAuthHeaders('', { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        password: cleanPass,
        verification_status: String(verificationStatus || '').trim(),
      }),
    });
    if (!chRes.ok) {
      const err = await chRes.json().catch(() => ({ detail: chRes.statusText }));
      throw new Error(err.detail || 'COE password verification failed for forensic purge');
    }
    const chData = await chRes.json();
    const qs = verificationStatus ? `?verification_status=${encodeURIComponent(verificationStatus)}` : '';
    const res = await fetch(`${BASE}/api/v1/forensics${qs}`, {
      method: 'DELETE',
      headers: coeAuthHeaders('', { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        password: cleanPass,
        confirmation_token: chData.confirmation_token,
        verification_status: String(verificationStatus || '').trim(),
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to clear forensic investigation history');
    }
    return res.json();
  },
  getForensicHistory: async (filters = {}, adminPassword = '') => {
    const params = new URLSearchParams();
    Object.entries(filters || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') {
        params.append(k, String(v).trim());
      }
    });
    const qs = params.toString();
    const res = await fetch(`${BASE}/api/forensics/history${qs ? `?${qs}` : ''}`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to load forensic investigation history');
    }
    return res.json();
  },
  getForensicInvestigation: async (investigationId, adminPassword = '') => {
    const res = await fetch(`${BASE}/api/forensics/${encodeURIComponent(investigationId)}`, {
      headers: coeAuthHeaders(adminPassword),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to load forensic investigation');
    }
    return res.json();
  },
  downloadForensicReport: async (investigationId, format = 'html', adminPassword = '') => {
    const res = await fetch(
      `${BASE}/api/forensics/${encodeURIComponent(investigationId)}/report?format=${encodeURIComponent(format)}`,
      {
        headers: coeAuthHeaders(adminPassword),
      }
    );
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to download forensic report');
    }
    return res.blob();
  },

  // ── INSTITUTE ADMIN GOVERNANCE, ACCESS CONTROL & WATCHTOWER APIS ──────────
  instituteAdminLogin: async (username, password) => {
    const res = await req('POST', '/api/v1/auth/institute-admin/login', {
      username,
      password,
      expected_role: 'INSTITUTE_ADMIN',
    });
    if (res?.access_token) setInstituteAdminToken(res.access_token);
    return res;
  },
  getInstituteWatchtower: () => instReq('GET', '/api/v1/institute-admin/watchtower'),
  toggleEmergencyPrintFreeze: (enabled, password, reason) =>
    instReq('POST', '/api/v1/institute-admin/emergency-freeze', { enabled, password, reason }),
  listInstituteUsers: () => instReq('GET', '/api/v1/institute-admin/users'),
  getAccountsReport: () => instReq('GET', '/api/v1/institute-admin/accounts-report'),
  provisionInstituteUser: (payload) => instReq('POST', '/api/v1/institute-admin/users', payload),
  updateInstituteUser: (username, payload) =>
    instReq('PATCH', `/api/v1/institute-admin/users/${encodeURIComponent(username)}`, payload),
  resetInstituteUserPassword: (username, new_password) =>
    instReq('POST', `/api/v1/institute-admin/users/${encodeURIComponent(username)}/reset-password`, { new_password }),
  deletePilotUser: (username) =>
    instReq('DELETE', `/api/v1/institute-admin/users/${encodeURIComponent(username)}`),
  forceLogoutInstituteUser: (username) =>
    instReq('POST', `/api/v1/institute-admin/users/${encodeURIComponent(username)}/force-logout`, {}),
  instituteReactivateOperator: (username, reason) =>
    instReq('POST', `/api/v1/institute-admin/operators/${encodeURIComponent(username)}/reactivate`, { reason }),
  listInstituteDepartments: () => instReq('GET', '/api/v1/institute-admin/departments'),
  upsertInstituteDepartment: (payload) => instReq('POST', '/api/v1/institute-admin/departments', payload),
  deleteInstituteDepartment: (deptCode) =>
    instReq('DELETE', `/api/v1/institute-admin/departments/${encodeURIComponent(deptCode)}`),
  listTeacherSubjectAssignments: (username = '') =>
    instReq('GET', `/api/v1/institute-admin/subject-assignments${username ? `?username=${encodeURIComponent(username)}` : ''}`),
  createTeacherSubjectAssignment: (payload) =>
    instReq('POST', '/api/v1/institute-admin/subject-assignments', payload),
  deleteTeacherSubjectAssignment: (id) =>
    instReq('DELETE', `/api/v1/institute-admin/subject-assignments/${encodeURIComponent(id)}`),
  listCatalogSubjects: (deptCodes = [], semesters = []) => {
    const params = new URLSearchParams();
    if (Array.isArray(deptCodes) && deptCodes.length > 0) {
      params.set('dept_codes', deptCodes.join(','));
    } else if (typeof deptCodes === 'string' && deptCodes.trim()) {
      params.set('dept_codes', deptCodes.trim());
    }
    if (Array.isArray(semesters) && semesters.length > 0) {
      params.set('semesters', semesters.join(','));
    } else if (typeof semesters === 'string' && semesters.trim()) {
      params.set('semesters', semesters.trim());
    }
    const qs = params.toString();
    return instReq('GET', `/api/v1/institute-admin/catalog-subjects${qs ? `?${qs}` : ''}`);
  },
  createCatalogSubject: (payload) =>
    instReq('POST', '/api/v1/institute-admin/catalog-subjects', payload),
  deleteCatalogSubject: (subjectId) =>
    instReq('DELETE', `/api/v1/institute-admin/catalog-subjects/${encodeURIComponent(subjectId)}`),
  coeLogin: async (username, password) => {
    const res = await req('POST', '/api/v1/auth/login', {
      username,
      password,
      expected_role: 'COE',
    });
    if (res?.access_token) {
      setOperatorToken('');
      setTeacherToken('');
      setInstituteAdminToken('');
      setCoeToken(res.access_token);
    }
    return res;
  },
  getMe: () => req('GET', '/api/v1/auth/me', null, {}, { skipLifecycle: true }),
  changePassword: (current_password, new_password) =>
    req('POST', '/api/v1/auth/change-password', { current_password, new_password }, {}, { skipLifecycle: true }),
  teacherLogin: async (username, password) => {
    const res = await req('POST', '/api/v1/auth/login', {
      username,
      password,
      expected_role: 'TEACHER',
    });
    if (res?.access_token) {
      setOperatorToken('');
      setTeacherToken(res.access_token);
    }
    return res;
  },
  bulkSaveTeacherSubjectAssignments: (payload) =>
    instReq('POST', '/api/v1/institute-admin/subject-assignments/bulk', payload),
  getTeacherMySubjects: () =>
    req('GET', '/api/v1/teacher/my-subjects'),
  getTeacherStationReadiness: () =>
    req('GET', '/api/v1/teacher/station-readiness'),
  getStationEnvelopeCoverage: (topics = null) => {
    const qs = Array.isArray(topics) && topics.length > 0
      ? `?topics=${encodeURIComponent(topics.join(','))}`
      : (typeof topics === 'string' && topics.trim() ? `?topics=${encodeURIComponent(topics.trim())}` : '');
    return req('GET', `/api/v1/stations/coverage${qs}`);
  },
  getInstituteAuditLogs: (filters = {}) => {
    const params = new URLSearchParams();
    Object.entries(filters || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') params.append(k, String(v).trim());
    });
    const qs = params.toString();
    return instReq('GET', `/api/v1/institute-admin/audit-logs${qs ? `?${qs}` : ''}`);
  },
  verifyInstituteAuditChain: () => instReq('GET', '/api/v1/institute-admin/audit-logs/verify'),
  exportInstituteAuditCsvBlob: async (filters = {}) => {
    const params = new URLSearchParams();
    Object.entries(filters || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') params.append(k, String(v).trim());
    });
    const qs = params.toString();
    const tok = getInstituteAdminToken();
    const res = await fetch(`${BASE}/api/v1/institute-admin/audit-logs/export${qs ? `?${qs}` : ''}`, {
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'CSV export failed');
    }
    return res.blob();
  },
  getInstituteStationsForensics: () => instReq('GET', '/api/v1/institute-admin/stations-forensics'),
  getSetupChecklist: () => req('GET', '/api/v1/setup-checklist'),
  listStations: (activeOnly = false) =>
    req('GET', `/api/v1/stations?active_only=${activeOnly ? 'true' : 'false'}`),
  proposeStation: (payload) =>
    req('POST', '/api/v1/stations/enroll', payload),
  approveStation: (stationId, { fingerprint_sha256, password }) =>
    req('POST', `/api/v1/stations/${encodeURIComponent(stationId)}/approve`, { fingerprint_sha256, password }),
  rejectStation: (stationId, { reason, password }) =>
    req('POST', `/api/v1/stations/${encodeURIComponent(stationId)}/reject`, { reason, password }),
  revokeStation: (stationId, { reason = '', password }) =>
    req('POST', `/api/v1/stations/${encodeURIComponent(stationId)}/revoke`, { reason, password }),
  logout: async () => {
    try {
      if (__ENABLE_DESKTOP_OPERATOR__ && getOperatorToken()) {
        await fetch(`${STATION_BASE}/api/v1/operator/station/lock`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${getOperatorToken()}`,
          },
          body: JSON.stringify({}),
        }).catch(() => {});
      }
      await req('POST', '/api/v1/auth/logout', {});
    } finally {
      setCoeToken('');
      setOperatorToken('');
      setTeacherToken('');
      setInstituteAdminToken('');
    }
  },
};
