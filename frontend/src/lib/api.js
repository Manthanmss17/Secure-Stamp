// Central API layer — all calls go through here
// In development: http://localhost:8000
// In production (Vercel): uses VITE_API_URL env variable pointing to Render deployment

const BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000';

const req = async (method, path, body = null) => {
  const opts = {
    method,
    headers: { 'Content-Type': 'application/json' },
  };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(`${BASE}${path}`, opts);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || 'Request failed');
  }
  return res.json();
};

export const api = {
  health:        ()      => req('GET',  '/'),
  getEntropy:    ()      => req('GET',  '/api/v1/entropy'),
  getVaultStats: ()      => req('GET',  '/api/v1/vault-stats'),
  ingest:        (pin)   => req('POST', '/api/v1/ingest',              { pin }),
  fetchPaper:    (data)  => req('POST', '/api/v1/fetch-paper',         data),
  edgePrint:     (data)  => req('POST', '/api/v1/simulate-edge-print', data),
  uploadPaper:   async (file, pin = '1234') => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('pin', pin);
    const res = await fetch(`${BASE}/api/v1/upload-paper`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'File upload failed');
    }
    return res.json();
  },
  ingestText:    (content, subject = 'Computer Science', pin = '1234') =>
    req('POST', '/api/v1/ingest-text', { content, subject, pin }),
  spellcheck:       (text) => req('POST', '/api/v1/spellcheck', { text }),
  previewQuestions: (content, subject = 'Computer Science', custom_cos = null) =>
    req('POST', '/api/v1/preview-questions', { content, subject, custom_cos }),
  previewUpload: async (files, subject = null, custom_cos = null) => {
    const formData = new FormData();
    const fileList = Array.isArray(files) ? files : [files];
    fileList.forEach(f => formData.append('files', f));
    if (subject) formData.append('subject', subject);
    if (custom_cos) formData.append('custom_cos', JSON.stringify(custom_cos));
    const res = await fetch(`${BASE}/api/v1/preview-upload`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Preview upload failed');
    }
    return res.json();
  },
  confirmVault: (questions, subject = 'Computer Science', pin = '1234', verified = true, author_id = 'TR-101', author_name = 'Faculty', department = '') =>
    req('POST', '/api/v1/confirm-vault', { questions, subject, pin, verified, author_id, author_name, department }),
  getMySubmissions: (teacher_id) =>
    req('GET', `/api/v1/teacher/my-submissions?teacher_id=${encodeURIComponent(teacher_id)}`),
  saveBlueprint: (subject, blueprint) =>
    req('POST', '/api/v1/save-blueprint', { subject, blueprint }),
  getBlueprint: (subject = 'Computer Science') =>
    req('GET', `/api/v1/get-blueprint?subject=${encodeURIComponent(subject)}`),
  listProvisionDrives: async (adminPassword = '1234') => {
    const res = await fetch(`${BASE}/admin/provision/drives`, {
      headers: { 'X-Admin-Password': adminPassword }
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Failed to list removable drives');
    }
    return res.json();
  },
  provisionPhysicalKey: async (drivePath, adminPassword = '1234', userId = 'COE-CHIEF') => {
    const res = await fetch(`${BASE}/admin/provision/provision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Admin-Password': adminPassword
      },
      body: JSON.stringify({ drive_path: drivePath, user_id: userId })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || 'Physical key provisioning failed');
    }
    return res.json();
  },
};
