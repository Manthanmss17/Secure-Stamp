/**
 * Structured HTTP error normalization and plain-language microcopy mapper (P2.1).
 * Never stores or echoes passwords, tokens, or private keys.
 */

export class ApiError extends Error {
  constructor({
    status = 0,
    code = 'UNKNOWN_ERROR',
    detail = '',
    userMessage = 'Request failed.',
    nextStep = '',
    retryAfterSeconds = 0,
  }) {
    super(detail || userMessage);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.userMessage = userMessage;
    this.nextStep = nextStep;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function extractRetryAfterSeconds(retryAfterHeader, payload = {}) {
  const fromHeader = Number.parseInt(String(retryAfterHeader || '').trim(), 10);
  if (Number.isFinite(fromHeader) && fromHeader > 0) return fromHeader;
  const fromBody = Number.parseInt(String(payload?.retry_after ?? '').trim(), 10);
  if (Number.isFinite(fromBody) && fromBody > 0) return fromBody;
  return 15;
}

function _stringifyDetail(detail) {
  if (typeof detail === 'string') return detail;
  if (detail && typeof detail === 'object') {
    if (typeof detail.message === 'string') return detail.message;
    try {
      return JSON.stringify(detail);
    } catch {
      return 'Request failed.';
    }
  }
  return '';
}

export function mapHttpError(status, payload = {}, opts = {}) {
  const rawDetail = _stringifyDetail(payload?.detail) || String(opts.fallbackText || '').trim();
  const low = rawDetail.toLowerCase();

  if (status === 0 || status === undefined || status === null) {
    return new ApiError({
      status: 0,
      code: 'NETWORK_ERROR',
      detail: rawDetail || 'Network error',
      userMessage: 'Cannot reach the SecureStamp server or Local Station Agent.',
      nextStep: 'Verify Cloud health (/api/v1/health/ready) or confirm Station Agent (127.0.0.1:8001) is running and retry.',
    });
  }

  if (status === 401) {
    const isSession = low.includes('expired') || low.includes('token') || low.includes('session') || low.includes('authenticated');
    return new ApiError({
      status: 401,
      code: 'UNAUTHORIZED',
      detail: rawDetail || 'Authentication required.',
      userMessage: isSession
        ? 'Your session has expired or was signed out.'
        : 'Authentication failed or confirmation password did not match.',
      nextStep: isSession ? 'Sign in again to start a fresh session.' : 'Check your username/password and retry.',
    });
  }

  if (status === 403) {
    if (low.includes('must_change_password') || low.includes('password change required') || low.includes('change your password')) {
      return new ApiError({
        status: 403,
        code: 'MUST_CHANGE_PASSWORD',
        detail: rawDetail,
        userMessage: 'Password update required before accessing governance or exam tools.',
        nextStep: 'Complete the forced first-login password change to unlock your workspace.',
      });
    }
    return new ApiError({
      status: 403,
      code: 'FORBIDDEN',
      detail: rawDetail || 'Forbidden.',
      userMessage: 'Action blocked: your account lacks permission (or violates Separation of Duties).',
      nextStep: 'Confirm you are signed in with the right role or that a different human approver completes this step.',
    });
  }

  if (status === 409) {
    if (low.includes('already logged in')) {
      return new ApiError({
        status: 409,
        code: 'CONCURRENT_SESSION',
        detail: rawDetail,
        userMessage: 'This account is already logged in on another device.',
        nextStep: 'Log out from the other device first, or ask the Institute Admin to click Force Logout.',
      });
    }
    return new ApiError({
      status: 409,
      code: 'CONFLICT',
      detail: rawDetail || 'Conflict.',
      userMessage: 'Conflict: this record already exists, is locked, or contains unresolved duplicates.',
      nextStep: 'Resolve duplicate flags, verify existing usernames/IDs, or inspect locked job state.',
    });
  }

  if (status === 410) {
    return new ApiError({
      status: 410,
      code: 'EXPIRED',
      detail: rawDetail || 'Resource expired.',
      userMessage: 'This pending proposal or token has expired.',
      nextStep: 'Ask the Station Operator and COE Proposer to submit a fresh station proposal.',
    });
  }

  if (status === 423) {
    return new ApiError({
      status: 423,
      code: 'LOCKED',
      detail: rawDetail || 'Locked.',
      userMessage: 'Printing or station access is currently locked (Emergency Freeze or Station Lock).',
      nextStep: 'Verify Emergency Freeze status in Institute Admin Watchtower or unlock the Print Station.',
    });
  }

  if (status === 429) {
    const waitSec = extractRetryAfterSeconds(opts.retryAfterHeader, payload);
    return new ApiError({
      status: 429,
      code: 'RATE_LIMITED',
      detail: rawDetail || `Rate limit reached. Retry in ${waitSec}s.`,
      userMessage: `Too many requests (proxy/API rate limit reached).`,
      nextStep: `Wait for the countdown (${waitSec}s) before submitting again.`,
      retryAfterSeconds: waitSec,
    });
  }

  if (status >= 500) {
    return new ApiError({
      status,
      code: 'SERVER_ERROR',
      detail: rawDetail || `Server error (${status}).`,
      userMessage: 'The server encountered an internal error. No exam data was exposed.',
      nextStep: 'Check service health (/api/v1/health/ready) or Station Agent logs and retry.',
    });
  }

  return new ApiError({
    status,
    code: 'CLIENT_ERROR',
    detail: rawDetail || `HTTP ${status}`,
    userMessage: rawDetail || `Request could not be completed (HTTP ${status}).`,
    nextStep: 'Review the form inputs and try again.',
  });
}

export function normalizeThrownError(err) {
  if (err instanceof ApiError) return err;
  const msg = String(err?.message || err || 'Network error');
  return new ApiError({
    status: Number(err?.status || 0),
    code: err?.code || 'NETWORK_ERROR',
    detail: msg,
    userMessage: msg,
    nextStep: err?.nextStep || 'Check server connectivity and try again.',
    retryAfterSeconds: Number(err?.retryAfterSeconds || 0),
  });
}
