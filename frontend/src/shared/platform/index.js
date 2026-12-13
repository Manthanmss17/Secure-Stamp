/**
 * Platform target adapter (Section 10):
 * Allows one React codebase to compile strictly as:
 *   - VITE_TARGET=web     (zero desktop/hardware sidecar capability)
 *   - VITE_TARGET=desktop (Tauri wrapper + 127.0.0.1 station_agent sidecar)
 */

export const TARGET_PLATFORM =
  import.meta.env.VITE_TARGET === 'desktop' ? 'desktop' : 'web';

export const IS_DESKTOP = TARGET_PLATFORM === 'desktop';
export const IS_WEB = !IS_DESKTOP;

export function getClientTargetHeaders() {
  return {
    'X-Client-Target': TARGET_PLATFORM,
  };
}

export function isPrintOperatorSupportedOnClient() {
  if (!IS_DESKTOP) return false;
  return true;
}

export async function invokeDesktopSidecar(path, { method = 'GET', body = null, port = null, sidecarToken = '' } = {}) {
  if (!IS_DESKTOP) {
    throw new Error('Desktop Station Agent sidecar is unavailable in web builds.');
  }
  const cleanPort = Number(port || 0);
  if (!cleanPort) {
    throw new Error('Desktop Station Agent sidecar port is not configured.');
  }
  const headers = {
    'Content-Type': 'application/json',
    'X-Sidecar-Token': String(sidecarToken || ''),
  };
  const opts = { method, headers };
  if (body !== null && body !== undefined) {
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(`http://127.0.0.1:${cleanPort}${path}`, opts);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || 'Station Agent sidecar error');
  }
  return res.json();
}
