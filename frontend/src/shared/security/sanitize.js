/**
 * Frontend media & PDF preview sanitizers (R-04, R-05).
 */

const SAFE_DATA_IMAGE_RE =
  /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=\s]+$/i;

export function sanitizeDataImageUrl(rawUrl, { allowRelativeStatic = false } = {}) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  if (SAFE_DATA_IMAGE_RE.test(trimmed)) {
    return trimmed;
  }
  if (allowRelativeStatic && trimmed === '/college_header_logo.png') {
    return trimmed;
  }
  return null;
}

export async function assertValidPdfBlob(blob) {
  if (!(blob instanceof Blob) || blob.size < 5) {
    throw new Error('Preview response is not a valid PDF document.');
  }
  const ctype = String(blob.type || '').toLowerCase();
  if (ctype && !ctype.includes('pdf') && ctype !== 'application/octet-stream') {
    throw new Error(`Unexpected preview MIME type: ${ctype}`);
  }
  const headBuf = await blob.slice(0, 5).arrayBuffer();
  const headStr = new TextDecoder('ascii').decode(headBuf);
  if (headStr !== '%PDF-') {
    throw new Error('Preview stream failed %PDF- magic-byte validation.');
  }
  return blob;
}
