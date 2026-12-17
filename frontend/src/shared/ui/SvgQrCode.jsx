import React, { useMemo } from 'react';
import { encodeQrMatrix } from './qrEncoder';

export default function SvgQrCode({ value = '', sizePx = 220, label = 'Station Public Bundle QR' }) {
  const qr = useMemo(() => {
    if (!value) return null;
    try {
      return encodeQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);

  if (!qr) {
    return (
      <div style={{ padding: 12, borderRadius: 8, background: '#F8FAFC', border: '1px solid #CBD5E1', fontSize: 12, color: '#64748B' }}>
        QR unavailable (use Copy JSON or Download .pub.json).
      </div>
    );
  }

  const quiet = 4;
  const total = qr.size + quiet * 2;
  const paths = [];
  for (let r = 0; r < qr.size; r += 1) {
    let runStart = -1;
    for (let c = 0; c <= qr.size; c += 1) {
      const dark = c < qr.size && qr.matrix[r][c] === 1;
      if (dark && runStart < 0) {
        runStart = c;
      } else if (!dark && runStart >= 0) {
        paths.push(`M${runStart + quiet},${r + quiet}h${c - runStart}v1h-${c - runStart}z`);
        runStart = -1;
      }
    }
  }

  return (
    <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
      <svg
        role="img"
        aria-label={label}
        viewBox={`0 0 ${total} ${total}`}
        width={sizePx}
        height={sizePx}
        shapeRendering="crispEdges"
        style={{ background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 10, padding: 6 }}
      >
        <rect x="0" y="0" width={total} height={total} fill="#FFFFFF" />
        <path d={paths.join('')} fill="#0F172A" />
      </svg>
      <span style={{ fontSize: 11, color: '#64748B' }}>
        QR v{qr.version} (ECC-L · {qr.size}×{qr.size})
      </span>
    </div>
  );
}
