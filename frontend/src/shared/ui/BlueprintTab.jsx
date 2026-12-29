import React, { useState, useEffect } from 'react';
import { LayoutGrid } from 'lucide-react';
import { api } from '../api';
import { BUILTIN_PATTERN_PRESETS, normalizePatternShape } from '../patternUtils';
import { CoePatternBuilderLazy as CoePatternBuilder } from '../../features/lazyPortals';

export default function BlueprintTab({
  addLog,
  serverOnline,
  vaultStats,
  controllerSubject,
  sharedPattern = null,
  onSharedPatternChange = null,
  onPatternSaved = null,
}) {
  const [subject, setSubject] = useState(controllerSubject || vaultStats?.subjects?.[0] || 'Data Mining & Analytics');
  const [localPattern, setLocalPattern] = useState(() =>
    normalizePatternShape(sharedPattern || BUILTIN_PATTERN_PRESETS[0], subject)
  );
  const pattern = sharedPattern || localPattern;
  const handlePatternUpdate = (nextPat) => {
    setLocalPattern(nextPat);
    onSharedPatternChange?.(nextPat);
  };

  useEffect(() => {
    if (controllerSubject) setSubject(controllerSubject);
  }, [controllerSubject]);

  useEffect(() => {
    if (!serverOnline || !subject || sharedPattern) return;
    api.getBlueprint(subject)
      .then(res => {
        if (res?.blueprint) {
          const norm = normalizePatternShape(res.blueprint, subject);
          setLocalPattern(norm);
          onSharedPatternChange?.(norm);
        }
      })
      .catch(() => {});
  }, [serverOnline, subject, sharedPattern, onSharedPatternChange]);

  const subjectChoices = Array.from(
    new Set(['General', 'Data Mining & Analytics', ...(vaultStats?.subjects || []), subject].filter(Boolean))
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="glass-card" style={{ padding: '16px 20px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h2 style={{ fontSize: 18, fontWeight: 700, fontFamily: 'var(--font-display)', margin: 0, color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <LayoutGrid size={17} strokeWidth={1.75} aria-hidden="true" />
            <span>Paper Pattern &amp; Preview</span>
          </h2>
          <p style={{ fontSize: 12, color: 'var(--muted)', margin: '4px 0 0' }}>
            Configure exam presets, header photo, grid &amp; CO/Bloom&apos;s columns, question blocks, and inspect the live print-ready preview.
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--ink)' }}>Target Subject:</span>
          <select
            className="inp"
            value={subject}
            onChange={e => setSubject(e.target.value)}
            style={{ fontSize: 12.5, fontWeight: 700, padding: '6px 10px', borderRadius: 4 }}
          >
            {subjectChoices.map(s => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>
      </div>

      <CoePatternBuilder
        pattern={pattern}
        onChange={handlePatternUpdate}
        subject={subject}
        serverOnline={serverOnline}
        adminPassword=""
        addLog={addLog}
        onPatternSaved={onPatternSaved}
        vaultStats={vaultStats}
      />
    </div>
  );
}

// ── ACADEMIC CURRICULUM HIERARCHY (DEPARTMENT -> YEAR -> SEMESTER -> SUBJECT) ──
