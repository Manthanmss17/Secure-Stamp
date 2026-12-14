import React, { useState, useEffect, useRef, useCallback } from 'react';
import toast from 'react-hot-toast';
import { api } from '../api';
import { sanitizeDataImageUrl } from '../security/sanitize';

export function getAutoExamFormatByMarks(marks) {
  const m = Number(marks) || 20;
  if (m <= 20) {
    return {
      duration: '1 Hour',
      durationMinutes: 60,
      timeSlot: '2:00 PM to 3:00 PM',
      examTitle: 'INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '20M Autonomous IA Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Answer any three out of remaining four questions.',
        '3. Each question carries 05 marks.',
        '4. Assume suitable data wherever required but justify the same.'
      ].join('\n')
    };
  } else if (m <= 40) {
    return {
      duration: '1 Hour 30 Minutes',
      durationMinutes: 90,
      timeSlot: '10:30 AM to 12:00 PM',
      examTitle: 'MID-SEMESTER ASSESSMENT EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '40M Mid-Semester Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any TWO questions from Question No. 2, 3 and 4.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary and state it clearly.'
      ].join('\n')
    };
  } else if (m <= 60) {
    return {
      duration: '2 Hours',
      durationMinutes: 120,
      timeSlot: '11:00 AM to 1:00 PM',
      examTitle: 'SEMESTER ASSESSMENT EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '60M Autonomous Exam Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any THREE questions from Question No. 2 to 6.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary.'
      ].join('\n')
    };
  } else {
    return {
      duration: '3 Hours',
      durationMinutes: 180,
      timeSlot: '10:30 AM to 1:30 PM',
      examTitle: 'END SEMESTER AUTONOMOUS EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '80M End-Semester University Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any FOUR questions out of remaining questions.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary and state it clearly.'
      ].join('\n')
    };
  }
}

// ── QUESTION SANITIZER (STRIP WATERMARKS, MARKS DIGITS, FOOTERS, & OCR TYPOS) ──
export function cleanExamQuestionStatement(text) {
  if (!text) return '';
  let t = String(text);
  // Remove hex security watermarks and Mumbai University diagonal barcodes
  t = t.replace(/[A-F0-9]{16,}/g, '');
  t = t.replace(/XS2SY[A-Z0-9]+|96DB[A-Z0-9]+/g, '');
  // Remove leaked instruction footers
  t = t.replace(/(?:Page\s*\d+\s*of\.?.*|Time:?\.?\s*Hours.*|Max\.?\s*Marks:?.*|Draw neat diagrams.*|Question 1 is compulsory.*)/gi, '');
  // Strip leading question numbers and subparts: e.g. 'Q.1 a)', 'Q2.', '1.', 'a)', '(a)', 'a.'
  t = t.replace(/^(?:Q(?:uestion)?\.?\s*\d+[\.\)]?\s*(?:\(?[a-hA-H]\)|[a-hA-H]\.)?[\.\s:]*|\(?\b[a-hA-H]\b\)[\.\s:]*|\b[a-hA-H]\.[\s:]*|\b\d{1,2}\.[\s:]*)\s*/i, '');
  t = t.replace(/^(?:(?:\(?[a-hA-H]\)|[a-hA-H]\.)[\.\s:]*|\b\d{1,2}\.[\s:]*)\s*/i, '');
  // Strip trailing bracketed or parenthesized marks: e.g. '[05]', '[5M]', '(5 Marks)', '(10)', '- 5M'
  t = t.replace(/\s*\[\s*\d{1,2}\s*(?:marks?|m)?\s*\]\s*$/gi, '');
  t = t.replace(/\s*\(\s*\d{1,2}\s*(?:marks?|m)?\s*\)\s*$/gi, '');
  t = t.replace(/(?:[-–—]\s*)?\b\d{1,2}\s*(?:marks?|m)\s*$/gi, '');
  // Strip trailing marks numbers at end of questions (e.g. '. 10', '. 6', '. 05')
  t = t.replace(/\.\s*\d{1,2}\s*$/, '.');
  t = t.replace(/\s+\d{1,2}\s*$/, '');
  // Common OCR typo corrections
  t = t.replace(/\b0f\b/g, 'of');
  t = t.replace(/\b1n\b/g, 'in');
  t = t.replace(/\bt0\b/g, 'to');
  t = t.replace(/\b0n\b/g, 'on');
  t = t.replace(/\b0r\b/g, 'or');
  t = t.replace(/\btWo\b/g, 'two');
  t = t.replace(/\bth1s\b/g, 'this');
  t = t.replace(/\bth4t\b/g, 'that');
  t = t.replace(/\bwh1ch\b/g, 'which');
  t = t.replace(/\bcxamples_?\b/g, 'examples');
  t = t.replace(/\bbetwccn\b/g, 'between');
  t = t.replace(/\bscts\b/g, 'sets');
  t = t.replace(/\bde,\s*aling\b/g, 'dealing');
  t = t.replace(/\bAdaBoost\.i\b/g, 'AdaBoost.');
  t = t.replace(/\bIJesign\b/g, 'Design');
  t = t.replace(/\bardaptability\b/g, 'adaptability');
  t = t.replace(/\ba architectures\b/g, 'architectures');
  t = t.replace(/['"]\.of\b/g, ' of');
  t = t.replace(/a[-_'\s]+$/g, '');
  t = t.replace(/\s{2,}/g, ' ').trim();
  if (t.length > 0) {
    t = t.charAt(0).toUpperCase() + t.slice(1);
    if (!/[.?!:]$/.test(t)) {
      t += '.';
    }
  }
  return t;
}

// ── OFFICIAL AUTONOMOUS QUESTION PAPER (A4 / UNIVERSITY FORMAT) ────────────────
export function AutonomousPaperView({
  paperResult,
  paperLines,
  instituteName,
  autonomousStatus,
  departmentName,
  examTitle,
  branchName,
  semesterName,
  durationStr,
  selectedMarks,
  activeSubject,
  includeInstructions,
  customInstructions,
  printing
}) {
  if (!paperResult && (!paperLines || paperLines.length === 0)) {
    return (
      <div className="autonomous-paper-container" style={{ textAlign: 'center', padding: '60px 20px', color: '#64748B' }}>
        <span style={{ fontSize: 44, display: 'block', marginBottom: 12 }}>🏛️</span>
        <div style={{ fontSize: 16, fontWeight: 800, color: '#1E293B', marginBottom: 6 }}>
          {printing ? '⟳ Decrypting & Spooling Paper in Volatile RAM...' : 'Print Station Paper Ready for Decryption'}
        </div>
        <div style={{ fontSize: 12, maxWidth: 360, margin: '0 auto', color: '#475569' }}>
          Authenticate on your enrolled ML-KEM-768 print station to unwrap station keys in RAM and stream directly to Windows GDI.
        </div>
      </div>
    );
  }

  const rawQuestions = paperResult?.questions || [];
  const questions = rawQuestions.filter(q => {
    const txt = (q.content || '').toLowerCase();
    return !['figures to right', 'figure to the right', 'indicate full marks', 'assume suitable data', 'question no. 1 is compulsory', 'each question carries', 'solve any three', 'answer any three', 'out of remaining'].some(bp => txt.includes(bp));
  });
  const paperId = paperResult?.paper_id || 'SECURESTAMP-AUTONOMOUS-2026';
  const entropySeed = paperResult?.entropy_seed || '';

  // Format 5-column table rows matching official photo media_1791312393928.png
  let tableRows = [];
  if (questions.length > 0) {
    const is20M = Number(selectedMarks) <= 25;
    const shortQs = questions.filter(q => (Number(q.marks) || 0) <= 2);
    const regularQs = questions.filter(q => (Number(q.marks) || 0) > 2);

    if (is20M) {
      // Q.1 ALWAYS has 3 sub-questions: a (2 Marks), b (2 Marks), c (1 Mark) = 5 Marks Compulsory
      tableRows.push({
        isHeaderGroup: true,
        qLabel: 'Q.1',
        text: 'Answer the following questions (Compulsory):',
        marks: '-',
        co: '',
        bl: ''
      });

      const subpartTargets = [
        { label: 'a.', marks: 2, defaultCo: 'CO1', defaultBl: 'L2' },
        { label: 'b.', marks: 2, defaultCo: 'CO2', defaultBl: 'L2' },
        { label: 'c.', marks: 1, defaultCo: 'CO3', defaultBl: 'L1' }
      ];

      let subpartSources = [];
      let remRegular = [...regularQs];

      if (shortQs.length >= 3) {
        subpartSources = shortQs.slice(0, 3);
        remRegular = [...regularQs, ...shortQs.slice(3)];
      } else if (shortQs.length > 0) {
        subpartSources = [...shortQs];
        while (subpartSources.length < 3) {
          if (remRegular.length > 1) {
            subpartSources.push(remRegular.shift());
          } else {
            subpartSources.push({
              content: `State the fundamental principle and operational definition for ${activeSubject}.`,
              co_mapping: `CO${subpartSources.length + 1}`,
              bloom_level: subpartSources.length === 2 ? 'L1-Remember' : 'L2-Understand'
            });
          }
        }
      } else {
        // shortQs is empty (e.g. all vaulted questions were 5M)
        // Adapt the first question or provide 3 crisp short subparts
        const q1Base = remRegular.shift();
        const rawLines = (q1Base?.content || '').split('\n').filter(l => l.trim().length > 0);

        subpartSources = [
          {
            content: rawLines[0] || q1Base?.content || `Explain key architectural principles in ${activeSubject}.`,
            co_mapping: q1Base?.co_mapping || 'CO1',
            bloom_level: q1Base?.bloom_level || 'L2-Understand'
          },
          {
            content: rawLines[1] || `Differentiate core components and protocols in ${activeSubject}.`,
            co_mapping: q1Base?.co_mapping || 'CO2',
            bloom_level: 'L2-Understand'
          },
          {
            content: rawLines[2] || `State the primary advantages and constraints of the system.`,
            co_mapping: q1Base?.co_mapping || 'CO3',
            bloom_level: 'L1-Remember'
          }
        ];
      }

      subpartTargets.forEach((target, sIdx) => {
        const src = subpartSources[sIdx] || {};
        tableRows.push({
          isSub: true,
          qLabel: target.label,
          text: cleanExamQuestionStatement(src.content) || `Answer short question (${target.label.replace('.', '')})`,
          diagram_data: src.diagram_data || null,
          marks: target.marks, // Enforced 2, 2, 1
          co: src.co_mapping || target.defaultCo,
          bl: (src.bloom_level || target.defaultBl).slice(0, 2)
        });
      });

      // Add remaining descriptive questions Q.2 to Q.5 (STRICTLY each 5 Marks only, NO 10 marks)
      remRegular.slice(0, 4).forEach((rq, idx) => {
        tableRows.push({
          qLabel: `Q.${idx + 2}`,
          text: cleanExamQuestionStatement(rq.content || ''),
          diagram_data: rq.diagram_data || null,
          marks: 5, // Strictly 5 Marks only for IA examination
          co: rq.co_mapping || `CO${(idx % 4) + 1}`,
          bl: (rq.bloom_level || 'L2').slice(0, 2)
        });
      });
    } else {
      questions.forEach((q, idx) => {
        tableRows.push({
          qLabel: `Q.${idx + 1}`,
          text: cleanExamQuestionStatement(q.content || ''),
          diagram_data: q.diagram_data || null,
          marks: q.marks || 5,
          co: q.co_mapping || `CO${(idx % 4) + 1}`,
          bl: (q.bloom_level || 'L2').slice(0, 2)
        });
      });
    }
  }

  return (
    <div className="autonomous-paper-container">
      {/* ── College Crest & Top Header ── */}
      <div className="autonomous-header">
        <div className="autonomous-crest-row">
          <img
            src={sanitizeDataImageUrl('/college_header_logo.png', { allowRelativeStatic: true })}
            alt="College Logo"
            className="autonomous-logo"
            onError={e => { e.target.style.display = 'none'; }}
          />
          <div>
            <h1 className="autonomous-college-name">
              {instituteName || "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS"}
            </h1>
            <div className="autonomous-college-badge">
              {autonomousStatus || "(An Autonomous Institute - Affiliated to University of Mumbai)"}
            </div>
            <div className="autonomous-accreditation">
              NAAC Accredited with 'A' Grade · ISO 9001:2015 Certified
            </div>
            <div className="autonomous-nba">
              NBA Accredited Programs: COMPUTER ENGG. | INFORMATION TECHNOLOGY
            </div>
            <div className="autonomous-address">
              Eastern Express Highway, Near Everard Nagar, Sion, Chunabhatti, Mumbai - 400 022
            </div>
          </div>
        </div>

        <div className="autonomous-dept-title">
          {departmentName || "Department of Information Technology"}
        </div>

        <div className="autonomous-exam-bar">
          <span>{examTitle || "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026"}</span>
          <span>Academic Year: 2026-27</span>
        </div>
      </div>

      {/* ── Meta Grid ── */}
      <div className="autonomous-meta-grid">
        <div className="autonomous-meta-cell">
          <strong>Course Code:</strong> {activeSubject.toLowerCase().includes('comp') ? 'CSC701' : 'ITC701'}
        </div>
        <div className="autonomous-meta-cell">
          <strong>{semesterName || 'Class / Sem: BE / VII'}</strong>
        </div>
        <div className="autonomous-meta-cell">
          <strong>Subject:</strong> {activeSubject}
        </div>
        <div className="autonomous-meta-cell">
          <strong>Date:</strong> {new Date().toISOString().slice(0, 10)}
        </div>
        <div className="autonomous-meta-cell">
          <strong>Time:</strong> {durationStr === '1 Hour' ? '2:00 PM to 3:00 PM (1 Hour)' : `${durationStr}`}
        </div>
        <div className="autonomous-meta-cell highlight-marks">
          <strong>Max Marks:</strong> {selectedMarks}
        </div>
      </div>

      {/* ── Instructions (N.B.) ── */}
      {includeInstructions && (
        <div className="autonomous-instructions">
          <div className="autonomous-instructions-title">N.B. / General Instructions:</div>
          <ol className="autonomous-instructions-list">
            {(customInstructions || '').split('\n').filter(Boolean).map((inst, i) => (
              <li key={i}>{inst.replace(/^\d+[\.\)]\s*/, '')}</li>
            ))}
          </ol>
        </div>
      )}

      {/* ── Official 5-Column Question Table matching official photo media_1791312393928.png ── */}
      {tableRows.length > 0 ? (
        <table className="autonomous-table">
          <thead>
            <tr>
              <th style={{ width: '70px', textAlign: 'center' }}>Q. No</th>
              <th style={{ textAlign: 'left' }}>Questions</th>
              <th style={{ width: '65px', textAlign: 'center' }}>Marks</th>
              <th style={{ width: '55px', textAlign: 'center' }}>CO</th>
              <th style={{ width: '55px', textAlign: 'center' }}>BL</th>
            </tr>
          </thead>
          <tbody>
            {tableRows.map((row, idx) => (
              <tr key={idx} style={{ background: row.isHeaderGroup ? '#F1F5F9' : undefined }}>
                <td style={{ textAlign: 'center', fontWeight: 800, paddingLeft: row.isSub ? 20 : 8 }}>
                  {row.qLabel}
                </td>
                <td style={{ fontWeight: row.isHeaderGroup ? 700 : 400, whiteSpace: 'pre-wrap', lineHeight: 1.45 }}>
                  <div>{row.text}</div>
                  {sanitizeDataImageUrl(row.diagram_data) && (
                    <div style={{ marginTop: 8, marginBottom: 4 }}>
                      <img
                        src={sanitizeDataImageUrl(row.diagram_data)}
                        alt="Question Diagram"
                        style={{
                          maxHeight: 180,
                          maxWidth: '100%',
                          objectFit: 'contain',
                          border: '1px solid #CBD5E1',
                          borderRadius: 6,
                          background: '#FFFFFF',
                          padding: 4,
                          boxShadow: '0 1px 3px rgba(0,0,0,0.06)'
                        }}
                      />
                    </div>
                  )}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.marks !== '-' ? (
                    <span className="autonomous-table-badge" style={{ background: '#EEF2FF', color: '#4338CA' }}>
                      {row.marks}
                    </span>
                  ) : '-'}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.co && (
                    <span className="autonomous-table-badge" style={{ background: '#ECFDF5', color: '#047857' }}>
                      {row.co}
                    </span>
                  )}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.bl && (
                    <span className="autonomous-table-badge" style={{ background: '#FEF3C7', color: '#B45309' }}>
                      {row.bl}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div style={{ padding: '16px', background: '#F8FAFC', borderRadius: 8, border: '1px dashed #CBD5E1', marginBottom: 14 }}>
          {paperLines.map((line, i) => (
            <div key={i} style={{ fontFamily: 'Fira Code, monospace', fontSize: 11, lineHeight: 1.5 }}>
              {line || ' '}
            </div>
          ))}
        </div>
      )}

      {/* ── OBE Course Outcome Matrix ── */}
      {questions.length > 0 && (
        <div style={{ marginTop: 14, paddingTop: 10, borderTop: '1px dashed #94A3B8', fontSize: 10.5, color: '#334155' }}>
          <strong>Academic Attainment Matrix (OBE): </strong>
          {['CO1', 'CO2', 'CO3', 'CO4'].map(co => {
            const coMarks = questions.filter(q => q.co_mapping === co).reduce((s, q) => s + (q.marks || 0), 0);
            if (coMarks === 0) return null;
            return (
              <span key={co} style={{ marginRight: 12, display: 'inline-block' }}>
                <span style={{ fontWeight: 800 }}>{co}:</span> {coMarks}M
              </span>
            );
          })}
        </div>
      )}

      {/* ── Document Control Footer matching official photo ── */}
      <div className="autonomous-footer">
        <div style={{ fontWeight: 800, letterSpacing: 0.5 }}>
          VPPCOE&VA-DM-ES-FF-02-00-29/12/2023
        </div>
        <div style={{ fontSize: 9, color: '#64748B' }}>
          PROJECT SECURESTAMP · ZERO-KNOWLEDGE RAM DECRYPT · SEED: {entropySeed.slice(0, 12)}...
        </div>
        <div style={{ fontWeight: 700 }}>
          Page 1 of 1
        </div>
      </div>
    </div>
  );
}

// ── BLUEPRINT TAB (COE PAPER PATTERN BUILDER & PRESET MANAGER) ──────────────────

export function useTestPaperPreview(serverOnline, adminPassword, addLog) {
  const [previewStatus, setPreviewStatus] = useState({ enabled: false, available_jobs: [] });
  const [previewStatusLoading, setPreviewStatusLoading] = useState(false);
  const [previewJobId, setPreviewJobId] = useState('');
  const [previewPdfUrl, setPreviewPdfUrl] = useState('');
  const [previewLoading, setPreviewLoading] = useState(false);
  const previewUrlRef = useRef('');

  const revokeUrl = useCallback((url) => {
    if (url) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // ignore
      }
    }
  }, []);

  useEffect(() => {
    previewUrlRef.current = previewPdfUrl;
  }, [previewPdfUrl]);

  useEffect(() => {
    return () => {
      revokeUrl(previewUrlRef.current);
    };
  }, [revokeUrl]);

  const refreshPreviewStatus = useCallback(async () => {
    if (!serverOnline) return;
    setPreviewStatusLoading(true);
    try {
      const res = await api.getTestPaperPreviewStatus(adminPassword);
      setPreviewStatus({
        enabled: Boolean(res?.enabled),
        available_jobs: Array.isArray(res?.available_jobs) ? res.available_jobs : [],
      });
    } catch {
      setPreviewStatus({ enabled: false, available_jobs: [] });
    } finally {
      setPreviewStatusLoading(false);
    }
  }, [serverOnline, adminPassword]);

  useEffect(() => {
    refreshPreviewStatus();
  }, [refreshPreviewStatus]);

  const openTestPaperPreview = useCallback(async (targetJobId) => {
    const cleanId = String(targetJobId || '').trim();
    if (!cleanId) {
      toast.error('Select or enter a Job ID to preview');
      return;
    }
    setPreviewLoading(true);
    try {
      const blob = await api.fetchTestPaperPdfBlob(cleanId, adminPassword, true);
      const nextUrl = URL.createObjectURL(blob);
      revokeUrl(previewUrlRef.current);
      setPreviewPdfUrl(nextUrl);
      setPreviewJobId(cleanId);
      toast.success(`Loaded one-time testing preview for ${cleanId}`);
      addLog?.('AUDIT', `Opened one-time testing PDF preview for ${cleanId}`);
      refreshPreviewStatus();
    } catch (err) {
      toast.error(err.message || 'Failed to load testing paper preview');
    } finally {
      setPreviewLoading(false);
    }
  }, [adminPassword, addLog, refreshPreviewStatus, revokeUrl]);

  const closeTestPaperPreview = useCallback(() => {
    revokeUrl(previewUrlRef.current);
    setPreviewPdfUrl('');
    setPreviewJobId('');
  }, [revokeUrl]);

  return {
    previewStatus,
    previewStatusLoading,
    previewJobId,
    previewPdfUrl,
    previewLoading,
    refreshPreviewStatus,
    openTestPaperPreview,
    closeTestPaperPreview,
  };
}

export function TestPaperPreviewModal({ jobId, pdfUrl, onClose }) {
  if (!pdfUrl) return null;
  return (
    <div className="modal-overlay" onClick={onClose}>
      <div
        className="modal"
        onClick={e => e.stopPropagation()}
        style={{
          maxWidth: 960,
          width: '94vw',
          background: '#FFFFFF',
          borderRadius: 16,
          border: '1px solid #E2E8F0',
          padding: 20,
          boxShadow: '0 24px 48px -12px rgba(15, 23, 42, 0.35)',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 22 }}>📄</span>
            <div>
              <div style={{ fontSize: 15.5, fontWeight: 800, color: '#0F172A' }}>
                Generated Paper Preview (Testing Only) — <span className="mono" style={{ color: '#2563EB' }}>{jobId}</span>
              </div>
              <div style={{ fontSize: 11.5, color: '#64748B' }}>
                Verify layout, questions, marks, and cryptographic footer · Guarded by <code>ALLOW_TEST_PAPER_PREVIEW=1</code>
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ background: '#FEF3C7', color: '#92400E', border: '1px solid #F59E0B', fontSize: 11, fontWeight: 800, padding: '3px 9px', borderRadius: 999 }}>
              ONE-TIME VIEW
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              disabled
              title="PDF download is disabled in view-only testing mode"
              style={{ fontSize: 12, fontWeight: 700, padding: '6px 10px', border: '1px solid #E2E8F0', borderRadius: 8, color: '#94A3B8', background: '#F8FAFC', cursor: 'not-allowed' }}
            >
              ⬇ Download Disabled
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, fontWeight: 800, padding: '6px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={onClose}
            >
              ✕ Close &amp; Purge
            </button>
          </div>
        </div>

        <div style={{ background: '#FFFBEB', border: '1px solid #FDE68A', borderRadius: 8, padding: '8px 12px', fontSize: 12, color: '#92400E' }}>
          ⚠️ <strong>Testing-Only Plaintext Preview:</strong> This one-time view is now consumed on the server. Closing this modal revokes the in-browser blob URL.
        </div>

        <iframe
          src={`${pdfUrl}#toolbar=0&navpanes=0`}
          title={`Generated Paper Preview ${jobId}`}
          sandbox="allow-same-origin"
          referrerPolicy="no-referrer"
          style={{
            width: '100%',
            height: '72vh',
            border: '1px solid #CBD5E1',
            borderRadius: 10,
            background: '#F8FAFC',
          }}
        />
      </div>
    </div>
  );
}

// ── COE QUEUED PRINT JOBS TAB (VIEW ASSIGNMENTS, UNASSIGN / REASSIGN) ────────
