import React from 'react';
import { sanitizeDataImageUrl } from '../../shared/security/sanitize';

export default function LivePaperPreview({ pattern, previewBadge = null }) {
  const safePattern = pattern && typeof pattern === 'object' ? pattern : {};
  const meta = safePattern.exam_metadata || {};
  const layout = safePattern.layout_options || {};
  const sections = Array.isArray(safePattern.sections) ? safePattern.sections : [];
  const instructions = Array.isArray(safePattern.instructions) ? safePattern.instructions : [];

  const borderStyle = String(layout.border_style || 'TABLE_GRID').toUpperCase();
  const showCoCol = layout.show_co_column !== undefined ? Boolean(layout.show_co_column) : true;
  const showBloomCol = layout.show_blooms_column !== undefined ? Boolean(layout.show_blooms_column) : true;
  const splitSubCol = String(layout.sub_question_label_style || 'LOWER_PAREN').toUpperCase() === 'UPPER_SPLIT_COL';
  const numericBlFmt = String(layout.bl_display_format || 'L_PREFIX').toUpperCase() === 'NUMERIC';

  const coSampleTags = ['CO1', 'CO2', 'CO3', 'CO4'];
  const bloomSampleTags = numericBlFmt ? ['1', '2', '3', '4', '5', '6'] : ['L1', 'L2', 'L3', 'L4', 'L5', 'L6'];
  const totalMarks = sections.reduce((sum, sec) => sum + (Number(sec?.allocated_marks) || 0), 0);

  return (
    <div style={{
      background: '#FFFFFF',
      border: '1.5px solid #CBD5E1',
      borderRadius: 16,
      padding: '20px 22px',
      boxShadow: '0 8px 24px -6px rgba(15, 23, 42, 0.12)',
      position: 'relative',
      color: '#0F172A',
      fontFamily: 'Georgia, "Times New Roman", serif',
    }}>
      {/* Top-row Side-by-Side Header Banner + Forensic QR Safe Zone */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, marginBottom: 8 }}>
        <div style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
          {sanitizeDataImageUrl(safePattern.header_photo_base64) ? (
            <img
              src={sanitizeDataImageUrl(safePattern.header_photo_base64)}
              alt="Paper Header"
              style={{ maxHeight: 54, maxWidth: '100%', objectFit: 'contain' }}
            />
          ) : (
            <div style={{ width: '100%', textAlign: 'left', fontSize: 10.5, fontFamily: 'sans-serif', fontWeight: 800, color: '#2563EB', textTransform: 'uppercase' }}>
              {previewBadge || `Live Print-Ready Paper Preview (${borderStyle})`}
            </div>
          )}
        </div>
        <div style={{
          flexShrink: 0,
          width: 54,
          height: 54,
          border: '1.5px dashed #475569',
          background: '#F8FAFC',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          fontSize: 8.5,
          fontFamily: 'sans-serif',
          fontWeight: 800,
          color: '#334155',
          textAlign: 'center',
          borderRadius: 4,
        }}>
          <span>QR</span>
          <span>SAFE ZONE</span>
        </div>
      </div>

      {safePattern.header_photo_base64 && (
        <div style={{ fontSize: 10, fontFamily: 'sans-serif', fontWeight: 800, color: '#2563EB', marginBottom: 6, textTransform: 'uppercase' }}>
          {previewBadge || `Live Print-Ready Paper Preview (${borderStyle})`}
        </div>
      )}

      <div style={{ position: 'relative' }}>
        {sanitizeDataImageUrl(meta.center_watermark_base64) && (
          <div style={{
            position: 'absolute',
            inset: 0,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            pointerEvents: 'none',
            zIndex: 0,
          }}>
            <img
              src={sanitizeDataImageUrl(meta.center_watermark_base64)}
              alt="Emblem Watermark"
              style={{ maxWidth: '52%', maxHeight: 240, objectFit: 'contain', opacity: 0.09 }}
            />
          </div>
        )}

        <div style={{ position: 'relative', zIndex: 1 }}>
          <div style={{ textAlign: 'center', borderBottom: '1.5px solid #0F172A', paddingBottom: 6 }}>
            {(meta.institute_name || '').trim() && (
              <div style={{ fontSize: 13, fontWeight: 800, textTransform: 'uppercase', paddingRight: 12, paddingLeft: 12 }}>
                {meta.institute_name}
              </div>
            )}
            {(meta.exam_title || '').trim() && (
              <div style={{ fontSize: 11.5, fontWeight: 700, marginTop: 3, paddingRight: 12, paddingLeft: 12 }}>
                {meta.exam_title}
              </div>
            )}
            {(meta.subject || '').trim() && (
              <div style={{ fontSize: 11, fontWeight: 700, marginTop: 2, color: '#172554', paddingRight: 12, paddingLeft: 12 }}>
                Subject: {meta.subject}
              </div>
            )}
            <div style={{ fontSize: 10.5, marginTop: 2 }}>
              {[
                meta.class_semester,
                meta.department ? `Branch: ${meta.department}` : '',
                meta.course_code ? `Course Code: ${meta.course_code}` : '',
                meta.division ? `Div: ${meta.division}` : '',
              ].filter(Boolean).join('  |  ')}
            </div>
            {(meta.exam_date || meta.time_slot) && (
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10, fontWeight: 600, marginTop: 4 }}>
                <span>{meta.exam_date ? `Date: ${meta.exam_date}` : ''}</span>
                <span>{meta.time_slot ? `Time: ${meta.time_slot}` : ''}</span>
              </div>
            )}
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10.5, fontWeight: 700, marginTop: 4 }}>
              <span>Time: {meta.duration || '3 Hours'}</span>
              <span>Max Marks: {meta.max_marks || totalMarks}</span>
            </div>
          </div>

          {instructions.length > 0 && (
            <div style={{ border: '1px solid #94A3B8', padding: '6px 10px', marginTop: 8, fontSize: 10, background: 'rgba(248, 250, 252, 0.85)' }}>
              <div style={{ fontWeight: 700, marginBottom: 2 }}>{meta.instructions_heading || 'Note :-'}</div>
              {instructions.map((line, i) => (
                <div key={i}>{line}</div>
              ))}
            </div>
          )}

          <div style={{ marginTop: 10 }}>
            {borderStyle === 'TABLE_GRID' ? (
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 10.5 }}>
                <thead>
                  <tr style={{ background: '#F1F5F9' }}>
                    <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 44, textAlign: 'center' }}>Q. No.</th>
                    {splitSubCol && (
                      <th style={{ border: '1px solid #64748B', padding: '4px 4px', width: 26, textAlign: 'center' }}></th>
                    )}
                    <th style={{ border: '1px solid #64748B', padding: '4px 8px', textAlign: 'left' }}>Questions</th>
                    <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 46, textAlign: 'center' }}>Marks</th>
                    {showCoCol && (
                      <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 42, textAlign: 'center' }}>CO</th>
                    )}
                    {showBloomCol && (
                      <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 42, textAlign: 'center' }}>BL</th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {sections.map((sec, sIdx) => {
                    const btype = String(sec.block_type || 'SUB_QUESTIONS').toUpperCase();
                    const qColSpan = splitSubCol ? 2 : 1;
                    const subs = Array.isArray(sec.sub_questions) ? sec.sub_questions : [];

                    if (btype === 'SINGLE_QUESTION') {
                      return (
                        <tr key={sec.id || sIdx}>
                          <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                            {sec.question_no}
                          </td>
                          <td colSpan={qColSpan} style={{ border: '1px solid #CBD5E1', padding: '4px 8px', fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                            [Question from Vault &mdash; Random Selection]
                          </td>
                          <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                            {String(sec.allocated_marks).padStart(2, '0')}
                          </td>
                          {showCoCol && (
                            <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700 }}>
                              {coSampleTags[sIdx % coSampleTags.length]}
                            </td>
                          )}
                          {showBloomCol && (
                            <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700 }}>
                              {bloomSampleTags[sIdx % bloomSampleTags.length]}
                            </td>
                          )}
                        </tr>
                      );
                    }

                    if (btype === 'SHORT_NOTE_GROUP') {
                      const snCount = Math.max(1, Number(sec.short_note_count) || subs.length || 2);
                      const totalRows = snCount + 1;
                      return (
                        <React.Fragment key={sec.id || sIdx}>
                          <tr style={{ background: '#F8FAFC' }}>
                            <td rowSpan={totalRows} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700, verticalAlign: 'middle' }}>
                              {sec.question_no}
                            </td>
                            <td colSpan={qColSpan} style={{ border: '1px solid #94A3B8', padding: '4px 8px', fontWeight: 700 }}>
                              {sec.title}
                            </td>
                            <td rowSpan={totalRows} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700, verticalAlign: 'middle' }}>
                              {String(sec.allocated_marks).padStart(2, '0')}
                            </td>
                            {showCoCol && (
                              <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>-</td>
                            )}
                            {showBloomCol && (
                              <td rowSpan={totalRows} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700, verticalAlign: 'middle' }}>
                                {bloomSampleTags[sIdx % bloomSampleTags.length]}
                              </td>
                            )}
                          </tr>
                          {Array.from({ length: snCount }, (_, snIdx) => (
                            <tr key={`${sec.id}-sn-${snIdx}`}>
                              <td colSpan={qColSpan} style={{ border: '1px solid #CBD5E1', padding: '4px 8px', fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                                {snIdx + 1}) [Question from Vault &mdash; Random Selection]
                              </td>
                              {showCoCol && (
                                <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700 }}>
                                  {coSampleTags[(sIdx + snIdx) % coSampleTags.length]}
                                </td>
                              )}
                            </tr>
                          ))}
                        </React.Fragment>
                      );
                    }

                    const showBannerRow = !splitSubCol || Boolean(sec.attempt_rule);
                    const bannerText = sec.attempt_rule || `${sec.title} (${sec.attempt_label})`;
                    return (
                      <React.Fragment key={sec.id || sIdx}>
                        {showBannerRow && (
                          <tr style={{ background: '#F8FAFC', fontWeight: 700 }}>
                            <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>{sec.question_no}</td>
                            {splitSubCol && <td style={{ border: '1px solid #94A3B8', padding: '4px 4px', textAlign: 'center' }}></td>}
                            <td style={{ border: '1px solid #94A3B8', padding: '4px 8px' }}>{bannerText}</td>
                            <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>[{sec.allocated_marks}]</td>
                            {showCoCol && <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>-</td>}
                            {showBloomCol && <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>-</td>}
                          </tr>
                        )}
                        {subs.map((sp, spIdx) => (
                          <tr key={`${sec.id}-${spIdx}`}>
                            {splitSubCol ? (
                              <>
                                {showBannerRow ? (
                                  <td style={{ border: '1px solid #CBD5E1', padding: '4px 4px', textAlign: 'center' }}></td>
                                ) : (
                                  spIdx === 0 && (
                                    <td rowSpan={subs.length} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700, verticalAlign: 'middle' }}>
                                      {sec.question_no}
                                    </td>
                                  )
                                )}
                                <td style={{ border: '1px solid #CBD5E1', padding: '4px 4px', textAlign: 'center', fontWeight: 700 }}>
                                  {String(sp.label || '').toUpperCase()}
                                </td>
                              </>
                            ) : (
                              <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                                {String(sp.label || '').toLowerCase()})
                              </td>
                            )}
                            <td style={{ border: '1px solid #CBD5E1', padding: '4px 8px', fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                              [Question from Vault &mdash; Random Selection]
                            </td>
                            <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                              {String(sp.marks).padStart(2, '0')}
                            </td>
                            {showCoCol && (
                              <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700, color: '#334155' }}>
                                {coSampleTags[(sIdx + spIdx) % coSampleTags.length]}
                              </td>
                            )}
                            {showBloomCol && (
                              <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700, color: '#334155' }}>
                                {bloomSampleTags[(sIdx + spIdx) % bloomSampleTags.length]}
                              </td>
                            )}
                          </tr>
                        ))}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 10.5 }}>
                {sections.map((sec, sIdx) => {
                  const btype = String(sec.block_type || 'SUB_QUESTIONS').toUpperCase();
                  const subs = Array.isArray(sec.sub_questions) ? sec.sub_questions : [];
                  if (btype === 'SINGLE_QUESTION') {
                    const tags = [];
                    if (showCoCol) tags.push(coSampleTags[sIdx % coSampleTags.length]);
                    if (showBloomCol) tags.push(bloomSampleTags[sIdx % bloomSampleTags.length]);
                    return (
                      <div key={sec.id || sIdx} style={{ borderTop: '1px solid #CBD5E1', paddingTop: 6, display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                        <span style={{ fontWeight: 700, minWidth: 32 }}>{sec.question_no}</span>
                        <span style={{ flex: 1, fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                          [Question from Vault &mdash; Random Selection]
                        </span>
                        <span style={{ fontWeight: 700, whiteSpace: 'nowrap' }}>
                          [{String(sec.allocated_marks).padStart(2, '0')} Marks{tags.length ? ` | ${tags.join(' | ')}` : ''}]
                        </span>
                      </div>
                    );
                  }
                  if (btype === 'SHORT_NOTE_GROUP') {
                    const snCount = Math.max(1, Number(sec.short_note_count) || subs.length || 2);
                    const blTag = showBloomCol ? ` | ${bloomSampleTags[sIdx % bloomSampleTags.length]}` : '';
                    return (
                      <div key={sec.id || sIdx} style={{ borderTop: '1px solid #CBD5E1', paddingTop: 6 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 700, marginBottom: 4 }}>
                          <span>{sec.question_no} &nbsp; {sec.title}</span>
                          <span>[{String(sec.allocated_marks).padStart(2, '0')}M{blTag}]</span>
                        </div>
                        {Array.from({ length: snCount }, (_, snIdx) => (
                          <div key={`${sec.id}-sn-${snIdx}`} style={{ display: 'flex', justifyContent: 'space-between', paddingLeft: 14, marginBottom: 3, gap: 8 }}>
                            <span style={{ flex: 1, fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                              {snIdx + 1}) [Question from Vault &mdash; Random Selection]
                            </span>
                            {showCoCol && (
                              <span style={{ fontWeight: 700 }}>{coSampleTags[(sIdx + snIdx) % coSampleTags.length]}</span>
                            )}
                          </div>
                        ))}
                      </div>
                    );
                  }
                  return (
                    <div key={sec.id || sIdx} style={{ borderTop: '1px solid #CBD5E1', paddingTop: 6 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 700, marginBottom: 4 }}>
                        <span>{sec.question_no} &nbsp; {sec.attempt_rule || `${sec.title} (${sec.attempt_label})`}</span>
                        <span>[{sec.allocated_marks} Marks]</span>
                      </div>
                      {subs.map((sp, spIdx) => {
                        const tags = [];
                        if (showCoCol) tags.push(coSampleTags[(sIdx + spIdx) % coSampleTags.length]);
                        if (showBloomCol) tags.push(bloomSampleTags[(sIdx + spIdx) % bloomSampleTags.length]);
                        return (
                          <div key={`${sec.id}-${spIdx}`} style={{ display: 'flex', justifyContent: 'space-between', paddingLeft: 10, marginBottom: 3, gap: 8 }}>
                            <span style={{ fontWeight: 700, minWidth: 26 }}>
                              {splitSubCol ? String(sp.label).toUpperCase() : `${String(sp.label).toLowerCase()})`}
                            </span>
                            <span style={{ flex: 1, fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                              [Question from Vault &mdash; Random Selection]
                            </span>
                            <span style={{ fontWeight: 700, whiteSpace: 'nowrap' }}>
                              [{String(sp.marks).padStart(2, '0')} Marks{tags.length ? ` | ${tags.join(' | ')}` : ''}]
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {Boolean((meta.closing_text || '').trim()) && (
            <div style={{ textAlign: 'center', marginTop: 12, fontSize: 10, fontWeight: 700, color: '#475569' }}>
              {meta.closing_text}
            </div>
          )}

          {(meta.show_question_paper_code_label || meta.document_control_code) && (
            <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 10, paddingTop: 6, borderTop: '1px dashed #CBD5E1', fontSize: 9.5, fontFamily: 'sans-serif', color: '#334155' }}>
              <strong>{meta.show_question_paper_code_label ? 'Question Paper Code' : ''}</strong>
              <span>{meta.document_control_code || ''}</span>
            </div>
          )}

          <div style={{ textAlign: 'center', marginTop: 8, fontSize: 9, fontFamily: 'sans-serif', color: '#64748B' }}>
            Page 1
          </div>
        </div>
      </div>
    </div>
  );
}
