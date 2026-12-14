import React, { useState } from 'react';

export const ACADEMIC_CURRICULUM = {
  "Department of Information Technology": {
    code: "IT",
    icon: "💻",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Programming in C", "Professional Communication"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures & Algorithms", "Database Management Systems", "Digital Logic & Computer Architecture", "Discrete Mathematics"],
          "Semester IV": ["Operating Systems", "Automata Theory", "Computer Networks", "Computer Organization & Architecture"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Software Engineering", "Internet Programming", "Advanced Database Systems", "Cryptography & System Security"],
          "Semester VI": ["Data Mining & Business Intelligence", "Cloud Computing", "Wireless Networks", "AI & Knowledge Representation"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Information Retrieval", "Computer Science", "Network Security", "Artificial Intelligence & Soft Computing", "Mobile Application Development"],
          "Semester VIII": ["Big Data Analytics", "Deep Learning", "Blockchain Technology", "Internet of Everything", "Cyber Forensics"]
        }
      }
    }
  },
  "Department of Computer Engineering": {
    code: "CE",
    icon: "🖥️",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Programming in C", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures", "Digital Logic Design", "Discrete Structures", "Object Oriented Programming Java"],
          "Semester IV": ["Analysis of Algorithms", "Database Management Systems", "Operating Systems", "Microprocessors"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Theoretical Computer Science", "Software Engineering", "Computer Networks", "Data Warehousing & Mining"],
          "Semester VI": ["System Programming & Compiler Construction", "Cryptography & Network Security", "Mobile Computing", "Artificial Intelligence"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Machine Learning", "Big Data Analytics", "Distributed Computing", "Computer Science", "Natural Language Processing"],
          "Semester VIII": ["High Performance Computing", "Social Media Analytics", "Robotics & Automation", "Cloud Computing"]
        }
      }
    }
  },
  "Department of Artificial Intelligence & Data Science": {
    code: "AIDS",
    icon: "🧠",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electronics", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Python for Data Science", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures & Algorithms", "Discrete Mathematics", "Database Systems", "Foundations of AI"],
          "Semester IV": ["Operating Systems", "Design & Analysis of Algorithms", "Computer Networks", "Probability & Statistics for AI"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Machine Learning Algorithms", "Big Data Engineering", "Natural Language Processing", "Computer Vision"],
          "Semester VI": ["Deep Learning & Neural Networks", "Data Mining & Business Intelligence", "Cloud AI Services", "Ethics in AI"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Reinforcement Learning", "Generative AI & LLMs", "AI in Healthcare", "Computer Science", "Cognitive Computing"],
          "Semester VIII": ["Autonomous Systems", "MLOps & AI Deployment", "Quantum Machine Learning", "Predictive Analytics"]
        }
      }
    }
  },
  "Department of Electronics & Telecommunication": {
    code: "EXTC",
    icon: "📡",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "C Programming", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Electronic Devices & Circuits", "Digital System Design", "Network Theory", "Signals & Systems"],
          "Semester IV": ["Microcontrollers & Embedded Systems", "Analog Communication", "Electromagnetic Fields", "Linear Integrated Circuits"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Digital Communication", "Digital Signal Processing", "Microprocessor Interfacing", "Antenna & Wave Propagation"],
          "Semester VI": ["VLSI Design", "Optical Fiber Communication", "Computer Communication Networks", "IoT Systems"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Microwave Engineering", "Wireless Communication (5G)", "Embedded Systems Design", "Computer Science"],
          "Semester VIII": ["Satellite Communication", "Telecom Network Management", "Radar Engineering", "Nano Electronics"]
        }
      }
    }
  }
};

// ── REUSABLE ACADEMIC HIERARCHY SELECTOR COMPONENT (SLIDING BAR + BENTO BOXES) ──
export function AcademicHierarchySelector({
  selectedDept,
  setSelectedDept,
  selectedYear,
  setSelectedYear,
  selectedSem,
  setSelectedSem,
  selectedSubject,
  setSelectedSubject,
  vaultStats,
  title = "🏛️ Academic Curriculum Navigator (Controller Console)",
  subtitle = "Navigate questions & prepare examination papers: Department → Year → Semester → Subject",
  onActionClick,
  actionButtonText,
  showAllToggle = false,
  isAllSelected = false,
  onToggleAll
}) {
  const [viewMode, setViewMode] = useState('sliding'); // 'sliding' or 'compact'

  const deptData = ACADEMIC_CURRICULUM[selectedDept] || Object.values(ACADEMIC_CURRICULUM)[0];
  const availableYears = Object.keys(deptData?.years || {});
  
  const currentYearData = deptData?.years?.[selectedYear] || deptData?.years?.[availableYears[availableYears.length - 1]];
  const availableSems = Object.keys(currentYearData?.semesters || {});

  const currentSemSubjects = currentYearData?.semesters?.[selectedSem] || [];
  
  // Include any custom subjects vaulted in the database that match or exist
  const vaultedSubjects = (vaultStats?.subjects || []);
  const allDisplaySubjects = Array.from(new Set([...currentSemSubjects, ...vaultedSubjects]));

  const getSubjectStats = (subj) => {
    const sLower = (subj || '').trim().toLowerCase();
    const recs = (vaultStats?.records || []).filter(r => {
      const rLower = (r.subject || '').trim().toLowerCase();
      return rLower === sLower || (sLower && rLower && (sLower.includes(rLower) || rLower.includes(sLower)));
    });
    const totalMarks = recs.reduce((acc, r) => acc + (r.marks || 0), 0);
    return { count: recs.length, marks: totalMarks };
  };

  const handleDeptSelect = (deptName) => {
    setSelectedDept(deptName);
    const d = ACADEMIC_CURRICULUM[deptName];
    if (d) {
      const years = Object.keys(d.years);
      const yr = years[years.length - 1] || years[0];
      setSelectedYear(yr);
      const sems = Object.keys(d.years[yr]?.semesters || {});
      const sm = sems[0];
      setSelectedSem(sm);
      const subjs = d.years[yr]?.semesters?.[sm] || [];
      if (subjs.length > 0) setSelectedSubject(subjs[0]);
    }
  };

  const handleYearSelect = (yr) => {
    setSelectedYear(yr);
    const sems = Object.keys(deptData?.years?.[yr]?.semesters || {});
    const sm = sems[0];
    setSelectedSem(sm);
    const subjs = deptData?.years?.[yr]?.semesters?.[sm] || [];
    if (subjs.length > 0) setSelectedSubject(subjs[0]);
  };

  const handleSemSelect = (sm) => {
    setSelectedSem(sm);
    const subjs = currentYearData?.semesters?.[sm] || [];
    if (subjs.length > 0) setSelectedSubject(subjs[0]);
  };

  return (
    <div className="glass-card academic-hierarchy-card" style={{ border: '1px solid rgba(139, 92, 246, 0.3)', background: 'var(--bg-glass)', marginBottom: 16 }}>
      {/* ── Header with View Switcher & Action ── */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12, marginBottom: 16 }}>
        <div>
          <h3 style={{ fontSize: 16, fontWeight: 800, color: 'var(--text-primary)', margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <span>{title}</span>
            <span className="badge badge-cyan" style={{ fontSize: 10 }}>COE CURRICULUM CONTROLLER</span>
          </h3>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: '4px 0 0' }}>
            {subtitle}
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {/* Mode Switcher: Sliding Rail vs Compact Bar */}
          <div style={{ display: 'flex', background: 'rgba(0,0,0,0.22)', padding: 3, borderRadius: 10, border: '1px solid var(--border)' }}>
            <button
              type="button"
              className={`filter-btn ${viewMode === 'sliding' ? 'active' : ''}`}
              style={{ fontSize: 11, padding: '4px 10px', borderRadius: 8 }}
              onClick={() => setViewMode('sliding')}
            >
              🎛️ Sliding Bars & Boxes
            </button>
            <button
              type="button"
              className={`filter-btn ${viewMode === 'compact' ? 'active' : ''}`}
              style={{ fontSize: 11, padding: '4px 10px', borderRadius: 8 }}
              onClick={() => setViewMode('compact')}
            >
              ⚡ 1-Line Dropdowns
            </button>
          </div>

          {showAllToggle && (
            <button
              className={`filter-btn ${isAllSelected ? 'active' : ''}`}
              onClick={onToggleAll}
              style={{ fontSize: 11.5, padding: '6px 12px' }}
            >
              🌐 All Vault Subjects
            </button>
          )}

          {onActionClick && (
            <button className="btn btn-primary" onClick={onActionClick} style={{ padding: '6px 14px', fontSize: 12 }}>
              <span>⚡</span> {actionButtonText || 'Apply Selection'}
            </button>
          )}
        </div>
      </div>

      {/* ── VIEW MODE 1: MODERN SLIDING BARS & BENTO BOXES ── */}
      {viewMode === 'sliding' && (
        <div className="controller-sliding-container">
          {/* 1. Department Sliding Track */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
              <span className="academic-step-title" style={{ color: 'var(--cyan)', margin: 0 }}>
                🏢 Select Department:
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Active: <strong style={{ color: 'var(--text-primary)' }}>{selectedDept.replace('Department of ', '')}</strong>
              </span>
            </div>
            <div className="sliding-pill-rail">
              {Object.entries(ACADEMIC_CURRICULUM).map(([deptName, d]) => {
                const isSelected = selectedDept === deptName && !isAllSelected;
                return (
                  <button
                    key={deptName}
                    type="button"
                    onClick={() => handleDeptSelect(deptName)}
                    className={`sliding-rail-item ${isSelected ? 'active-dept' : ''}`}
                  >
                    <span style={{ fontSize: 16 }}>{d.icon}</span>
                    <span style={{ fontWeight: 800 }}>{deptName.replace('Department of ', '')}</span>
                    <span style={{ fontSize: 10, opacity: 0.75, padding: '2px 6px', background: 'rgba(255,255,255,0.06)', borderRadius: 4 }}>
                      {d.code}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* 2. Academic Year & Semester Combined Sliding Rails */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 14 }}>
            {/* Year Timeline Track */}
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span className="academic-step-title" style={{ color: 'var(--amber)', margin: 0 }}>
                  📅 Academic Year:
                </span>
                <span style={{ fontSize: 11, color: 'var(--amber)', fontWeight: 700 }}>
                  {selectedYear}
                </span>
              </div>
              <div className="timeline-slider-track">
                {availableYears.map(yr => {
                  const isSelected = selectedYear === yr && !isAllSelected;
                  const shortLabel = yr.includes('First') ? 'FE · 1st Yr' : yr.includes('Second') ? 'SE · 2nd Yr' : yr.includes('Third') ? 'TE · 3rd Yr' : 'BE · Final Yr';
                  return (
                    <button
                      key={yr}
                      type="button"
                      onClick={() => handleYearSelect(yr)}
                      className={`timeline-step-btn ${isSelected ? 'selected' : ''}`}
                    >
                      <span style={{ fontWeight: 800, fontSize: 12 }}>{shortLabel}</span>
                      <span style={{ fontSize: 9.5, opacity: 0.8 }}>{yr.split(' ')[0]}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Semester Sliding Rail */}
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span className="academic-step-title" style={{ color: 'var(--emerald)', margin: 0 }}>
                  📑 Semester ({selectedYear}):
                </span>
                <span style={{ fontSize: 11, color: 'var(--emerald)', fontWeight: 700 }}>
                  {selectedSem}
                </span>
              </div>
              <div className="sliding-pill-rail" style={{ padding: 4 }}>
                {availableSems.map(sm => {
                  const isSelected = selectedSem === sm && !isAllSelected;
                  return (
                    <button
                      key={sm}
                      type="button"
                      onClick={() => handleSemSelect(sm)}
                      className={`sliding-rail-item ${isSelected ? 'active-sem' : ''}`}
                      style={{ flex: 1, justifyContent: 'center' }}
                    >
                      <span>📑</span>
                      <span>{sm}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* 3. Subjects Bento Boxes Grid */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <span className="academic-step-title" style={{ color: 'var(--violet)', margin: 0 }}>
                📚 Subject Bento Boxes in {selectedSem}
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                {allDisplaySubjects.length} subjects available · Tap card to select
              </span>
            </div>

            <div className="bento-subjects-grid">
              {allDisplaySubjects.map(subj => {
                const isSelected = selectedSubject === subj && !isAllSelected;
                const stats = getSubjectStats(subj);
                const inVault = stats.count > 0;

                return (
                  <div
                    key={subj}
                    onClick={() => setSelectedSubject(subj)}
                    className={`bento-subject-card ${isSelected ? 'selected' : inVault ? 'has-vault' : ''}`}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 6, marginBottom: 8 }}>
                      <div style={{ fontSize: 13, fontWeight: 800, color: isSelected ? 'var(--text-primary)' : inVault ? 'var(--emerald)' : 'var(--text-secondary)', lineHeight: 1.35 }}>
                        <span style={{ marginRight: 6 }}>{isSelected ? '🎯' : inVault ? '📘' : '📖'}</span>
                        {subj}
                      </div>
                      {isSelected && (
                        <span className="badge badge-cyan" style={{ fontSize: 9.5, padding: '2px 6px', fontWeight: 800, flexShrink: 0 }}>
                          ACTIVE
                        </span>
                      )}
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'auto', paddingTop: 8, borderTop: '1px solid rgba(255,255,255,0.06)' }}>
                      {inVault ? (
                        <span style={{ fontSize: 11, fontWeight: 700, color: 'var(--emerald)', display: 'flex', alignItems: 'center', gap: 4 }}>
                          <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} />
                          {stats.count} Qs ({stats.marks}M)
                        </span>
                      ) : (
                        <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                          ⚪ 0 Qs in Vault
                        </span>
                      )}
                      <span style={{ fontSize: 10.5, fontWeight: 700, color: isSelected ? 'var(--violet)' : 'var(--text-muted)' }}>
                        {isSelected ? 'Selected ✓' : 'Select →'}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* ── VIEW MODE 2: COMPACT 1-LINE DROPDOWN FILTER BAR ── */}
      {viewMode === 'compact' && (
        <div className="compact-hierarchy-bar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--cyan)' }}>🏢 Dept:</span>
            <select
              className="compact-select"
              value={selectedDept}
              onChange={e => handleDeptSelect(e.target.value)}
            >
              {Object.keys(ACADEMIC_CURRICULUM).map(d => (
                <option key={d} value={d}>{d.replace('Department of ', '')}</option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--amber)' }}>📅 Year:</span>
            <select
              className="compact-select"
              value={selectedYear}
              onChange={e => handleYearSelect(e.target.value)}
            >
              {availableYears.map(y => (
                <option key={y} value={y}>{y}</option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--emerald)' }}>📑 Sem:</span>
            <select
              className="compact-select"
              value={selectedSem}
              onChange={e => handleSemSelect(e.target.value)}
            >
              {availableSems.map(s => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flex: 1, minWidth: 220 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--violet)' }}>📚 Subject:</span>
            <select
              className="compact-select"
              style={{ flex: 1 }}
              value={selectedSubject}
              onChange={e => setSelectedSubject(e.target.value)}
            >
              {allDisplaySubjects.map(s => {
                const stats = getSubjectStats(s);
                return (
                  <option key={s} value={s}>
                    {s} {stats.count > 0 ? `(${stats.count} Qs · ${stats.marks}M)` : ''}
                  </option>
                );
              })}
            </select>
          </div>
        </div>
      )}

      {/* ── Active Path Breadcrumb Banner ── */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 12,
          marginTop: 16,
          padding: '12px 18px',
          background: 'rgba(0,0,0,0.22)',
          borderRadius: 14,
          border: '1px solid rgba(255,255,255,0.08)',
          fontSize: 12
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Active Exam Target:</span>
          <span className="badge badge-cyan">{selectedDept.replace('Department of ', '')}</span>
          <span style={{ color: 'var(--text-muted)' }}>›</span>
          <span className="badge badge-amber">{selectedYear}</span>
          <span style={{ color: 'var(--text-muted)' }}>›</span>
          <span className="badge badge-emerald">{selectedSem}</span>
          <span style={{ color: 'var(--text-muted)' }}>›</span>
          <strong style={{ color: 'var(--cyan)', fontWeight: 800, fontSize: 13 }}>{selectedSubject}</strong>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          {getSubjectStats(selectedSubject).count > 0 ? (
            <span style={{ color: 'var(--emerald)', fontWeight: 700, fontSize: 11.5, display: 'flex', alignItems: 'center', gap: 6 }}>
              <span className="pulse-dot" style={{ background: '#10B981' }} />
              ✓ {getSubjectStats(selectedSubject).count} questions ({getSubjectStats(selectedSubject).marks} marks) ready in vault
            </span>
          ) : (
            <span style={{ color: 'var(--amber)', fontSize: 11.5 }}>
              ⚠️ No questions uploaded yet for this subject
            </span>
          )}
          {onActionClick && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={onActionClick}
              style={{ padding: '6px 14px', fontSize: 11.5 }}
            >
              <span>⚡</span> {actionButtonText || `Prepare Exam for ${selectedSubject}`}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

// ── DEPARTMENT SUBMISSIONS TRACKER TAB (CONTROLLER AUDIT CONSOLE) ───────────
