import React, { useState, useEffect, useCallback, useMemo } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

const YEAR_SEM_GROUPS = [
  { year: 'FE', label: 'FE', sems: ['Sem I', 'Sem II'] },
  { year: 'SE', label: 'SE', sems: ['Sem III', 'Sem IV'] },
  { year: 'TE', label: 'TE', sems: ['Sem V', 'Sem VI'] },
  { year: 'BE', label: 'BE', sems: ['Sem VII', 'Sem VIII'] },
];

const ALL_SEMS = ['Sem I', 'Sem II', 'Sem III', 'Sem IV', 'Sem V', 'Sem VI', 'Sem VII', 'Sem VIII'];

const SEM_TO_YEAR = {
  'Sem I': 'FE',
  'Sem II': 'FE',
  'Sem III': 'SE',
  'Sem IV': 'SE',
  'Sem V': 'TE',
  'Sem VI': 'TE',
  'Sem VII': 'BE',
  'Sem VIII': 'BE',
};

const SEM_ALIASES = {
  '1': 'Sem I', i: 'Sem I',
  '2': 'Sem II', ii: 'Sem II',
  '3': 'Sem III', iii: 'Sem III',
  '4': 'Sem IV', iv: 'Sem IV',
  '5': 'Sem V', v: 'Sem V',
  '6': 'Sem VI', vi: 'Sem VI',
  '7': 'Sem VII', vii: 'Sem VII',
  '8': 'Sem VIII', viii: 'Sem VIII',
};

function normalizeSem(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const m = s.match(/^(?:sem(?:ester)?\s*[-:]?\s*)?(i{1,3}|iv|v|vi{0,3}|[1-8])$/i);
  if (m) {
    const key = m[1].toLowerCase();
    if (SEM_ALIASES[key]) return SEM_ALIASES[key];
  }
  return s;
}

function makeAssignKey(deptCode, sem, subjectName) {
  return `${String(deptCode || '').trim().toUpperCase()}||${normalizeSem(sem)}||${String(subjectName || '').trim().toLowerCase()}`;
}

const DEPT_BADGE_STYLES = {
  FE: { bg: '#FEF3C7', fg: '#92400E', border: '#FDE68A' },
  IT: { bg: '#DBEAFE', fg: '#1E40AF', border: '#BFDBFE' },
  COMPS: { bg: '#EDE9FE', fg: '#5B21B6', border: '#DDD6FE' },
  AIDS: { bg: '#DCFCE7', fg: '#166534', border: '#BBF7D0' },
  EXTC: { bg: '#FCE7F3', fg: '#9D174D', border: '#FBCFE8' },
};

function deptBadgeStyle(code) {
  return DEPT_BADGE_STYLES[String(code || '').toUpperCase()] || { bg: '#F1F5F9', fg: '#334155', border: '#CBD5E1' };
}

export default function DepartmentsTab({ serverOnline }) {
  const [departments, setDepartments] = useState([]);
  const [assignments, setAssignments] = useState([]);
  const [teachers, setTeachers] = useState([]);

  // Left panel: department creation & expandable syllabus catalog
  const [deptCode, setDeptCode] = useState('');
  const [deptName, setDeptName] = useState('');
  const [expandedDept, setExpandedDept] = useState(null);
  const [leftSemFilter, setLeftSemFilter] = useState('ALL');
  const [leftCatalogSubjects, setLeftCatalogSubjects] = useState([]);
  const [leftLoadingCatalog, setLeftLoadingCatalog] = useState(false);
  const [leftNewSubj, setLeftNewSubj] = useState({ semester: 'Sem III', subject_code: '', subject_name: '' });

  // Right panel: 4-step cascading teacher scope builder
  const [selectedTeacher, setSelectedTeacher] = useState('');
  const [showCreateTeacher, setShowCreateTeacher] = useState(false);
  const [creatingTeacher, setCreatingTeacher] = useState(false);
  const [newTeacherForm, setNewTeacherForm] = useState({
    username: '',
    full_name: '',
    password: '',
    department_code: 'IT',
    access_valid_until: '',
  });

  const [selectedDepts, setSelectedDepts] = useState([]);
  const [selectedSems, setSelectedSems] = useState([]);
  const [scopeCatalog, setScopeCatalog] = useState([]);
  const [loadingScopeCatalog, setLoadingScopeCatalog] = useState(false);
  const [checkedKeys, setCheckedKeys] = useState(() => new Set());
  const [keyMetaMap, setKeyMetaMap] = useState({});
  const [savingScope, setSavingScope] = useState(false);

  // Inline custom subject creation inside Step 4
  const [inlineSubjTarget, setInlineSubjTarget] = useState(null); // `${dept}||${sem}`
  const [inlineSubjCode, setInlineSubjCode] = useState('');
  const [inlineSubjName, setInlineSubjName] = useState('');

  const loadCore = useCallback(async () => {
    if (!serverOnline) return;
    try {
      const [dRes, aRes, uRes] = await Promise.all([
        api.listInstituteDepartments(),
        api.listTeacherSubjectAssignments(),
        api.listInstituteUsers(),
      ]);
      const depts = dRes.departments || [];
      setDepartments(depts);
      setAssignments(aRes.assignments || []);
      const teacherList = (uRes.users || []).filter(
        u => String(u.role || '').toUpperCase() === 'TEACHER' && u.is_active !== false
      );
      setTeachers(teacherList);
      setSelectedTeacher(prev => {
        if (prev && teacherList.some(t => t.username === prev)) return prev;
        return teacherList[0]?.username || '';
      });
    } catch (err) {
      toast.error(err.message || 'Failed to load governance data');
    }
  }, [serverOnline]);

  useEffect(() => {
    loadCore();
  }, [loadCore]);

  const loadLeftCatalog = useCallback(async (dept, semFilter) => {
    if (!serverOnline || !dept) {
      setLeftCatalogSubjects([]);
      return;
    }
    setLeftLoadingCatalog(true);
    try {
      const sems = semFilter && semFilter !== 'ALL' ? [semFilter] : [];
      const res = await api.listCatalogSubjects([dept], sems);
      setLeftCatalogSubjects(res.subjects || []);
    } catch (err) {
      toast.error(err.message || 'Failed to load department subjects');
    } finally {
      setLeftLoadingCatalog(false);
    }
  }, [serverOnline]);

  useEffect(() => {
    if (expandedDept) {
      loadLeftCatalog(expandedDept, leftSemFilter);
    } else {
      setLeftCatalogSubjects([]);
    }
  }, [expandedDept, leftSemFilter, loadLeftCatalog]);

  const loadScopeCatalog = useCallback(async () => {
    if (!serverOnline || selectedDepts.length === 0 || selectedSems.length === 0) {
      setScopeCatalog([]);
      return;
    }
    setLoadingScopeCatalog(true);
    try {
      const res = await api.listCatalogSubjects(selectedDepts, selectedSems);
      setScopeCatalog(res.subjects || []);
    } catch (err) {
      toast.error(err.message || 'Failed to load curriculum checklist');
    } finally {
      setLoadingScopeCatalog(false);
    }
  }, [serverOnline, selectedDepts, selectedSems]);

  useEffect(() => {
    loadScopeCatalog();
  }, [loadScopeCatalog]);

  // Sync checkedKeys & keyMetaMap whenever teacher, scopeCatalog, or existing assignments change
  useEffect(() => {
    if (!selectedTeacher) {
      setCheckedKeys(new Set());
      setKeyMetaMap({});
      return;
    }
    const teacherRows = assignments.filter(
      a => String(a.username || '').toLowerCase() === selectedTeacher.toLowerCase() && a.is_active !== false
    );
    const meta = {};
    scopeCatalog.forEach(item => {
      const sem = normalizeSem(item.semester);
      const k = makeAssignKey(item.dept_code, sem, item.subject_name);
      meta[k] = { dept_code: item.dept_code, semester: sem, subject_name: item.subject_name };
    });
    const nextChecked = new Set();
    teacherRows.forEach(a => {
      const dc = String(a.dept_code || '').toUpperCase();
      const sem = normalizeSem(a.semester);
      const k = makeAssignKey(dc, sem, a.subject_name);
      if (!meta[k]) {
        meta[k] = { dept_code: dc, semester: sem, subject_name: a.subject_name };
      }
      if (selectedDepts.includes(dc) && selectedSems.includes(sem)) {
        nextChecked.add(k);
      }
    });
    setKeyMetaMap(meta);
    setCheckedKeys(nextChecked);
  }, [selectedTeacher, assignments, scopeCatalog, selectedDepts, selectedSems]);

  const handleTeacherChange = (uname) => {
    setSelectedTeacher(uname);
    if (!uname) return;
    const tRows = assignments.filter(
      a => String(a.username || '').toLowerCase() === uname.toLowerCase() && a.is_active !== false
    );
    if (tRows.length > 0) {
      const depts = Array.from(new Set(tRows.map(r => String(r.dept_code || '').toUpperCase()).filter(Boolean)));
      const sems = Array.from(new Set(tRows.map(r => normalizeSem(r.semester)).filter(Boolean)));
      setSelectedDepts(depts);
      setSelectedSems(sems);
    }
  };

  // Left Panel handlers
  const handleAddDept = async (e) => {
    e.preventDefault();
    try {
      const code = deptCode.trim().toUpperCase();
      await api.upsertInstituteDepartment({ dept_code: code, dept_name: deptName.trim(), is_active: true });
      toast.success(`Saved department ${code}`);
      setDeptCode('');
      setDeptName('');
      await loadCore();
    } catch (err) {
      toast.error(err.message || 'Department save failed');
    }
  };

  const handleDeleteDept = async (code) => {
    try {
      await api.deleteInstituteDepartment(code);
      toast.success(`Deleted department ${code}`);
      if (expandedDept === code) setExpandedDept(null);
      await loadCore();
    } catch (err) {
      toast.error(err.message || 'Department delete failed');
    }
  };

  const handleToggleManageDept = (code) => {
    if (expandedDept === code) {
      setExpandedDept(null);
      return;
    }
    setExpandedDept(code);
    const defaultSem = code === 'FE' ? 'Sem I' : 'Sem III';
    setLeftSemFilter('ALL');
    setLeftNewSubj({ semester: defaultSem, subject_code: '', subject_name: '' });
  };

  const handleLeftAddSubject = async (e) => {
    e.preventDefault();
    if (!expandedDept) return;
    try {
      await api.createCatalogSubject({
        dept_code: expandedDept,
        semester: leftNewSubj.semester,
        year_label: SEM_TO_YEAR[leftNewSubj.semester] || 'FE',
        subject_code: leftNewSubj.subject_code.trim() || null,
        subject_name: leftNewSubj.subject_name.trim(),
      });
      toast.success(`Added '${leftNewSubj.subject_name.trim()}' to ${expandedDept} (${leftNewSubj.semester})`);
      setLeftNewSubj(prev => ({ ...prev, subject_code: '', subject_name: '' }));
      await Promise.all([loadLeftCatalog(expandedDept, leftSemFilter), loadScopeCatalog()]);
    } catch (err) {
      toast.error(err.message || 'Failed to add subject');
    }
  };

  const handleDeleteCatalogSubject = async (subjectId, name) => {
    try {
      await api.deleteCatalogSubject(subjectId);
      toast.success(`Removed '${name}' from catalog`);
      await Promise.all([
        expandedDept ? loadLeftCatalog(expandedDept, leftSemFilter) : Promise.resolve(),
        loadScopeCatalog(),
      ]);
    } catch (err) {
      toast.error(err.message || 'Failed to delete subject');
    }
  };

  // Right Panel: Step 1 inline teacher creation
  const handleCreateTeacher = async (e) => {
    e.preventDefault();
    setCreatingTeacher(true);
    try {
      const uname = newTeacherForm.username.trim().toLowerCase();
      const payload = {
        username: uname,
        full_name: newTeacherForm.full_name.trim(),
        role: 'TEACHER',
        department_code: newTeacherForm.department_code || 'IT',
        password: newTeacherForm.password,
        access_valid_until: newTeacherForm.access_valid_until
          ? new Date(newTeacherForm.access_valid_until).toISOString()
          : null,
      };
      await api.provisionInstituteUser(payload);
      toast.success(`Teacher @${uname} created & selected`);
      setNewTeacherForm({ username: '', full_name: '', password: '', department_code: 'IT', access_valid_until: '' });
      setShowCreateTeacher(false);
      await loadCore();
      setSelectedTeacher(uname);
      if (payload.department_code && !selectedDepts.includes(payload.department_code)) {
        setSelectedDepts(prev => [...prev, payload.department_code]);
      }
    } catch (err) {
      toast.error(err.message || 'Teacher creation failed');
    } finally {
      setCreatingTeacher(false);
    }
  };

  // Step 2 & 3 toggles
  const toggleDeptChip = (code) => {
    setSelectedDepts(prev => (prev.includes(code) ? prev.filter(c => c !== code) : [...prev, code]));
  };

  const toggleSemPill = (sem) => {
    setSelectedSems(prev => (prev.includes(sem) ? prev.filter(s => s !== sem) : [...prev, sem]));
  };

  const toggleYearGroup = (sems) => {
    const allSelected = sems.every(s => selectedSems.includes(s));
    if (allSelected) {
      setSelectedSems(prev => prev.filter(s => !sems.includes(s)));
    } else {
      setSelectedSems(prev => Array.from(new Set([...prev, ...sems])));
    }
  };

  // Group Step 4 subjects by (dept_code, semester)
  const groupedStep4 = useMemo(() => {
    const groups = new Map();

    // First insert groups from catalog results
    scopeCatalog.forEach(item => {
      const dc = String(item.dept_code || '').toUpperCase();
      const sem = normalizeSem(item.semester);
      const gk = `${dc}||${sem}`;
      if (!groups.has(gk)) {
        groups.set(gk, {
          key: gk,
          dept_code: dc,
          semester: sem,
          year_label: item.year_label || SEM_TO_YEAR[sem] || 'FE',
          items: [],
        });
      }
      groups.get(gk).items.push(item);
    });

    // Also include existing custom-assigned subjects within selectedDepts × selectedSems even if deleted from catalog
    if (selectedTeacher) {
      assignments
        .filter(a => String(a.username || '').toLowerCase() === selectedTeacher.toLowerCase() && a.is_active !== false)
        .forEach(a => {
          const dc = String(a.dept_code || '').toUpperCase();
          const sem = normalizeSem(a.semester);
          if (!selectedDepts.includes(dc) || !selectedSems.includes(sem)) return;
          const gk = `${dc}||${sem}`;
          if (!groups.has(gk)) {
            groups.set(gk, {
              key: gk,
              dept_code: dc,
              semester: sem,
              year_label: SEM_TO_YEAR[sem] || 'FE',
              items: [],
            });
          }
          const grp = groups.get(gk);
          if (!grp.items.some(i => String(i.subject_name || '').toLowerCase() === String(a.subject_name || '').toLowerCase())) {
            grp.items.push({
              id: `ASSIGN-${a.id}`,
              dept_code: dc,
              semester: sem,
              year_label: SEM_TO_YEAR[sem] || 'FE',
              subject_code: null,
              subject_name: a.subject_name,
            });
          }
        });
    }

    // Ensure every selected department without ANY matching group gets at least a target slot for its first selected semester (so custom subjects can be added to brand-new departments)
    selectedDepts.forEach(dc => {
      const hasAnyForDept = Array.from(groups.values()).some(g => g.dept_code === dc);
      if (!hasAnyForDept && selectedSems.length > 0) {
        const sem = dc === 'FE'
          ? (selectedSems.find(s => s === 'Sem I' || s === 'Sem II') || selectedSems[0])
          : (selectedSems.find(s => s !== 'Sem I' && s !== 'Sem II') || selectedSems[0]);
        const gk = `${dc}||${sem}`;
        groups.set(gk, {
          key: gk,
          dept_code: dc,
          semester: sem,
          year_label: SEM_TO_YEAR[sem] || 'FE',
          items: [],
        });
      }
    });

    return Array.from(groups.values()).sort((a, b) => {
      if (a.dept_code !== b.dept_code) return a.dept_code.localeCompare(b.dept_code);
      return ALL_SEMS.indexOf(a.semester) - ALL_SEMS.indexOf(b.semester);
    });
  }, [scopeCatalog, selectedTeacher, assignments, selectedDepts, selectedSems]);

  const toggleSubjectCheck = (deptCode, sem, subjectName) => {
    const k = makeAssignKey(deptCode, sem, subjectName);
    setKeyMetaMap(prev => ({
      ...prev,
      [k]: { dept_code: deptCode, semester: sem, subject_name: subjectName },
    }));
    setCheckedKeys(prev => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  };

  const selectAllInGroup = (grp, checked) => {
    setCheckedKeys(prev => {
      const next = new Set(prev);
      grp.items.forEach(item => {
        const k = makeAssignKey(grp.dept_code, grp.semester, item.subject_name);
        if (checked) next.add(k);
        else next.delete(k);
      });
      return next;
    });
  };

  const handleInlineAddSubject = async (e, dept, sem) => {
    e.preventDefault();
    const sname = inlineSubjName.trim();
    if (!sname) return;
    try {
      const res = await api.createCatalogSubject({
        dept_code: dept,
        semester: sem,
        year_label: SEM_TO_YEAR[sem] || 'FE',
        subject_code: inlineSubjCode.trim() || null,
        subject_name: sname,
      });
      const created = res.subject;
      const k = makeAssignKey(dept, sem, created.subject_name);
      setScopeCatalog(prev => [...prev, created]);
      setKeyMetaMap(prev => ({ ...prev, [k]: { dept_code: dept, semester: sem, subject_name: created.subject_name } }));
      setCheckedKeys(prev => {
        const next = new Set(prev);
        next.add(k);
        return next;
      });
      setInlineSubjTarget(null);
      setInlineSubjCode('');
      setInlineSubjName('');
      toast.success(`Added & selected '${created.subject_name}'`);
      if (expandedDept === dept) {
        loadLeftCatalog(dept, leftSemFilter);
      }
    } catch (err) {
      toast.error(err.message || 'Could not add custom subject');
    }
  };

  const handleSaveTeacherScope = async () => {
    if (!selectedTeacher) {
      toast.error('Select or create a teacher first.');
      return;
    }
    if (selectedDepts.length === 0 || selectedSems.length === 0) {
      toast.error('Select at least one department and one semester.');
      return;
    }
    setSavingScope(true);
    try {
      const selectedScopes = [];
      selectedDepts.forEach(dc => {
        selectedSems.forEach(sem => {
          selectedScopes.push({ dept_code: dc, semester: sem });
        });
      });

      const selectedAssignments = [];
      checkedKeys.forEach(k => {
        const meta = keyMetaMap[k];
        if (!meta) return;
        if (selectedDepts.includes(meta.dept_code) && selectedSems.includes(normalizeSem(meta.semester))) {
          selectedAssignments.push({
            dept_code: meta.dept_code,
            semester: normalizeSem(meta.semester),
            subject_name: meta.subject_name,
          });
        }
      });

      const res = await api.bulkSaveTeacherSubjectAssignments({
        username: selectedTeacher,
        assignments: selectedAssignments,
        replace_for_selected_scopes: true,
        selected_scopes: selectedScopes,
      });
      toast.success(
        `Saved scope for @${selectedTeacher}: ${res.total_active_assignments} active subject(s)`
      );
      await loadCore();
    } catch (err) {
      toast.error(err.message || 'Failed to save teacher subject scope');
    } finally {
      setSavingScope(false);
    }
  };

  const handleDeleteAssignment = async (id) => {
    try {
      await api.deleteTeacherSubjectAssignment(id);
      toast.success('Removed subject assignment');
      await loadCore();
    } catch (err) {
      toast.error(err.message || 'Failed removing assignment');
    }
  };

  const handleEditTeacherMatrix = (uname, rows) => {
    setSelectedTeacher(uname);
    const depts = Array.from(new Set(rows.map(r => String(r.dept_code || '').toUpperCase()).filter(Boolean)));
    const sems = Array.from(new Set(rows.map(r => normalizeSem(r.semester)).filter(Boolean)));
    setSelectedDepts(depts);
    setSelectedSems(sems);
    toast.success(`Loaded @${uname}'s scope into builder`);
  };

  // Matrix grouped by teacher
  const teacherMatrix = useMemo(() => {
    const map = new Map();
    assignments.forEach(a => {
      const uname = String(a.username || '').toLowerCase();
      if (!uname) return;
      if (!map.has(uname)) {
        const tObj = teachers.find(t => String(t.username || '').toLowerCase() === uname);
        map.set(uname, {
          username: uname,
          full_name: tObj?.full_name || uname,
          department_code: tObj?.department_code || '',
          rows: [],
        });
      }
      map.get(uname).rows.push(a);
    });
    return Array.from(map.values()).sort((a, b) => a.username.localeCompare(b.username));
  }, [assignments, teachers]);

  // Live selection summary for Step 4
  const selectedSummary = useMemo(() => {
    const chosen = [];
    checkedKeys.forEach(k => {
      const meta = keyMetaMap[k];
      if (meta && selectedDepts.includes(meta.dept_code) && selectedSems.includes(normalizeSem(meta.semester))) {
        chosen.push(meta);
      }
    });
    const scopeLabels = Array.from(
      new Set(chosen.map(c => `${c.dept_code} • ${normalizeSem(c.semester)}`))
    );
    return {
      count: chosen.length,
      deptCount: new Set(chosen.map(c => c.dept_code)).size,
      scopePreview: scopeLabels.slice(0, 4).join(', ') + (scopeLabels.length > 4 ? ` +${scopeLabels.length - 4} more` : ''),
    };
  }, [checkedKeys, keyMetaMap, selectedDepts, selectedSems]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Main Two-Column Workspace */}
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(320px, 0.92fr) minmax(420px, 1.38fr)', gap: 18, alignItems: 'start' }}>
        {/* LEFT PANEL: Departments & Semester Subject Catalog */}
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
              🏛️ Departments & Subject Catalog
            </h3>
            <span style={{ fontSize: 11.5, color: '#64748B', fontWeight: 700 }}>
              {departments.length} Branches
            </span>
          </div>

          <form onSubmit={handleAddDept} style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <input
              className="inp"
              style={{ width: 92 }}
              placeholder="Code (IT)"
              value={deptCode}
              onChange={e => setDeptCode(e.target.value)}
              required
            />
            <input
              className="inp"
              style={{ flex: 1, minWidth: 150 }}
              placeholder="Department Full Name"
              value={deptName}
              onChange={e => setDeptName(e.target.value)}
              required
            />
            <button
              type="submit"
              className="btn btn-primary"
              style={{ background: '#1E3A8A', color: '#FFFFFF', fontSize: 12, fontWeight: 800, padding: '7px 14px', borderRadius: 8 }}
            >
              + Save
            </button>
          </form>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {departments.map(d => {
              const isExpanded = expandedDept === d.dept_code;
              return (
                <div
                  key={d.dept_code}
                  style={{
                    background: isExpanded ? '#EFF6FF' : '#F8FAFC',
                    border: `1px solid ${isExpanded ? '#93C5FD' : '#E2E8F0'}`,
                    borderRadius: 12,
                    overflow: 'hidden',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '9px 12px', gap: 8 }}>
                    <div style={{ minWidth: 0 }}>
                      <span style={{ fontWeight: 800, color: '#1E3A8A', marginRight: 8, fontSize: 13 }}>{d.dept_code}</span>
                      <span style={{ fontSize: 12.5, color: '#334155', fontWeight: 600 }}>{d.dept_name}</span>
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                      <button
                        type="button"
                        onClick={() => handleToggleManageDept(d.dept_code)}
                        style={{
                          padding: '4px 10px',
                          borderRadius: 7,
                          border: `1px solid ${isExpanded ? '#1D4ED8' : '#CBD5E1'}`,
                          background: isExpanded ? '#1E3A8A' : '#FFFFFF',
                          color: isExpanded ? '#FFFFFF' : '#1E3A8A',
                          fontSize: 11,
                          fontWeight: 700,
                          cursor: 'pointer',
                        }}
                      >
                        {isExpanded ? 'Hide Catalog' : 'Manage Subjects'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteDept(d.dept_code)}
                        style={{
                          padding: '4px 9px',
                          borderRadius: 7,
                          border: '1px solid #FECACA',
                          background: '#FEF2F2',
                          color: '#DC2626',
                          fontSize: 11,
                          fontWeight: 700,
                          cursor: 'pointer',
                        }}
                      >
                        Remove
                      </button>
                    </div>
                  </div>

                  {isExpanded && (
                    <div style={{ background: '#FFFFFF', borderTop: '1px solid #BFDBFE', padding: '12px', display: 'flex', flexDirection: 'column', gap: 10 }}>
                      {/* Semester Filter Strip */}
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {['ALL', ...ALL_SEMS].map(sem => {
                          const active = leftSemFilter === sem;
                          return (
                            <button
                              key={sem}
                              type="button"
                              onClick={() => setLeftSemFilter(sem)}
                              style={{
                                padding: '3px 8px',
                                borderRadius: 999,
                                fontSize: 10.5,
                                fontWeight: 700,
                                border: `1px solid ${active ? '#1E3A8A' : '#CBD5E1'}`,
                                background: active ? '#1E3A8A' : '#F8FAFC',
                                color: active ? '#FFFFFF' : '#475569',
                                cursor: 'pointer',
                              }}
                            >
                              {sem}
                            </button>
                          );
                        })}
                      </div>

                      {/* Subject List */}
                      <div style={{ maxHeight: 220, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 5 }}>
                        {leftLoadingCatalog ? (
                          <div style={{ fontSize: 12, color: '#64748B', padding: 6 }}>Loading subjects...</div>
                        ) : leftCatalogSubjects.length === 0 ? (
                          <div style={{ fontSize: 12, color: '#94A3B8', padding: 6 }}>
                            No catalog subjects in {d.dept_code} {leftSemFilter !== 'ALL' ? `(${leftSemFilter})` : ''}. Add one below.
                          </div>
                        ) : (
                          leftCatalogSubjects.map(s => (
                            <div
                              key={s.id}
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                alignItems: 'center',
                                padding: '6px 9px',
                                borderRadius: 8,
                                background: '#F8FAFC',
                                border: '1px solid #E2E8F0',
                                gap: 8,
                              }}
                            >
                              <div style={{ fontSize: 12, color: '#0F172A', fontWeight: 600 }}>
                                <span style={{ color: '#1E3A8A', fontWeight: 800, marginRight: 6, fontSize: 11 }}>
                                  [{s.semester}]
                                </span>
                                {s.subject_code && (
                                  <span style={{ color: '#64748B', fontFamily: 'monospace', marginRight: 6, fontSize: 11 }}>
                                    {s.subject_code}
                                  </span>
                                )}
                                {s.subject_name}
                              </div>
                              <button
                                type="button"
                                onClick={() => handleDeleteCatalogSubject(s.id, s.subject_name)}
                                style={{
                                  border: 'none',
                                  background: 'transparent',
                                  color: '#DC2626',
                                  fontWeight: 800,
                                  fontSize: 13,
                                  cursor: 'pointer',
                                  padding: '0 4px',
                                }}
                                title="Delete catalog subject"
                              >
                                ×
                              </button>
                            </div>
                          ))
                        )}
                      </div>

                      {/* Inline Add Subject Form */}
                      <form
                        onSubmit={handleLeftAddSubject}
                        style={{ display: 'flex', gap: 6, flexWrap: 'wrap', paddingTop: 6, borderTop: '1px dashed #E2E8F0' }}
                      >
                        <select
                          className="inp"
                          style={{ width: 96, fontSize: 11.5 }}
                          value={leftNewSubj.semester}
                          onChange={e => setLeftNewSubj(p => ({ ...p, semester: e.target.value }))}
                        >
                          {ALL_SEMS.map(s => <option key={s} value={s}>{s} ({SEM_TO_YEAR[s]})</option>)}
                        </select>
                        <input
                          className="inp"
                          style={{ width: 82, fontSize: 11.5 }}
                          placeholder="Code"
                          value={leftNewSubj.subject_code}
                          onChange={e => setLeftNewSubj(p => ({ ...p, subject_code: e.target.value }))}
                        />
                        <input
                          className="inp"
                          style={{ flex: 1, minWidth: 130, fontSize: 11.5 }}
                          placeholder="New Subject Name"
                          value={leftNewSubj.subject_name}
                          onChange={e => setLeftNewSubj(p => ({ ...p, subject_name: e.target.value }))}
                          required
                        />
                        <button
                          type="submit"
                          style={{
                            padding: '6px 11px',
                            borderRadius: 7,
                            border: 'none',
                            background: '#0F766E',
                            color: '#FFFFFF',
                            fontSize: 11.5,
                            fontWeight: 800,
                            cursor: 'pointer',
                          }}
                        >
                          + Add Subject
                        </button>
                      </form>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* RIGHT PANEL: Teacher Provisioning & 4-Step Cascading Subject Scope */}
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
              📚 Teacher Provisioning & Cascading Subject Scope
            </h3>
            <p style={{ margin: '4px 0 0', fontSize: 12, color: '#64748B' }}>
              Assign teachers across multiple engineering branches and years/semesters in one workflow.
            </p>
          </div>

          {/* STEP 1: Select or Create Teacher */}
          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 800, color: '#1E3A8A', letterSpacing: 0.3 }}>
                STEP 1 · SELECT OR CREATE TEACHER
              </span>
              <button
                type="button"
                onClick={() => setShowCreateTeacher(v => !v)}
                style={{
                  padding: '5px 11px',
                  borderRadius: 8,
                  border: '1px solid #1E3A8A',
                  background: showCreateTeacher ? '#1E3A8A' : '#FFFFFF',
                  color: showCreateTeacher ? '#FFFFFF' : '#1E3A8A',
                  fontSize: 11.5,
                  fontWeight: 800,
                  cursor: 'pointer',
                }}
              >
                {showCreateTeacher ? 'Close Form' : '+ Create New Teacher'}
              </button>
            </div>

            <select
              className="inp"
              value={selectedTeacher}
              onChange={e => handleTeacherChange(e.target.value)}
            >
              <option value="">-- Select Active Teacher ({teachers.length}) --</option>
              {teachers.map(t => (
                <option key={t.username} value={t.username}>
                  {t.full_name} (@{t.username}) — {t.department_code || 'GEN'}
                </option>
              ))}
            </select>

            {showCreateTeacher && (
              <form
                onSubmit={handleCreateTeacher}
                style={{
                  background: '#FFFFFF',
                  border: '1px solid #BFDBFE',
                  borderRadius: 10,
                  padding: '12px',
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
                  gap: 8,
                }}
              >
                <input
                  className="inp"
                  placeholder="Username (e.g. prof_sharma)"
                  value={newTeacherForm.username}
                  onChange={e => setNewTeacherForm(p => ({ ...p, username: e.target.value }))}
                  required
                />
                <input
                  className="inp"
                  placeholder="Full Name (Prof. R. Sharma)"
                  value={newTeacherForm.full_name}
                  onChange={e => setNewTeacherForm(p => ({ ...p, full_name: e.target.value }))}
                  required
                />
                <input
                  className="inp"
                  type="password"
                  placeholder="Initial Password"
                  value={newTeacherForm.password}
                  onChange={e => setNewTeacherForm(p => ({ ...p, password: e.target.value }))}
                  required
                />
                <select
                  className="inp"
                  value={newTeacherForm.department_code}
                  onChange={e => setNewTeacherForm(p => ({ ...p, department_code: e.target.value }))}
                >
                  {departments.map(d => (
                    <option key={d.dept_code} value={d.dept_code}>Primary Dept: {d.dept_code}</option>
                  ))}
                </select>
                <input
                  className="inp"
                  type="datetime-local"
                  title="Optional Access Valid Until"
                  value={newTeacherForm.access_valid_until}
                  onChange={e => setNewTeacherForm(p => ({ ...p, access_valid_until: e.target.value }))}
                />
                <button
                  type="submit"
                  disabled={creatingTeacher}
                  style={{
                    padding: '7px 12px',
                    borderRadius: 8,
                    border: 'none',
                    background: '#0F766E',
                    color: '#FFFFFF',
                    fontSize: 12,
                    fontWeight: 800,
                    cursor: 'pointer',
                  }}
                >
                  {creatingTeacher ? 'Provisioning...' : 'Create & Select Teacher'}
                </button>
              </form>
            )}
          </div>

          {/* STEP 2: Multi-Select Departments */}
          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 12, fontWeight: 800, color: '#1E3A8A' }}>
                STEP 2 · DEPARTMENTS / BRANCHES (MULTI-SELECT)
              </span>
              <div style={{ display: 'flex', gap: 8, fontSize: 11 }}>
                <button
                  type="button"
                  onClick={() => setSelectedDepts(departments.map(d => d.dept_code))}
                  style={{ border: 'none', background: 'transparent', color: '#1D4ED8', fontWeight: 700, cursor: 'pointer' }}
                >
                  Select All
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedDepts([])}
                  style={{ border: 'none', background: 'transparent', color: '#64748B', fontWeight: 700, cursor: 'pointer' }}
                >
                  Clear
                </button>
              </div>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
              {departments.map(d => {
                const active = selectedDepts.includes(d.dept_code);
                return (
                  <button
                    key={d.dept_code}
                    type="button"
                    onClick={() => toggleDeptChip(d.dept_code)}
                    style={{
                      padding: '6px 12px',
                      borderRadius: 999,
                      border: `1px solid ${active ? '#1E3A8A' : '#CBD5E1'}`,
                      background: active ? '#1E3A8A' : '#FFFFFF',
                      color: active ? '#FFFFFF' : '#334155',
                      fontSize: 12,
                      fontWeight: 800,
                      cursor: 'pointer',
                    }}
                    title={d.dept_name}
                  >
                    {active ? '✓ ' : ''}{d.dept_code}
                  </button>
                );
              })}
            </div>
          </div>

          {/* STEP 3: Multi-Select Years & Semesters */}
          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 12, fontWeight: 800, color: '#1E3A8A' }}>
                STEP 3 · YEARS & SEMESTERS (MULTI-SELECT)
              </span>
              <div style={{ display: 'flex', gap: 8, fontSize: 11 }}>
                <button
                  type="button"
                  onClick={() => setSelectedSems([...ALL_SEMS])}
                  style={{ border: 'none', background: 'transparent', color: '#1D4ED8', fontWeight: 700, cursor: 'pointer' }}
                >
                  Select All
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedSems([])}
                  style={{ border: 'none', background: 'transparent', color: '#64748B', fontWeight: 700, cursor: 'pointer' }}
                >
                  Clear
                </button>
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: 8 }}>
              {YEAR_SEM_GROUPS.map(g => {
                const yearAll = g.sems.every(s => selectedSems.includes(s));
                return (
                  <div
                    key={g.year}
                    style={{
                      background: '#FFFFFF',
                      border: '1px solid #E2E8F0',
                      borderRadius: 10,
                      padding: '8px 10px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 6,
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => toggleYearGroup(g.sems)}
                      style={{
                        textAlign: 'left',
                        border: 'none',
                        background: 'transparent',
                        padding: 0,
                        fontSize: 11,
                        fontWeight: 800,
                        color: yearAll ? '#1E3A8A' : '#475569',
                        cursor: 'pointer',
                      }}
                    >
                      {g.label} ({g.sems[0].replace('Sem ', '')}–{g.sems[1].replace('Sem ', '')})
                    </button>
                    <div style={{ display: 'flex', gap: 6 }}>
                      {g.sems.map(sem => {
                        const active = selectedSems.includes(sem);
                        return (
                          <button
                            key={sem}
                            type="button"
                            onClick={() => toggleSemPill(sem)}
                            style={{
                              flex: 1,
                              padding: '5px 8px',
                              borderRadius: 7,
                              border: `1px solid ${active ? '#0F766E' : '#CBD5E1'}`,
                              background: active ? '#0F766E' : '#F8FAFC',
                              color: active ? '#FFFFFF' : '#334155',
                              fontSize: 11.5,
                              fontWeight: 700,
                              cursor: 'pointer',
                            }}
                          >
                            {sem}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* STEP 4: Dynamic Subjects Checklist */}
          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 800, color: '#1E3A8A' }}>
                STEP 4 · SUBJECTS CHECKLIST
              </span>
              {selectedDepts.length > 0 && selectedSems.length > 0 && (
                <span style={{ fontSize: 11, color: '#475569', fontWeight: 600 }}>
                  {loadingScopeCatalog ? 'Refreshing syllabus...' : `${groupedStep4.length} group(s) loaded`}
                </span>
              )}
            </div>

            {!selectedTeacher ? (
              <div style={{ fontSize: 12.5, color: '#64748B', padding: '10px 4px' }}>
                Select or create a teacher in Step 1 to assign subjects.
              </div>
            ) : selectedDepts.length === 0 || selectedSems.length === 0 ? (
              <div style={{ fontSize: 12.5, color: '#64748B', padding: '10px 4px' }}>
                Choose one or more <strong>Departments</strong> (Step 2) and <strong>Semesters</strong> (Step 3) to load matching syllabus subjects.
              </div>
            ) : groupedStep4.length === 0 ? (
              <div style={{ fontSize: 12.5, color: '#64748B', padding: '10px 4px' }}>
                No subjects found for the selected department and semester filters.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxHeight: 340, overflowY: 'auto' }}>
                {groupedStep4.map(grp => {
                  const bs = deptBadgeStyle(grp.dept_code);
                  const allChecked = grp.items.length > 0 && grp.items.every(i =>
                    checkedKeys.has(makeAssignKey(grp.dept_code, grp.semester, i.subject_name))
                  );
                  const isAddingInline = inlineSubjTarget === grp.key;
                  return (
                    <div
                      key={grp.key}
                      style={{
                        background: '#FFFFFF',
                        border: '1px solid #CBD5E1',
                        borderRadius: 10,
                        padding: '10px 12px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                          <span
                            style={{
                              padding: '2px 8px',
                              borderRadius: 999,
                              fontSize: 11,
                              fontWeight: 800,
                              background: bs.bg,
                              color: bs.fg,
                              border: `1px solid ${bs.border}`,
                            }}
                          >
                            {grp.dept_code}
                          </span>
                          <span style={{ fontSize: 12.5, fontWeight: 800, color: '#0F172A' }}>
                            {grp.semester} ({grp.year_label})
                          </span>
                        </div>
                        <div style={{ display: 'flex', gap: 8, fontSize: 11 }}>
                          {grp.items.length > 0 && (
                            <button
                              type="button"
                              onClick={() => selectAllInGroup(grp, !allChecked)}
                              style={{ border: 'none', background: 'transparent', color: '#1D4ED8', fontWeight: 700, cursor: 'pointer' }}
                            >
                              {allChecked ? 'Clear Group' : 'Select All'}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => {
                              setInlineSubjTarget(isAddingInline ? null : grp.key);
                              setInlineSubjCode('');
                              setInlineSubjName('');
                            }}
                            style={{ border: 'none', background: 'transparent', color: '#0F766E', fontWeight: 800, cursor: 'pointer' }}
                          >
                            {isAddingInline ? 'Cancel' : '+ Add Custom Subject'}
                          </button>
                        </div>
                      </div>

                      {grp.items.length === 0 ? (
                        <div style={{ fontSize: 11.5, color: '#94A3B8' }}>
                          No catalog subjects in {grp.dept_code} ({grp.semester}) yet. Click <strong>+ Add Custom Subject</strong> above.
                        </div>
                      ) : (
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 6 }}>
                          {grp.items.map(item => {
                            const k = makeAssignKey(grp.dept_code, grp.semester, item.subject_name);
                            const isChecked = checkedKeys.has(k);
                            return (
                              <label
                                key={k}
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: 8,
                                  padding: '6px 9px',
                                  borderRadius: 8,
                                  border: `1px solid ${isChecked ? '#0F766E' : '#E2E8F0'}`,
                                  background: isChecked ? '#F0FDFA' : '#F8FAFC',
                                  cursor: 'pointer',
                                  fontSize: 12,
                                  fontWeight: isChecked ? 700 : 600,
                                  color: '#0F172A',
                                }}
                              >
                                <input
                                  type="checkbox"
                                  checked={isChecked}
                                  onChange={() => toggleSubjectCheck(grp.dept_code, grp.semester, item.subject_name)}
                                />
                                <span>
                                  {item.subject_code && (
                                    <span style={{ color: '#64748B', fontFamily: 'monospace', fontSize: 10.5, marginRight: 5 }}>
                                      {item.subject_code}
                                    </span>
                                  )}
                                  {item.subject_name}
                                </span>
                              </label>
                            );
                          })}
                        </div>
                      )}

                      {isAddingInline && (
                        <form
                          onSubmit={e => handleInlineAddSubject(e, grp.dept_code, grp.semester)}
                          style={{ display: 'flex', gap: 6, flexWrap: 'wrap', paddingTop: 4 }}
                        >
                          <input
                            className="inp"
                            style={{ width: 90, fontSize: 11.5 }}
                            placeholder="Code (opt)"
                            value={inlineSubjCode}
                            onChange={e => setInlineSubjCode(e.target.value)}
                          />
                          <input
                            className="inp"
                            style={{ flex: 1, minWidth: 160, fontSize: 11.5 }}
                            placeholder={`New subject for ${grp.dept_code} ${grp.semester}`}
                            value={inlineSubjName}
                            onChange={e => setInlineSubjName(e.target.value)}
                            required
                          />
                          <button
                            type="submit"
                            style={{
                              padding: '5px 11px',
                              borderRadius: 7,
                              border: 'none',
                              background: '#0F766E',
                              color: '#FFFFFF',
                              fontSize: 11.5,
                              fontWeight: 800,
                              cursor: 'pointer',
                            }}
                          >
                            Save & Check
                          </button>
                        </form>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            {/* Selection Summary + Save Action */}
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: 10,
                paddingTop: 10,
                borderTop: '1px solid #E2E8F0',
              }}
            >
              <div style={{ fontSize: 12, color: '#334155', fontWeight: 600 }}>
                {selectedDepts.length > 0 && selectedSems.length > 0 ? (
                  <>
                    Selected: <strong>{selectedSummary.count}</strong> subject(s) across{' '}
                    <strong>{selectedSummary.deptCount}</strong> dept(s)
                    {selectedSummary.scopePreview ? ` (${selectedSummary.scopePreview})` : ''}
                  </>
                ) : (
                  'Select teacher, departments, and semesters to configure scope'
                )}
              </div>
              <button
                type="button"
                disabled={savingScope || !selectedTeacher || selectedDepts.length === 0 || selectedSems.length === 0}
                onClick={handleSaveTeacherScope}
                style={{
                  padding: '9px 18px',
                  borderRadius: 9,
                  border: 'none',
                  background: savingScope || !selectedTeacher || selectedDepts.length === 0 || selectedSems.length === 0
                    ? '#94A3B8'
                    : '#1E3A8A',
                  color: '#FFFFFF',
                  fontSize: 12.5,
                  fontWeight: 800,
                  cursor: savingScope ? 'wait' : 'pointer',
                }}
              >
                {savingScope ? 'Saving Scope...' : 'Save Teacher Subject Scope'}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* BOTTOM SECTION: Active Teacher Scope Matrix (Grouped by Teacher) */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
            🗂️ Active Teacher Scope Matrix (Grouped by Teacher)
          </h3>
          <span style={{ fontSize: 12, color: '#64748B', fontWeight: 700 }}>
            {teacherMatrix.length} Teacher(s) • {assignments.length} Active Assignment(s)
          </span>
        </div>

        {teacherMatrix.length === 0 ? (
          <div style={{ fontSize: 12.5, color: '#94A3B8', padding: '10px 2px' }}>
            No teacher subject scopes configured yet (teachers without explicit assignments can upload to legacy demo subjects until scoped).
          </div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 12 }}>
            {teacherMatrix.map(entry => (
              <div
                key={entry.username}
                style={{
                  background: '#F8FAFC',
                  border: '1px solid #E2E8F0',
                  borderRadius: 12,
                  padding: '12px 14px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 9,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <div>
                    <div style={{ fontSize: 13.5, fontWeight: 800, color: '#0F172A' }}>
                      {entry.full_name}{' '}
                      <span style={{ fontSize: 12, fontWeight: 700, color: '#1E3A8A' }}>@{entry.username}</span>
                    </div>
                    <div style={{ fontSize: 11, color: '#64748B', fontWeight: 600 }}>
                      {entry.rows.length} assigned subject(s) across{' '}
                      {new Set(entry.rows.map(r => r.dept_code)).size} dept(s)
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleEditTeacherMatrix(entry.username, entry.rows)}
                    style={{
                      padding: '5px 11px',
                      borderRadius: 8,
                      border: '1px solid #BFDBFE',
                      background: '#EFF6FF',
                      color: '#1D4ED8',
                      fontSize: 11.5,
                      fontWeight: 800,
                      cursor: 'pointer',
                    }}
                  >
                    Edit Scope
                  </button>
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {entry.rows.map(r => {
                    const bs = deptBadgeStyle(r.dept_code);
                    return (
                      <span
                        key={r.id}
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 6,
                          padding: '4px 9px',
                          borderRadius: 999,
                          fontSize: 11.5,
                          fontWeight: 700,
                          background: bs.bg,
                          color: bs.fg,
                          border: `1px solid ${bs.border}`,
                        }}
                      >
                        <span>
                          {r.dept_code} • {normalizeSem(r.semester)} • {r.subject_name}
                        </span>
                        <button
                          type="button"
                          onClick={() => handleDeleteAssignment(r.id)}
                          style={{
                            border: 'none',
                            background: 'transparent',
                            color: bs.fg,
                            fontWeight: 900,
                            fontSize: 13,
                            lineHeight: 1,
                            cursor: 'pointer',
                            padding: 0,
                          }}
                          title="Revoke subject assignment"
                        >
                          ×
                        </button>
                      </span>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
