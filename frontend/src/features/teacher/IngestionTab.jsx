import React, { useState, useEffect, useRef, useMemo } from 'react';
import toast from 'react-hot-toast';
import { api, getTeacherToken } from '../../shared/api';
import { sanitizeDataImageUrl } from '../../shared/security/sanitize';
import { PRESET_FACULTY, ExtractionProgressBar, sleep } from '../../shared/ui/CommonUi';
import { ApiErrorAlert, StatusPill } from '../../shared/ui/FeedbackUi';
import { normalizeThrownError } from '../../shared/api/errorMapper';

export default function IngestionTab({
  addLog,
  refreshVault,
  serverOnline,
  teacherUser,
  controllerSubject,
  setControllerSubject,
  controllerDept,
  vaultStats,
  onVaultSuccess,
  onGoToBlueprint
}) {
  const [pin, setPin] = useState('');
  const [paperFormatMode, setPaperFormatMode] = useState('theory'); // 'theory' (Descriptive) | 'mcq' (Objective)
  const [inputMode, setInputMode] = useState('files'); // 'files' (Multi-Page Upload) | 'text' (Quick Paste)
  // Logged-in Faculty's Institutional Course Allocation (Teaching Isolation)
  const [scopedAssignments, setScopedAssignments] = useState(null);
  const [scopeRestricted, setScopeRestricted] = useState(Boolean(teacherUser?.restrictedScope));
  const [scopeLoading, setScopeLoading] = useState(false);
  const [deptScopeFilter, setDeptScopeFilter] = useState('ALL');
  // Fail-closed active print station readiness (blocks uploads when 0 active stations exist)
  const [stationReadiness, setStationReadiness] = useState(null);

  useEffect(() => {
    let active = true;
    if (!serverOnline) return undefined;
    api.getTeacherStationReadiness()
      .then(res => {
        if (active && res) setStationReadiness(res);
      })
      .catch(() => {
        // Leave null if unauthenticated / offline so backend remains final gate
      });
    return () => { active = false; };
  }, [serverOnline, teacherUser]);

  const noActiveStationBlocked = Boolean(stationReadiness && stationReadiness.uploads_allowed === false);

  useEffect(() => {
    let active = true;
    const tok = getTeacherToken();
    if (!serverOnline || (!tok && !teacherUser?.isProvisioned)) {
      return undefined;
    }
    setScopeLoading(true);
    api.getTeacherMySubjects()
      .then(res => {
        if (!active || !res) return;
        const semToYear = {
          'Sem I': 'FE (First Year)',
          'Sem II': 'FE (First Year)',
          'Sem III': 'SE (Second Year)',
          'Sem IV': 'SE (Second Year)',
          'Sem V': 'TE (Third Year)',
          'Sem VI': 'TE (Third Year)',
          'Sem VII': 'BE (Final Year)',
          'Sem VIII': 'BE (Final Year)',
        };
        if (res.restricted && Array.isArray(res.assignments) && res.assignments.length > 0) {
          const mapped = res.assignments.map(a => ({
            id: a.id,
            dept_code: a.dept_code,
            subject: a.subject_name,
            label: a.label || `${a.dept_code} • ${a.semester} • ${a.subject_name}`,
            year: semToYear[a.semester] || a.dept_code || 'BE',
            semester: a.semester || 'Sem VII',
            code: a.dept_code || 'GEN',
          }));
          setScopedAssignments(mapped);
          setScopeRestricted(true);
          setCustomSubjectActive(false);
        } else {
          setScopedAssignments(null);
          setScopeRestricted(false);
        }
      })
      .catch(() => {
        // Keep existing local courses if offline or legacy preset login
      })
      .finally(() => {
        if (active) setScopeLoading(false);
      });
    return () => { active = false; };
  }, [serverOnline, teacherUser]);

  const scopedDepartments = useMemo(() => {
    if (!scopeRestricted || !Array.isArray(scopedAssignments)) return [];
    return Array.from(new Set(scopedAssignments.map(a => a.dept_code).filter(Boolean))).sort();
  }, [scopeRestricted, scopedAssignments]);

  const facultyAssignedCourses = useMemo(() => {
    if (scopeRestricted && Array.isArray(scopedAssignments) && scopedAssignments.length > 0) {
      if (deptScopeFilter === 'ALL') return scopedAssignments;
      const filtered = scopedAssignments.filter(a => a.dept_code === deptScopeFilter);
      return filtered.length > 0 ? filtered : scopedAssignments;
    }
    if (teacherUser?.assignedCourses && teacherUser.assignedCourses.length > 0) {
      return teacherUser.assignedCourses;
    }
    const found = PRESET_FACULTY.find(f => f.id === teacherUser?.id);
    if (found && found.assignedCourses && found.assignedCourses.length > 0) {
      return found.assignedCourses;
    }
    return [
      { subject: 'Information Retrieval', year: 'BE (Final Year)', semester: 'Semester VII', code: 'ITC701' },
      { subject: 'Data Mining & Business Intelligence', year: 'BE (Final Year)', semester: 'Semester VIII', code: 'ITC801' },
      { subject: 'Internet of Things (IoT)', year: 'TE (Third Year)', semester: 'Semester V', code: 'ITC502' }
    ];
  }, [scopeRestricted, scopedAssignments, deptScopeFilter, teacherUser]);

  const [selectedCourseIdx, setSelectedCourseIdx] = useState(0);
  const [customSubjectActive, setCustomSubjectActive] = useState(false);
  const activeCourse = facultyAssignedCourses[selectedCourseIdx] || facultyAssignedCourses[0];

  useEffect(() => {
    if (!facultyAssignedCourses.length) return;
    if (selectedCourseIdx >= facultyAssignedCourses.length) {
      setSelectedCourseIdx(0);
    }
  }, [facultyAssignedCourses, selectedCourseIdx]);

  const [typedSubject, setTypedSubject] = useState(activeCourse?.subject || controllerSubject || 'Information Retrieval');
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [typedContent, setTypedContent] = useState('');
  const [quickPasteMode, setQuickPasteMode] = useState('pools'); // 'pools' (Separate 2M & 5M) | 'combined'
  const [typedContent2M, setTypedContent2M] = useState('');
  const [typedContent5M, setTypedContent5M] = useState('');
  const [uploadedMeta, setUploadedMeta] = useState(null);
  const [showSecurityDetails, setShowSecurityDetails] = useState(false);

  // Animated extraction progress bar state
  const [extractProgress, setExtractProgress] = useState(0);
  const [extractStage, setExtractStage] = useState(1);
  const [extractMessage, setExtractMessage] = useState('');

  useEffect(() => {
    if (activeCourse?.subject) {
      setTypedSubject(activeCourse.subject);
      if (setControllerSubject) setControllerSubject(activeCourse.subject);
    }
  }, [teacherUser, selectedCourseIdx, activeCourse]);

  // Exam / Assessment Category: 'ia1' (Class Test 1 - 20M) | 'ia2' (Class Test 2 - 20M) | 'ese' (Semester End - 60/80M) | 'custom'
  const [examType, setExamType] = useState('ia1');

  // Dynamic Scheme Definition based on selected examType and paperFormatMode (Theory vs MCQ)
  const currentSchemeConfig = useMemo(() => {
    if (paperFormatMode === 'mcq') {
      if (examType === 'ese') {
        return {
          id: 'ese_mcq',
          title: 'Mumbai University End Semester (MCQ / Objective 80M Scheme)',
          shortTitle: 'ESE MCQ 80M',
          maxMarks: 80,
          duration: '2 Hours',
          sections: [
            {
              marks: 1,
              label: '1M MCQs',
              target: 40,
              role: 'Part A: Fundamental & Core MCQs (1 Mark Each · 40M)',
              key: '1M',
              placeholder: '1. Inverted index in Information Retrieval consists of which two core components?\n(A) Document list and Word list\n(B) Lexicon and Postings list\n(C) Cache and Disk buffer\n(D) Hash map and B-Tree\nAns: B\n\n2. TF-IDF metric stands for:\n(A) Term Frequency - Inverse Document Frequency\n(B) Total Frequency - Index Document Flow\n(C) True Factor - Internal Data File\n(D) Terminal Filtering - Iterative Document Format\nAns: A\n\n3. Which model represents documents as points or vectors in an n-dimensional space?\n(A) Boolean Model\n(B) Vector Space Model\n(C) Probabilistic Model\n(D) Latent Semantic Model\nAns: B\n\n4. What does PageRank use to rank web pages?\n(A) Link graph structure and citation popularity\n(B) Page file size in bytes\n(C) Number of images on the page\n(D) Domain registration date\nAns: A'
            },
            {
              marks: 2,
              label: '2M MCQs',
              target: 20,
              role: 'Part B: Analytical & Computational MCQs (2 Marks Each · 40M)',
              key: '2M',
              placeholder: '1. Given query term weight wt,q = 2 and document term weight wt,d = 3 with ||q|| = 2 and ||d|| = 3, what is the Cosine Similarity?\n(A) 0.5\n(B) 1.0\n(C) 0.8\n(D) 0.0\nAns: B\n\n2. In Precision vs Recall evaluation, if a system retrieves 10 documents where 6 are relevant out of 12 total relevant in collection, what is Recall?\n(A) 50%\n(B) 60%\n(C) 75%\n(D) 40%\nAns: A'
            }
          ]
        };
      }
      if (examType === 'custom') {
        return {
          id: 'custom_mcq',
          title: 'Custom Objective / MCQ Paper Scheme',
          shortTitle: 'Custom MCQ',
          maxMarks: 'Flexible',
          duration: 'Variable Duration',
          sections: [
            {
              marks: 1,
              label: '1M MCQs',
              target: 10,
              role: '1-Mark Conceptual Multiple Choice Questions',
              key: '1M',
              placeholder: '1. Sample Question 1?\n(A) Option A\n(B) Option B\n(C) Option C\n(D) Option D\nAns: A'
            },
            {
              marks: 2,
              label: '2M MCQs',
              target: 10,
              role: '2-Mark Analytical Multiple Choice Questions',
              key: '2M',
              placeholder: '1. Analytical Question?\n(A) Option 1\n(B) Option 2\n(C) Option 3\n(D) Option 4\nAns: B'
            }
          ]
        };
      }
      // Default: ia1 or ia2 (20 Marks MCQ)
      return {
        id: `${examType}_mcq`,
        title: examType === 'ia2' ? 'Class Test 2 (IA-2 MCQ Scheme)' : 'Class Test 1 (IA-1 MCQ Scheme)',
        shortTitle: examType === 'ia2' ? 'IA - 2 (20M MCQ)' : 'IA - 1 (20M MCQ)',
        maxMarks: 20,
        duration: '45 Mins',
        sections: [
          {
            marks: 1,
            label: '1M MCQs',
            target: 10,
            role: 'Section 1: Conceptual MCQs (10 Questions · 10M)',
            key: '1M',
            placeholder: '1. Inverted index in Information Retrieval consists of which core components?\n(A) Document list and Word list\n(B) Lexicon and Postings list\n(C) Cache and Disk buffer\n(D) Hash map and B-Tree\nAns: B\n\n2. TF-IDF metric stands for:\n(A) Term Frequency - Inverse Document Frequency\n(B) Total Frequency - Index Document Flow\n(C) True Factor - Internal Data File\n(D) Terminal Filtering - Iterative Document Format\nAns: A\n\n3. Which model represents documents as points in a multidimensional vector space?\n(A) Boolean Model\n(B) Vector Space Model\n(C) Probabilistic Model\n(D) Latent Semantic Model\nAns: B\n\n4. Stop-word elimination in IR helps to:\n(A) Reduce inverted index size and ignore non-informative words\n(B) Encrypt document content\n(C) Translate language\n(D) Compress image files\nAns: A'
          },
          {
            marks: 2,
            label: '2M MCQs',
            target: 5,
            role: 'Section 2: Analytical MCQs (5 Questions · 10M)',
            key: '2M',
            placeholder: '1. If a search engine retrieves 8 documents for a query and 6 are relevant, while the collection has 10 total relevant documents, calculate precision:\n(A) 0.60\n(B) 0.75\n(C) 0.80\n(D) 0.50\nAns: B\n\n2. In Web search engines, the HITS algorithm identifies:\n(A) Hubs and Authorities\n(B) Routers and Switches\n(C) Clients and Servers\n(D) Caches and Proxies\nAns: A'
          }
        ]
      };
    }

    // Theory Schemes (Descriptive)
    if (examType === 'ese') {
      return {
        id: 'ese',
        title: 'Mumbai University End Semester (80M Scheme)',
        shortTitle: 'ESE 80M',
        maxMarks: 80,
        duration: '3 Hours',
        sections: [
          {
            marks: 5,
            label: '5M Questions',
            target: 6,
            role: 'Q.1 Compulsory Pool (Any 4 of 6 · 20M)',
            key: '5M',
            placeholder: '1. What is Precision and Recall in Information Retrieval?\n2. Explain Inverted Index with a neat diagram.\n3. Differentiate between Boolean and Vector Space Model.\n4. Explain TF-IDF term weighting calculation.\n5. Discuss Web Crawler architecture.\n6. Explain Latent Semantic Indexing (LSI).'
          },
          {
            marks: 10,
            label: '10M Questions',
            target: 8,
            role: 'Q.2–Q.6 Comprehensive Pool (10M Each · 60M)',
            key: '10M',
            placeholder: '1. Explain the Vector Space Model in detail with cosine similarity computation for query Q.\n2. Explain PageRank algorithm and HITS algorithm with graph examples.\n3. Describe Text Categorization using Naive Bayes classifier.\n4. Explain Query Expansion techniques and Rocchio Relevance Feedback.'
          }
        ]
      };
    }
    if (examType === 'custom') {
      return {
        id: 'custom',
        title: 'Custom / Flexible Scheme',
        shortTitle: 'Custom Exam',
        maxMarks: 'Flexible',
        duration: 'Variable Duration',
        sections: [
          {
            marks: 5,
            label: '5M Questions',
            target: 4,
            role: 'Short / Conceptual Questions',
            key: '5M',
            placeholder: 'Paste 5M questions here...'
          },
          {
            marks: 10,
            label: '10M Questions',
            target: 4,
            role: 'Long / Analytical Questions',
            key: '10M',
            placeholder: 'Paste 10M questions here...'
          }
        ]
      };
    }
    // Default: ia1 or ia2 (20 Marks Autonomous)
    return {
      id: examType,
      title: examType === 'ia2' ? 'Class Test 2 (IA-2 Scheme)' : 'Class Test 1 (IA-1 Scheme)',
      shortTitle: examType === 'ia2' ? 'IA - 2 (20M)' : 'IA - 1 (20M)',
      maxMarks: 20,
      duration: '1 Hour',
      sections: [
        {
          marks: 2,
          label: '2M Questions',
          target: 4,
          role: 'Q.1 Compulsory Pool (2,2,1 Marks)',
          key: '2M',
          placeholder: '1. Differentiate between Information Retrieval and Data Retrieval.\n2. Differentiate between a Web Browser and a Search Engine.\n3. Define Information Retrieval.\n4. What is stop-word elimination?'
        },
        {
          marks: 5,
          label: '5M Questions',
          target: 4,
          role: 'Q.2–Q.5 Analytical Pool (5 Marks Each)',
          key: '5M',
          placeholder: '1. Explain the major components of an Information System.\n2. Explain the taxonomy of Information Retrieval Models.\n3. Explain the Vector Space Model.\n4. Explain Query and Types of Query Language with suitable examples.'
        }
      ]
    };
  }, [examType, paperFormatMode]);

  const [coOption, setCoOption] = useState('default');
  const [customCos, setCustomCos] = useState([
    'CO1: Understand Fundamentals',
    'CO2: Apply Techniques',
    'CO3: Analyze Performance',
    'CO4: Design & Evaluate'
  ]);
  const [newCoText, setNewCoText] = useState('');

  const handleAddCustomCo = () => {
    const trimmed = String(newCoText || '').trim();
    if (!trimmed) {
      toast.error('Enter a Course Outcome description first.');
      return;
    }
    if (customCos.some(c => c.trim().toLowerCase() === trimmed.toLowerCase())) {
      toast.error('This Course Outcome is already in the list.');
      return;
    }
    setCustomCos(prev => [...prev, trimmed]);
    setNewCoText('');
    toast.success('Added custom Course Outcome!');
  };

  const handleRemoveCustomCo = (idx) => {
    setCustomCos(prev => prev.filter((_, i) => i !== idx));
  };
  const [wizardStep, setWizardStep] = useState(1); // 1: Input | 2: Review & Verify | 3: Vaulted & Done
  const [reviewViewMode, setReviewViewMode] = useState('cards'); // 'cards' | 'table'
  const [previewModalOpen, setPreviewModalOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState(null);
  const [reviewedQuestions, setReviewedQuestions] = useState([]);
  const [dedupThreshold, setDedupThreshold] = useState(85);
  const [dedupSummary, setDedupSummary] = useState(null);
  const [dedupLoading, setDedupLoading] = useState(false);
  const dedupTimerRef = useRef(null);
  const progressTimerRef = useRef(null);
  const reviewedQuestionsRef = useRef([]);
  const [showRawExtractedText, setShowRawExtractedText] = useState(false);
  const [wizardError, setWizardError] = useState(null);
  const [fileOutcomes, setFileOutcomes] = useState([]);
  const [spellingCorrections, setSpellingCorrections] = useState([]);
  const [verifiedChecked, setVerifiedChecked] = useState(false);
  const [stages, setStages] = useState([
    { id: 'rsa', label: 'ML-KEM-768 Multi-Recipient Envelope Init', status: 'idle', icon: '🔑' },
    { id: 'ocr', label: 'Document & Text Validation', status: 'idle', icon: '📝' },
    { id: 'nlp', label: 'NLP Bloom & CO Mapping Confirmed', status: 'idle', icon: '🧠' },
    { id: 'aes', label: 'Zero-Knowledge AES-256 Encryption', status: 'idle', icon: '🔒' },
    { id: 'wrap', label: 'ML-KEM-768 Station Key Wrapping', status: 'idle', icon: '🛡️' },
    { id: 'vault', label: 'Vault Persistence & Cloud Sync', status: 'idle', icon: '🗄️' },
    { id: 'purge', label: 'Volatile RAM Buffers Wiped', status: 'idle', icon: '🧹' }
  ]);
  const [running, setRunning] = useState(false);
  const fileInputRef = useRef(null);

  useEffect(() => {
    return () => {
      reviewedQuestionsRef.current = [];
    };
  }, []);

  const getFileIcon = (file) => {
    if (!file) return '📄';
    const name = file.name.toLowerCase();
    if (name.endsWith('.pdf')) return '📕';
    if (name.endsWith('.docx') || name.endsWith('.doc')) return '📘';
    if (name.endsWith('.txt')) return '📝';
    return '🖼️';
  };

  const setStageStatus = (id, status) =>
    setStages(prev => prev.map(s => s.id === id ? { ...s, status } : s));

  useEffect(() => {
    reviewedQuestionsRef.current = reviewedQuestions;
  }, [reviewedQuestions]);

  useEffect(() => {
    return () => {
      if (dedupTimerRef.current) clearTimeout(dedupTimerRef.current);
      if (progressTimerRef.current) clearInterval(progressTimerRef.current);
    };
  }, []);

  // Multi-File & Multi-Page selection handler (deduplicates & resets input so re-selecting works)
  const handleFileChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      const filesArr = Array.from(e.target.files);
      const unsupportedDoc = filesArr.filter(f => f.name.toLowerCase().endsWith('.doc'));
      if (unsupportedDoc.length > 0) {
        toast.error(`Legacy .doc is unsupported (${unsupportedDoc.map(f => f.name).join(', ')}). Save as .docx or .pdf first.`);
      }
      const supported = filesArr.filter(f => !f.name.toLowerCase().endsWith('.doc'));
      if (supported.length > 0) {
        setSelectedFiles(prev => {
          const existingKeys = new Set(prev.map(f => `${f.name}::${f.size}::${f.lastModified}`));
          const uniqueNew = supported.filter(f => !existingKeys.has(`${f.name}::${f.size}::${f.lastModified}`));
          return [...prev, ...uniqueNew];
        });
        toast.success(`Added ${supported.length} file(s) to upload pool!`);
      }
    }
    e.target.value = '';
  };

  const removeFile = (idx) => {
    setSelectedFiles(prev => prev.filter((_, i) => i !== idx));
  };

  const load20MarkIaFormat = () => {
    toast.success('Applied Autonomous 20M IA Scheme (Q.1: 5M + Attempt 3 of Q.2-Q.5 @ 5M = 20M)!');
  };

  // Live Auto-Spellcheck for quick paste
  const runLiveSpellcheck = async (target, poolKey = null) => {
    let textToCheck = target;
    if (poolKey === '2M') textToCheck = typedContent2M;
    else if (poolKey === '5M') textToCheck = typedContent5M;
    else if (!textToCheck) textToCheck = typedContent;

    if (!textToCheck || textToCheck.trim().length < 3) {
      toast.error('Type question text first to run auto-spellcheck!');
      return;
    }
    try {
      const res = await api.spellcheck(textToCheck);
      if (poolKey === '2M') {
        setTypedContent2M(res.corrected);
      } else if (poolKey === '5M') {
        setTypedContent5M(res.corrected);
      } else {
        setTypedContent(res.corrected);
      }
      if (res.corrections && res.corrections.length > 0) {
        toast.success(`Spellcheck completed with ${res.corrections.length} correction(s).`);
      } else {
        toast.success('All spellings clean - no typos found!');
      }
    } catch (e) {
      toast.error('Spellcheck error: ' + e.message);
    }
  };

  // Launch 'Last Glimpse' Preview (Runs OCR, Auto-Spellcheck, NLP without locking into vault)
  const openLastGlimpsePreview = async () => {
    if (!serverOnline) {
      try {
        await api.health();
      } catch {
        toast.error('Server offline. Cannot generate preview.');
        return;
      }
    }

    setPreviewLoading(true);
    setExtractProgress(12);
    setExtractStage(1);
    setExtractMessage('Loading document & deskewing pages at 200 DPI...');
    addLog('SYSTEM', `Teacher ${teacherUser?.name || 'Faculty'} requested 'Last Glimpse' preview...`);

    if (progressTimerRef.current) clearInterval(progressTimerRef.current);
    const progressTimer = setInterval(() => {
      setExtractProgress(prev => {
        if (prev < 25) {
          setExtractStage(1);
          setExtractMessage('Preprocessing document & correcting page orientation...');
          return prev + 3.5;
        } else if (prev < 50) {
          setExtractStage(2);
          setExtractMessage('Adaptive Neural OCR & Mumbai University header detection...');
          return prev + 2.6;
        } else if (prev < 75) {
          setExtractStage(3);
          setExtractMessage('Boundary segmenter: Q.1 (a)-(f) & Q.2-Q.6 marks calibration...');
          return prev + 2.0;
        } else if (prev < 92) {
          setExtractStage(4);
          setExtractMessage('Analyzing Bloom Taxonomy (L1..L6) & extracting figures...');
          return prev + 1.2;
        }
        return prev;
      });
    }, 180);
    progressTimerRef.current = progressTimer;

    try {
      let data;
      const coList = coOption === 'custom' ? customCos : null;

      if (inputMode === 'files') {
        if (selectedFiles.length === 0) {
          toast.error('Please select at least one document or image file!');
          clearInterval(progressTimer);
          setPreviewLoading(false);
          return;
        }
        data = await api.previewUpload(selectedFiles, typedSubject, coList, paperFormatMode);
      } else {
        // Mode 3: Quick Paste Full Paper
        if (quickPasteMode === 'pools') {
          const sec1 = currentSchemeConfig.sections[0];
          const sec2 = currentSchemeConfig.sections[1];
          const has1 = typedContent2M && typedContent2M.trim().length >= 3;
          const has2 = typedContent5M && typedContent5M.trim().length >= 3;
          if (!has1 && !has2) {
            toast.error(`Please paste questions in at least one section (${sec1.label} or ${sec2.label})!`);
            clearInterval(progressTimer);
            setPreviewLoading(false);
            return;
          }

          let combinedQuestions = [];
          let combinedCorrections = [];

          if (has1) {
            const data1 = await api.previewQuestions(typedContent2M, typedSubject, coList, paperFormatMode);
            const qs1 = (data1.questions || []).map(q => ({
              ...q,
              marks: (sec1.marks === 2 && Number(q.marks) === 1) ? 1 : sec1.marks,
              topic: q.topic || `Part A (${sec1.label})`
            }));
            combinedQuestions = [...combinedQuestions, ...qs1];
            combinedCorrections = [...combinedCorrections, ...(data1.spelling_corrections || [])];
          }

          if (has2) {
            const data2 = await api.previewQuestions(typedContent5M, typedSubject, coList, paperFormatMode);
            const qs2 = (data2.questions || []).map(q => ({
              ...q,
              marks: sec2.marks,
              topic: q.topic || `Part B (${sec2.label})`
            }));
            combinedQuestions = [...combinedQuestions, ...qs2];
            combinedCorrections = [...combinedCorrections, ...(data2.spelling_corrections || [])];
          }

          const totalMarks = combinedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0);
          let combinedDedup = null;
          try {
            const scanRes = await api.scanDuplicates(combinedQuestions, 85);
            combinedQuestions = scanRes.questions || combinedQuestions;
            combinedDedup = scanRes.summary || null;
          } catch {
            // fallback if offline
          }
          data = {
            status: 'SUCCESS',
            subject: typedSubject,
            questions_count: combinedQuestions.length,
            total_marks: totalMarks,
            questions: combinedQuestions,
            spelling_corrections: combinedCorrections,
            dedup_summary: combinedDedup,
            filename: `Quick Paste Pools (${examType === 'ia1' ? 'IA-1' : examType === 'ia2' ? 'IA-2' : 'Exam'})`
          };
        } else {
          if (!typedContent || typedContent.trim().length < 5) {
            toast.error('Please type or paste questions!');
            clearInterval(progressTimer);
            setPreviewLoading(false);
            return;
          }
          data = await api.previewQuestions(typedContent, typedSubject, coList, paperFormatMode);
        }
      }

      setExtractProgress(100);
      setExtractStage(5);
      setExtractMessage('Question pool synthesized! Opening Step 2 Review...');
      await sleep(350);

      setPreviewData(data);
      setWizardError(null);
      setShowRawExtractedText(Boolean(data.raw_ocr_fallback_count > 0));
      if (inputMode === 'files' && selectedFiles.length > 0) {
        const warnings = Array.isArray(data.file_warnings) ? data.file_warnings : [];
        const totalQs = Array.isArray(data.questions) ? data.questions.length : 0;
        const perFile = selectedFiles.map((f, idx) => {
          const matchedWarn = warnings.find(w => String(w).toLowerCase().includes(f.name.toLowerCase())) || (selectedFiles.length === 1 && warnings[0]) || '';
          const perMeta = Array.isArray(data.file_results) ? data.file_results[idx] : null;
          const qCount = typeof perMeta?.questions_count === 'number'
            ? perMeta.questions_count
            : (selectedFiles.length === 1 ? totalQs : null);
          const zeroHit = qCount === 0 || Boolean(matchedWarn);
          return {
            name: f.name,
            sizeKb: Math.max(1, Math.round((f.size || 0) / 1024)),
            questionsCount: qCount,
            warning: matchedWarn || (zeroHit ? 'No structured questions segmented (scanned image PDF without vector text or unsupported numbering).' : ''),
            status: zeroHit ? 'warning' : 'success',
          };
        });
        setFileOutcomes(perFile);
      } else {
        setFileOutcomes([]);
      }
      if (data.subject && !scopeRestricted && (!typedSubject || typedSubject === 'Computer Science' || typedSubject === 'General Engineering')) {
        setTypedSubject(data.subject);
        if (setControllerSubject) setControllerSubject(data.subject);
      }
      const nextQuestions = data.questions || [];
      setReviewedQuestions(nextQuestions);
      const nextThreshold = data.dedup_summary?.threshold ?? 85;
      setDedupThreshold(nextThreshold);
      setDedupSummary(data.dedup_summary || computeDedupSummary(nextQuestions, nextThreshold));
      setVerifiedChecked(false);
      if (!data.dedup_summary && nextQuestions.length > 0) {
        runDedupScan(nextQuestions, nextThreshold);
      }

      const rawCorrections = data.spelling_corrections || [];
      const uniqueMap = new Map();
      rawCorrections.forEach(c => {
        if (!c.original || !c.corrected) return;
        const key = `${c.original.toLowerCase()}->${c.corrected.toLowerCase()}`;
        if (!uniqueMap.has(key)) {
          uniqueMap.set(key, { original: c.original, corrected: c.corrected, reverted: false });
        }
      });
      const uniqueCorrections = Array.from(uniqueMap.values());
      const fixesCount = uniqueCorrections.length;
      setSpellingCorrections(uniqueCorrections);
      setWizardStep(2);
      setPreviewModalOpen(false);

      if (Array.isArray(data.file_warnings) && data.file_warnings.length > 0) {
        toast(`Upload note: ${data.file_warnings[0]}`, { icon: '⚠️' });
      }
      if (data.raw_ocr_fallback_count > 0) {
        toast('Showing detected document text for manual review & question splitting.', { icon: '📝' });
      } else if (fixesCount > 0) {
        toast.success(`Preview ready! ${fixesCount} spelling typo${fixesCount > 1 ? 's' : ''} auto-corrected.`);
        addLog('SYSTEM', `Spell Corrector detected ${fixesCount} typos: ${uniqueCorrections.map(c => `${c.original} → ${c.corrected}`).join(', ')}`);
      } else {
        toast.success('Preview ready! Review your question pool before vaulting.');
      }
    } catch (e) {
      const mapped = normalizeThrownError(e, {
        fallbackAction: 'Check file format (.pdf, .docx, image) or your subject permission and try again.',
      });
      setWizardError(mapped);
      if (inputMode === 'files' && selectedFiles.length > 0) {
        setFileOutcomes(selectedFiles.map(f => ({
          name: f.name,
          sizeKb: Math.max(1, Math.round((f.size || 0) / 1024)),
          questionsCount: 0,
          warning: mapped.message,
          status: 'danger',
        })));
      }
      toast.error(`Preview failed: ${mapped.message}`);
      addLog('ERROR', e.message);
    } finally {
      clearInterval(progressTimer);
      progressTimerRef.current = null;
      setPreviewLoading(false);
    }
  };

  const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  // Toggle / Revert an individual spelling correction across all questions
  const handleRevertCorrection = (idx) => {
    const item = spellingCorrections[idx];
    if (!item) return;

    const willRevert = !item.reverted;
    const fromWord = willRevert ? item.corrected : item.original;
    const toWord = willRevert ? item.original : item.corrected;

    setReviewedQuestions(prev => prev.map(q => {
      const reg = new RegExp(`\\b${escapeRegex(fromWord)}\\b`, 'gi');
      return {
        ...q,
        content: q.content.replace(reg, toWord)
      };
    }));

    setSpellingCorrections(prev => prev.map((c, i) => i === idx ? { ...c, reverted: willRevert } : c));

    if (willRevert) {
      toast.success(`Restored original word: "${item.original}"`);
      addLog('SPELLCHECK', `Teacher rejected AI change: restored original "${item.original}".`);
    } else {
      toast.success(`Applied AI correction: "${item.original}" → "${item.corrected}"`);
    }
  };

  // Revert all AI corrections back to original teacher text
  const handleRevertAllCorrections = () => {
    let updated = [...reviewedQuestions];
    spellingCorrections.forEach(item => {
      if (!item.reverted) {
        const reg = new RegExp(`\\b${escapeRegex(item.corrected)}\\b`, 'gi');
        updated = updated.map(q => ({
          ...q,
          content: q.content.replace(reg, item.original)
        }));
      }
    });
    setReviewedQuestions(updated);
    setSpellingCorrections(prev => prev.map(c => ({ ...c, reverted: true })));
    toast('All AI corrections reverted to original teacher wording.', { icon: '↩️' });
    addLog('SPELLCHECK', 'Teacher clicked Revert All: restored original question wording.');
  };

  // Accept all AI corrections
  const handleAcceptAllCorrections = () => {
    let updated = [...reviewedQuestions];
    spellingCorrections.forEach(item => {
      if (item.reverted) {
        const reg = new RegExp(`\\b${escapeRegex(item.original)}\\b`, 'gi');
        updated = updated.map(q => ({
          ...q,
          content: q.content.replace(reg, item.corrected)
        }));
      }
    });
    setReviewedQuestions(updated);
    setSpellingCorrections(prev => prev.map(c => ({ ...c, reverted: false })));
    toast.success('All AI corrections accepted.');
  };

  // ── DEDUP HELPERS & HANDLERS ────────────────────────────────────────────────
  const computeDedupSummary = (questionsList, thresholdVal = dedupThreshold) => {
    const list = Array.isArray(questionsList) ? questionsList : [];
    const total = list.length;
    const duplicate_count = list.filter(q => q?.is_duplicate === true).length;
    const unresolved_count = list.filter(q => q?.is_duplicate === true && q?.keep_duplicate !== true).length;
    return {
      total,
      unique_count: total - duplicate_count,
      duplicate_count,
      unresolved_count,
      threshold: thresholdVal,
    };
  };

  const runDedupScan = async (questionsList, thresholdVal) => {
    if (!questionsList || questionsList.length === 0) {
      setDedupSummary(computeDedupSummary([], thresholdVal));
      return;
    }
    setDedupLoading(true);
    try {
      const res = await api.scanDuplicates(questionsList, thresholdVal);
      if (res?.questions) {
        setReviewedQuestions(res.questions);
        setDedupSummary(res.summary || computeDedupSummary(res.questions, thresholdVal));
      }
    } catch (e) {
      toast.error(`Duplicate scan failed: ${e.message}`);
    } finally {
      setDedupLoading(false);
    }
  };

  const handleDedupThresholdChange = (rawVal) => {
    const val = Math.max(70, Math.min(100, Number(rawVal) || 85));
    setDedupThreshold(val);
    if (dedupTimerRef.current) clearTimeout(dedupTimerRef.current);
    dedupTimerRef.current = setTimeout(() => {
      runDedupScan(reviewedQuestionsRef.current, val);
    }, 220);
  };

  const handleRemoveSingleDuplicate = async (dupIdx) => {
    setDedupLoading(true);
    try {
      const res = await api.removeDuplicates(reviewedQuestions, [dupIdx], dedupThreshold);
      if (res?.questions) {
        setReviewedQuestions(res.questions);
        setDedupSummary(res.summary || computeDedupSummary(res.questions, dedupThreshold));
        toast.success('Duplicate question removed');
      }
    } catch (e) {
      toast.error(`Remove failed: ${e.message}`);
    } finally {
      setDedupLoading(false);
    }
  };

  const handleKeepBothDuplicate = (dupIdx) => {
    setReviewedQuestions(prev => {
      const updated = prev.map((q, i) =>
        i === dupIdx ? { ...q, keep_duplicate: !q.keep_duplicate } : q
      );
      setDedupSummary(computeDedupSummary(updated, dedupThreshold));
      return updated;
    });
  };

  const handleRemoveAllDuplicates = async () => {
    setDedupLoading(true);
    try {
      const res = await api.removeDuplicates(reviewedQuestions, null, dedupThreshold);
      if (res?.questions) {
        setReviewedQuestions(res.questions);
        setDedupSummary(res.summary || computeDedupSummary(res.questions, dedupThreshold));
        const removed = res.removed_count ?? 0;
        toast.success(`Removed ${removed} duplicate question${removed === 1 ? '' : 's'}`);
      }
    } catch (e) {
      toast.error(`Bulk remove failed: ${e.message}`);
    } finally {
      setDedupLoading(false);
    }
  };

  // Update question field inside Last Glimpse modal
  const updateQuestion = (idx, field, val) => {
    setReviewedQuestions(prev => {
      const updated = prev.map((q, i) => i === idx ? { ...q, [field]: val } : q);
      if (field === 'content') {
        if (dedupTimerRef.current) clearTimeout(dedupTimerRef.current);
        dedupTimerRef.current = setTimeout(() => {
          runDedupScan(updated, dedupThreshold);
        }, 350);
      }
      return updated;
    });
  };

  const deleteQuestion = (idx) => {
    const remaining = reviewedQuestions.filter((_, i) => i !== idx);
    setReviewedQuestions(remaining);
    setDedupSummary(computeDedupSummary(remaining, dedupThreshold));
    if (remaining.length > 0) {
      runDedupScan(remaining, dedupThreshold);
    }
    toast('Question removed', { icon: '🗑️' });
  };

  const addNewQuestion = () => {
    const newIdx = reviewedQuestions.length + 1;
    const defaultCo = coOption === 'custom' && customCos.length > 0 ? customCos[0].split(':')[0].trim() : 'CO1';
    const isMcq = paperFormatMode === 'mcq';
    setReviewedQuestions(prev => [
      ...prev,
      {
        question_id: `Q-MANUAL-${newIdx + 100}`,
        subject: typedSubject,
        topic: 'General',
        difficulty: 'Medium',
        bloom_level: isMcq ? 'L1-Remember' : 'L2-Understand',
        co_mapping: defaultCo,
        source_lang: 'English',
        marks: isMcq ? 1 : 5,
        question_type: isMcq ? 'MCQ' : 'Theoretical',
        options: isMcq ? ['(A) Option A text', '(B) Option B text', '(C) Option C text', '(D) Option D text'] : [],
        correct_answer: isMcq ? 'A' : null,
        content: isMcq ? 'What is the primary function of ...?' : 'Type custom question text here...'
      }
    ]);
  };

  // Helper: Parses individual question statements without fragmenting wrapped multi-line questions
  const parseStatementsFromQuestion = (content) => {
    if (!content || typeof content !== 'string') return [];
    const lines = content.split('\n').map(l => l.trim()).filter(Boolean);
    if (lines.length <= 1) return lines.length === 1 ? [lines[0]] : [];

    // Filter out boilerplate instructions (e.g. 'Solve any 4', 'Attempt any 2', 'N.B.')
    const isInstruction = (l) => /^(?:solve|answer|attempt)\s*any\b|^(?:note|instructions?|n\.b\.)\b/i.test(l);
    const cleanLines = lines.filter(l => !isInstruction(l));
    if (cleanLines.length <= 1) return cleanLines;

    // Detect explicit question markers: (a), b), 1., 2), Q1, i., bullet points
    const markerRegex = /^(?:(?:\(?\d+[\.\)]|\(?[a-zA-Z]\)|\(?[ivxIVX]{1,4}\)|Q(?:ue(?:stion)?)?[\.\:\s\-_]*\d+|[•\-\*])\s+)/;
    const markedLines = cleanLines.filter(l => markerRegex.test(l));

    if (markedLines.length >= 2) {
      // Multiple distinct questions detected: stitch wrapped continuation lines to their preceding marker
      const statements = [];
      let current = '';
      cleanLines.forEach(l => {
        if (markerRegex.test(l)) {
          if (current) statements.push(current.trim());
          current = l.replace(markerRegex, '').trim();
        } else if (current) {
          current += ' ' + l;
        } else {
          current = l;
        }
      });
      if (current) statements.push(current.trim());
      return statements.filter(s => s.length > 5);
    }

    // Single wrapped question: stitch lines together into one seamless statement
    return [cleanLines.join(' ')];
  };

  // Split composite question block (e.g. multiple questions on separate lines) into individual cards
  const handleSplitQuestion = (idx) => {
    const targetQ = reviewedQuestions[idx];
    if (!targetQ) return;
    const statements = parseStatementsFromQuestion(targetQ.content || '');

    if (statements.length <= 1) {
      toast('This question is already a single unified statement.', { icon: 'ℹ️' });
      return;
    }

    const marksPer = Math.max(2, Math.round((Number(targetQ.marks) || 10) / statements.length));
    const newQuestions = statements.map((stmt, sIdx) => {
      return {
        ...targetQ,
        question_id: `${targetQ.question_id || 'Q'}-${sIdx + 1}`,
        question_number: targetQ.question_number ? `${targetQ.question_number}.${sIdx + 1}` : undefined,
        content: stmt,
        question_text: stmt,
        marks: marksPer,
      };
    });

    setReviewedQuestions(prev => [
      ...prev.slice(0, idx),
      ...newQuestions,
      ...prev.slice(idx + 1)
    ]);
    toast.success(`Separated into ${newQuestions.length} clean question cards!`, { icon: '✂️' });
  };

  // Helper: Update text of a specific MCQ option
  const updateOptionText = (qIdx, optIdx, newText) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      const opts = [...(q.options || [])];
      opts[optIdx] = newText;
      return { ...q, options: opts };
    }));
  };

  // Helper: Set correct answer key for an MCQ
  const handleSelectCorrectAnswer = (qIdx, optLetter) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      return { ...q, correct_answer: optLetter };
    }));
    toast.success(`Set official answer key: (${optLetter})`);
  };

  // Helper: Add an option (E, F, etc.) to an MCQ
  const handleAddOptionToQuestion = (qIdx) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      const opts = [...(q.options || [])];
      const nextLetter = String.fromCharCode(65 + opts.length);
      opts.push(`(${nextLetter}) New Option`);
      return { ...q, options: opts };
    }));
  };

  // Helper: Remove an option from an MCQ
  const handleRemoveOptionFromQuestion = (qIdx, optIdx) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      const opts = (q.options || []).filter((_, oi) => oi !== optIdx);
      return { ...q, options: opts };
    }));
  };

  // Confirm and Encrypt into Zero-Knowledge Vault
  const handleConfirmAndVault = async () => {
    if (!verifiedChecked) {
      toast.error('You must tick the verification checkbox to approve questions!');
      return;
    }
    if (reviewedQuestions.length === 0) {
      toast.error('Cannot vault an empty question list!');
      return;
    }

    setPreviewModalOpen(false);
    setRunning(true);
    setStages(prev => prev.map(s => ({ ...s, status: 'pending' })));

    try {
      addLog('HARDWARE', `RSA-2048 Station Keypair initialized for ${teacherUser?.name || 'Faculty'}...`);
      setStageStatus('rsa', 'active');
      await sleep(350);
      setStageStatus('rsa', 'done');

      addLog('OCR', `Document & text validated. Auto-spellcheck verified by ${teacherUser?.name || 'Faculty'}.`);
      setStageStatus('ocr', 'active');
      await sleep(300);
      setStageStatus('ocr', 'done');

      addLog('OCR', `🧠 Bloom Taxonomy (L1..L6) & Course Outcomes (${coOption === 'custom' ? 'Custom' : 'OBE CO1..CO6'}) confirmed.`);
      setStageStatus('nlp', 'active');
      await sleep(300);
      setStageStatus('nlp', 'done');

      addLog('VAULT', 'Generating unique AES-256-GCM encryption keys per question block...');
      setStageStatus('aes', 'active');
      await sleep(350);
      setStageStatus('aes', 'done');

      addLog('VAULT', 'Wrapping AES keys with RSA-OAEP Station Public Key...');
      setStageStatus('wrap', 'active');
      await sleep(300);
      setStageStatus('wrap', 'done');

      addLog('VAULT', `Committing verified ciphertext blobs into vault.db (BLIND — zero plaintext stored)...`);
      setStageStatus('vault', 'active');

      const result = await api.confirmVault(
        reviewedQuestions,
        typedSubject,
        pin,
        true,
        teacherUser?.id || 'TR-101',
        teacherUser?.name || 'Faculty',
        activeCourse?.dept_code || teacherUser?.dept || '',
        activeCourse?.year || teacherUser?.classYear || 'BE',
        activeCourse?.semester || teacherUser?.semester || 'Semester VII'
      );

      if (result?.status === 'ERROR') {
        throw new Error(result?.detail || result?.steps?.find(s => s.status === 'error')?.msg || 'Vault encryption failed.');
      }

      await sleep(300);
      setStageStatus('vault', 'done');

      addLog('SHREDDER', 'Zero-Knowledge purge: unencrypted question buffers wiped from Python & React memory.');
      setStageStatus('purge', 'active');
      // R-06: Wipe all plaintext question state from React memory immediately after vault confirmation
      setReviewedQuestions([]);
      reviewedQuestionsRef.current = [];
      setPreviewData(null);
      setDedupSummary(null);
      setSpellingCorrections([]);
      setTypedContent('');
      setTypedContent2M('');
      setTypedContent5M('');
      setSelectedFiles([]);
      await sleep(300);
      setStageStatus('purge', 'done');

      if (result?.subject) {
        setUploadedMeta({
          subject: result.subject,
          count: result.questions_count,
          marks: result.total_marks,
          supabaseSynced: result.supabase_synced ?? 0,
          supabaseSyncError: result.supabase_sync_error || null,
          filename: inputMode === 'text' ? 'Direct System Typed' : (selectedFiles && selectedFiles.length > 0 ? selectedFiles.map(f => f.name).join(', ') : 'Uploaded Paper')
        });
      }

      setWizardStep(3);
      if (result?.supabase_sync_error) {
        toast(`Saved to local vault.db, but Supabase cloud sync failed: ${result.supabase_sync_error}`, { icon: '⚠️', duration: 6000 });
        addLog('ERROR', `Cloud sync warning: ${result.supabase_sync_error}`);
      } else {
        toast.success(`Exam questions verified & locked in Zero-Knowledge Vault (${result?.supabase_synced || 0} synced to Supabase)!`);
      }
      await refreshVault();
    } catch (e) {
      const rawMsg = String(e.message || '');
      const isDupGate = rawMsg.includes('Duplicate Gate Blocked') || e?.status === 409;
      if (isDupGate) {
        await runDedupScan(reviewedQuestions, dedupThreshold);
        setWizardError({
          status: 409,
          message: 'Duplicate Gate Blocked Vaulting',
          action: 'Review the highlighted near-duplicate cards above: click "Remove", "Remove All Duplicates", or "Keep Both" before re-submitting.',
        });
      } else {
        setWizardError(normalizeThrownError(e));
      }
      toast.error(`Vaulting failed: ${e.message}`);
      addLog('ERROR', e.message);
    } finally {
      setRunning(false);
    }
  };

  const unresolvedDupCount = reviewedQuestions.filter(
    q => q?.is_duplicate === true && q?.keep_duplicate !== true
  ).length;
  const activeDedupSummary = dedupSummary || computeDedupSummary(reviewedQuestions, dedupThreshold);
  const flaggedDuplicates = reviewedQuestions
    .map((q, idx) => ({ q, idx }))
    .filter(({ q }) => q?.is_duplicate === true);

  const totalPreviewMarks = reviewedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0);
  const easyCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'easy').length;
  const medCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'medium').length;
  const hardCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'hard').length;

  // Dynamic mark counts computed from reviewedQuestions or typed inputs based on active scheme
  const poolMetrics = useMemo(() => {
    const sec1 = currentSchemeConfig.sections[0];
    const sec2 = currentSchemeConfig.sections[1];

    let count1 = 0;
    let count2 = 0;

    if (reviewedQuestions.length > 0) {
      count1 = reviewedQuestions.filter(q => Number(q.marks) === sec1.marks || (sec1.marks === 2 && Number(q.marks) === 1)).length;
      count2 = reviewedQuestions.filter(q => Number(q.marks) === sec2.marks).length;
    } else {
      if (typedContent2M.trim()) {
        count1 = typedContent2M.trim().split('\n').filter(l => l.trim().length > 3).length;
      }
      if (typedContent5M.trim()) {
        count2 = typedContent5M.trim().split('\n').filter(l => l.trim().length > 3).length;
      }
    }

    // Also detect any other questions with different marks in reviewedQuestions
    const otherMarksMap = {};
    if (reviewedQuestions.length > 0) {
      reviewedQuestions.forEach(q => {
        const m = Number(q.marks) || 0;
        const matchesSec1 = m === sec1.marks || (sec1.marks === 2 && m === 1);
        const matchesSec2 = m === sec2.marks;
        if (!matchesSec1 && !matchesSec2 && m > 0) {
          otherMarksMap[m] = (otherMarksMap[m] || 0) + 1;
        }
      });
    }

    const otherMarksList = Object.entries(otherMarksMap).map(([mStr, cnt]) => ({
      marks: Number(mStr),
      label: `${mStr}M Questions`,
      count: cnt,
      target: cnt
    })).sort((a,b) => a.marks - b.marks);

    const totalCalculatedMarks = reviewedQuestions.length > 0
      ? reviewedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0)
      : (count1 * sec1.marks) + (count2 * sec2.marks);

    return {
      sec1Count: count1,
      sec1Target: sec1.target,
      sec2Count: count2,
      sec2Target: sec2.target,
      otherMarksList,
      totalCalculatedMarks
    };
  }, [currentSchemeConfig, reviewedQuestions, typedContent2M, typedContent5M]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* ── TOP HEADER & STEPPER BAR (MATCHING BENTO DESIGN) ── */}
      <div id="faculty-authoring-anchor" style={{
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 16,
        paddingBottom: 4
      }}>
        <div>
          <h1 style={{
            fontSize: 22,
            fontWeight: 800,
            color: 'var(--text-primary)',
            margin: '0 0 4px 0',
            letterSpacing: '-0.01em'
          }}>
            Faculty Question Authoring &amp; Question Pool
          </h1>
          <p style={{
            fontSize: 12.5,
            color: 'var(--text-muted)',
            margin: 0,
            lineHeight: 1.4
          }}>
            Add, paste, or upload questions. They form a secure pool from which exam papers are assembled.
          </p>
        </div>

        {/* 3 Stepper Pills */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div
            onClick={() => { if (!running) setWizardStep(1); }}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '7px 16px',
              borderRadius: 999,
              background: wizardStep === 1 ? 'linear-gradient(135deg, #1E40AF 0%, #2563EB 100%)' : '#FFFFFF',
              color: wizardStep === 1 ? '#ffffff' : '#334E68',
              border: wizardStep === 1 ? 'none' : '1px solid #CBD5E1',
              fontWeight: 700,
              fontSize: 12,
              cursor: 'pointer',
              boxShadow: wizardStep === 1 ? '0 4px 14px rgba(37, 99, 235, 0.3)' : '0 1px 3px rgba(0,0,0,0.03)',
              transition: 'all 0.2s ease'
            }}
          >
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 18,
              height: 18,
              borderRadius: '50%',
              background: wizardStep === 1 ? 'rgba(255,255,255,0.28)' : '#EFF6FF',
              color: wizardStep === 1 ? '#FFFFFF' : '#1D4ED8',
              fontSize: 10.5,
              fontWeight: 800
            }}>1</span>
            <span>Add &amp; Author Questions</span>
          </div>

          <div
            onClick={() => { if (reviewedQuestions.length > 0 && !running) setWizardStep(2); }}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '7px 16px',
              borderRadius: 999,
              background: wizardStep === 2 ? 'linear-gradient(135deg, #1E40AF 0%, #2563EB 100%)' : '#FFFFFF',
              color: wizardStep === 2 ? '#ffffff' : '#334E68',
              border: wizardStep === 2 ? 'none' : '1px solid #CBD5E1',
              fontWeight: 700,
              fontSize: 12,
              cursor: reviewedQuestions.length > 0 ? 'pointer' : 'default',
              opacity: reviewedQuestions.length > 0 || wizardStep === 2 ? 1 : 0.65,
              boxShadow: wizardStep === 2 ? '0 4px 14px rgba(37, 99, 235, 0.3)' : '0 1px 3px rgba(0,0,0,0.03)',
              transition: 'all 0.2s ease'
            }}
            title={reviewedQuestions.length === 0 ? 'Extract or add questions first' : 'Review & Verify Pool'}
          >
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 18,
              height: 18,
              borderRadius: '50%',
              background: wizardStep === 2 ? 'rgba(255,255,255,0.28)' : '#EFF6FF',
              color: wizardStep === 2 ? '#FFFFFF' : '#1D4ED8',
              fontSize: 10.5,
              fontWeight: 800
            }}>2</span>
            <span>Review &amp; Verify Pool {reviewedQuestions.length > 0 ? `(${reviewedQuestions.length})` : ''}</span>
          </div>

          <div
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '7px 16px',
              borderRadius: 999,
              background: wizardStep === 3 ? 'linear-gradient(135deg, #1E40AF 0%, #2563EB 100%)' : '#FFFFFF',
              color: wizardStep === 3 ? '#ffffff' : '#334E68',
              border: wizardStep === 3 ? 'none' : '1px solid #CBD5E1',
              fontWeight: 700,
              fontSize: 12,
              boxShadow: wizardStep === 3 ? '0 4px 14px rgba(37, 99, 235, 0.3)' : '0 1px 3px rgba(0,0,0,0.03)',
              opacity: wizardStep === 3 ? 1 : 0.65
            }}
          >
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 18,
              height: 18,
              borderRadius: '50%',
              background: wizardStep === 3 ? 'rgba(255,255,255,0.28)' : '#EFF6FF',
              color: wizardStep === 3 ? '#FFFFFF' : '#1D4ED8',
              fontSize: 10.5,
              fontWeight: 800
            }}>3</span>
            <span>Vault Locked &amp; Exam Blueprint</span>
          </div>
        </div>
      </div>

      {wizardError && <ApiErrorAlert error={wizardError} onDismiss={() => setWizardError(null)} />}

      {noActiveStationBlocked && (
        <div
          role="alert"
          style={{
            background: '#FEF2F2',
            border: '1.5px solid #FCA5A5',
            borderRadius: 12,
            padding: '12px 16px',
            color: '#991B1B',
            fontSize: 13,
            fontWeight: 700,
            marginBottom: 12,
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <span>
            🚫 {stationReadiness?.message || 'No print station is active yet. Ask the Print Operator and two COE approvers to activate a print station before uploading questions.'}
          </span>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => api.getTeacherStationReadiness().then(res => setStationReadiness(res)).catch(() => {})}
            style={{ fontSize: 12, fontWeight: 700, border: '1px solid #FCA5A5', borderRadius: 8, padding: '5px 10px', color: '#991B1B' }}
          >
            ↻ Re-Check
          </button>
        </div>
      )}

      {!noActiveStationBlocked && stationReadiness?.backup_station_recommended && (
        <div
          style={{
            background: '#FFFBEB',
            border: '1px solid #FCD34D',
            borderRadius: 10,
            padding: '8px 14px',
            color: '#92400E',
            fontSize: 12,
            fontWeight: 600,
            marginBottom: 10,
          }}
        >
          💡 <strong>Tip:</strong> Only 1 print station is active. Recommending a second backup print station so exams can still print and be re-wrapped if one PC fails.
        </div>
      )}

      {/* ── STEP 1: TEACHER QUESTION AUTHORING & POOL (BENTO 2-COLUMN) ── */}
      {wizardStep === 1 && (
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 1fr) 290px',
          gap: 18,
          alignItems: 'start'
        }}>
          {/* ── LEFT COLUMN: MAIN FORM ── */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {/* Box 0: CHOOSE PAPER CREATION FORMAT (THEORY vs MCQ) */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 10,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between'
              }}>
                <span>CHOOSE PAPER CREATION FORMAT</span>
                <span style={{
                  fontSize: 10.5,
                  padding: '2px 8px',
                  borderRadius: 6,
                  background: paperFormatMode === 'mcq' ? 'rgba(124, 58, 237, 0.12)' : 'rgba(30, 64, 175, 0.1)',
                  color: paperFormatMode === 'mcq' ? '#7C3AED' : '#1E40AF',
                  fontWeight: 800
                }}>
                  {paperFormatMode === 'mcq' ? '🎯 OBJECTIVE (MCQ) MODE ACTIVE' : '📝 DESCRIPTIVE (THEORY) MODE ACTIVE'}
                </span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
                {/* Theory Paper Option */}
                <div
                  onClick={() => setPaperFormatMode('theory')}
                  style={{
                    padding: '14px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: paperFormatMode === 'theory' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: paperFormatMode === 'theory' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 12,
                    transition: 'all 0.2s ease',
                    boxShadow: paperFormatMode === 'theory' ? '0 4px 14px rgba(30, 64, 175, 0.12)' : 'none'
                  }}
                >
                  <div style={{
                    fontSize: 24,
                    width: 42,
                    height: 42,
                    borderRadius: 10,
                    background: paperFormatMode === 'theory' ? 'rgba(30, 64, 175, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    📝
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 2 }}>
                      <span style={{ fontWeight: 800, fontSize: 13.5, color: paperFormatMode === 'theory' ? 'var(--primary, #1E40AF)' : 'var(--text-primary)' }}>
                        Theory Paper (Descriptive)
                      </span>
                      {paperFormatMode === 'theory' && (
                        <span style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--primary, #1E40AF)', boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)' }} />
                      )}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.35 }}>
                      Subjective questions (2M, 5M, 10M) with sub-questions, steps, diagrams, and Bloom's cognitive levels.
                    </div>
                  </div>
                </div>

                {/* MCQ Paper Option */}
                <div
                  onClick={() => setPaperFormatMode('mcq')}
                  style={{
                    padding: '14px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: paperFormatMode === 'mcq' ? '2px solid #7C3AED' : '1px solid var(--border)',
                    background: paperFormatMode === 'mcq' ? 'rgba(124, 58, 237, 0.05)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 12,
                    transition: 'all 0.2s ease',
                    boxShadow: paperFormatMode === 'mcq' ? '0 4px 14px rgba(124, 58, 237, 0.12)' : 'none'
                  }}
                >
                  <div style={{
                    fontSize: 24,
                    width: 42,
                    height: 42,
                    borderRadius: 10,
                    background: paperFormatMode === 'mcq' ? 'rgba(124, 58, 237, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    🔘
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 2 }}>
                      <span style={{ fontWeight: 800, fontSize: 13.5, color: paperFormatMode === 'mcq' ? '#7C3AED' : 'var(--text-primary)' }}>
                        MCQ Paper (Objective)
                      </span>
                      {paperFormatMode === 'mcq' && (
                        <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#7C3AED', boxShadow: '0 0 8px rgba(124, 58, 237, 0.5)' }} />
                      )}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.35 }}>
                      Multiple choice questions (1M / 2M) with options (A, B, C, D), automatic answer keys, and instant grading.
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Box 1: SELECT ASSESSMENT / EXAM CATEGORY */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 12
              }}>
                SELECT ASSESSMENT / EXAM CATEGORY
              </div>
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
                gap: 12
              }}>
                {/* Class Test 1 (IA - 1) */}
                <div
                  onClick={() => { setExamType('ia1'); load20MarkIaFormat(); }}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'ia1' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'ia1' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>📝</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Class Test 1 (IA - 1)
                    </span>
                  </div>
                  {examType === 'ia1' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>

                {/* Class Test 2 (IA - 2) */}
                <div
                  onClick={() => { setExamType('ia2'); load20MarkIaFormat(); }}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'ia2' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'ia2' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>📝</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Class Test 2 (IA - 2)
                    </span>
                  </div>
                  {examType === 'ia2' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>

                {/* Semester End (ESE) */}
                <div
                  onClick={() => setExamType('ese')}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'ese' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'ese' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>🎓</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Semester End (ESE)
                    </span>
                  </div>
                  {examType === 'ese' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>

                {/* Custom / Remedial */}
                <div
                  onClick={() => setExamType('custom')}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'custom' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'custom' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>⚙️</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Custom / Remedial
                    </span>
                  </div>
                  {examType === 'custom' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>
              </div>
            </div>

            {/* Box 2: PAPER DETAILS */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 12
              }}>
                PAPER DETAILS
              </div>
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'minmax(320px, 2.2fr) minmax(200px, 1.2fr) minmax(160px, 1fr)',
                gap: 16,
                alignItems: 'start'
              }}>
                {/* Subject Dropdown Filtered to Logged-in Faculty's Allocated Courses */}
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
                    <label style={{ fontSize: 11, color: 'var(--text-muted)', fontWeight: 700 }}>
                      Assigned Teaching Course / Subject
                    </label>
                    <span style={{
                      fontSize: 9.5,
                      fontWeight: 800,
                      color: '#059669',
                      background: 'rgba(5, 150, 105, 0.1)',
                      padding: '2px 7px',
                      borderRadius: 4,
                      border: '1px solid rgba(5, 150, 105, 0.25)',
                      whiteSpace: 'nowrap'
                    }}>
                      {scopeRestricted
                        ? `🔒 SCOPED (${scopedAssignments?.length || 0} ASSIGNED)`
                        : scopeLoading
                          ? '⏳ SYNCING SCOPE...'
                          : '🔒 FACULTY ISOLATION ACTIVE'}
                    </span>
                  </div>

                  {scopeRestricted && scopedDepartments.length > 1 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginBottom: 8 }}>
                      <button
                        type="button"
                        onClick={() => { setDeptScopeFilter('ALL'); setSelectedCourseIdx(0); }}
                        style={{
                          padding: '3px 9px',
                          borderRadius: 999,
                          fontSize: 10.5,
                          fontWeight: 700,
                          border: `1px solid ${deptScopeFilter === 'ALL' ? '#1E3A8A' : '#CBD5E1'}`,
                          background: deptScopeFilter === 'ALL' ? '#1E3A8A' : '#FFFFFF',
                          color: deptScopeFilter === 'ALL' ? '#FFFFFF' : '#475569',
                          cursor: 'pointer',
                        }}
                      >
                        All ({scopedAssignments.length})
                      </button>
                      {scopedDepartments.map(dc => (
                        <button
                          key={dc}
                          type="button"
                          onClick={() => { setDeptScopeFilter(dc); setSelectedCourseIdx(0); }}
                          style={{
                            padding: '3px 9px',
                            borderRadius: 999,
                            fontSize: 10.5,
                            fontWeight: 700,
                            border: `1px solid ${deptScopeFilter === dc ? '#0F766E' : '#CBD5E1'}`,
                            background: deptScopeFilter === dc ? '#0F766E' : '#FFFFFF',
                            color: deptScopeFilter === dc ? '#FFFFFF' : '#475569',
                            cursor: 'pointer',
                          }}
                        >
                          {dc}
                        </button>
                      ))}
                    </div>
                  )}

                  {(!customSubjectActive || scopeRestricted) ? (
                    <select
                      className="inp"
                      value={typedSubject}
                      onChange={e => {
                        const val = e.target.value;
                        if (val === '__ADD_CUSTOM__' && !scopeRestricted) {
                          setCustomSubjectActive(true);
                          return;
                        }
                        setTypedSubject(val);
                        const fIdx = facultyAssignedCourses.findIndex(c => c.subject === val);
                        if (fIdx !== -1) setSelectedCourseIdx(fIdx);
                        if (setControllerSubject) setControllerSubject(val);
                      }}
                      style={{
                        fontWeight: 700,
                        fontSize: 13.5,
                        height: 42,
                        width: '100%',
                        cursor: 'pointer',
                        borderColor: 'var(--primary, #1E40AF)',
                        borderRadius: 10,
                        padding: '0 32px 0 12px',
                        background: '#ffffff',
                        boxShadow: '0 1px 3px rgba(0,0,0,0.06)'
                      }}
                    >
                      {facultyAssignedCourses.map((c, i) => (
                        <option key={c.id || i} value={c.subject}>
                          📚 {c.label || `${c.subject} (${c.code || c.year?.split(' ')?.[0] || 'Core'})`}
                        </option>
                      ))}
                      {!scopeRestricted && (
                        <option value="__ADD_CUSTOM__">➕ Author for Another / Special Subject...</option>
                      )}
                    </select>
                  ) : (
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                      <input
                        className="inp"
                        style={{ fontWeight: 700, fontSize: 13, height: 42, flex: 1, borderRadius: 10 }}
                        value={typedSubject}
                        onChange={e => {
                          setTypedSubject(e.target.value);
                          if (setControllerSubject) setControllerSubject(e.target.value);
                        }}
                        placeholder="Type special/elective course name..."
                      />
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 11, height: 42, padding: '0 10px', borderRadius: 10 }}
                        onClick={() => {
                          setCustomSubjectActive(false);
                          setTypedSubject(activeCourse.subject);
                        }}
                      >
                        ← Assigned
                      </button>
                    </div>
                  )}

                  {/* Institutional Course Allocation Info */}
                  <div style={{
                    marginTop: 8,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    background: 'rgba(30, 64, 175, 0.05)',
                    border: '1px solid rgba(30, 64, 175, 0.16)',
                    borderRadius: 8,
                    padding: '6px 10px',
                    fontSize: 11
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span>🏛️</span>
                      <span style={{ color: 'var(--text-muted)' }}>Class &amp; Sem:</span>
                      <strong style={{ color: '#1E40AF' }}>
                        {activeCourse?.year || 'BE (Final Year)'} · {activeCourse?.semester || 'Semester VII'}
                      </strong>
                    </div>
                    <span style={{
                      fontSize: 10,
                      background: '#FFFFFF',
                      border: '1px solid #CBD5E1',
                      padding: '2px 6px',
                      borderRadius: 4,
                      fontWeight: 800,
                      color: '#334155'
                    }}>
                      {activeCourse?.code || 'ITC701'}
                    </span>
                  </div>
                </div>

                {/* Paper Setter */}
                <div>
                  <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 6, fontWeight: 700 }}>
                    Paper Setter / Faculty
                  </label>
                  <div style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    height: 42,
                    padding: '0 12px',
                    background: 'var(--bg-glass)',
                    borderRadius: 10,
                    border: '1px solid var(--border)'
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontSize: 15 }}>👩‍🏫</span>
                      <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>
                        {teacherUser?.name || 'Prof. S. Patil'}
                      </span>
                    </div>
                    <span style={{
                      fontSize: 9.5,
                      fontWeight: 800,
                      background: 'rgba(99, 102, 241, 0.12)',
                      color: 'var(--violet, #6366f1)',
                      padding: '2px 6px',
                      borderRadius: 4
                    }}>
                      {teacherUser?.id || 'TR-101'}
                    </span>
                  </div>
                </div>

                {/* USB Token PIN */}
                <div>
                  <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 6, fontWeight: 700 }}>
                    USB Token Security PIN
                  </label>
                  <input
                    type="password"
                    value={pin}
                    onChange={e => setPin(e.target.value)}
                    placeholder="••••"
                    className="inp"
                    style={{ textAlign: 'center', letterSpacing: 4, fontWeight: 800, fontSize: 15, height: 42, borderRadius: 10 }}
                  />
                </div>
              </div>
            </div>

            {/* Box 3: ADD QUESTIONS VIA */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 12
              }}>
                ADD QUESTIONS VIA
              </div>

              {/* 2 Tiles Mode Selector */}
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                gap: 12,
                marginBottom: 14
              }}>
                <div
                  onClick={() => setInputMode('files')}
                  style={{
                    padding: '12px 14px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: inputMode === 'files' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: inputMode === 'files' ? 'rgba(30, 64, 175, 0.04)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 12,
                    transition: 'all 0.2s ease'
                  }}
                >
                  <div style={{
                    fontSize: 22,
                    width: 40,
                    height: 40,
                    borderRadius: 10,
                    background: inputMode === 'files' ? 'rgba(30, 64, 175, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    📁
                  </div>
                  <div>
                    <div style={{
                      fontSize: 13,
                      fontWeight: 800,
                      color: inputMode === 'files' ? 'var(--primary, #1E40AF)' : 'var(--text-primary)',
                      marginBottom: 2
                    }}>
                      1. Upload Question Paper
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.3 }}>
                      Upload PDF, Word (DOCX), or scanned pages with 2M &amp; 5M pools
                    </div>
                  </div>
                </div>

                <div
                  onClick={() => setInputMode('text')}
                  style={{
                    padding: '12px 14px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: inputMode === 'text' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: inputMode === 'text' ? 'rgba(30, 64, 175, 0.04)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 12,
                    transition: 'all 0.2s ease'
                  }}
                >
                  <div style={{
                    fontSize: 22,
                    width: 40,
                    height: 40,
                    borderRadius: 10,
                    background: inputMode === 'text' ? 'rgba(30, 64, 175, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    ✍️
                  </div>
                  <div>
                    <div style={{
                      fontSize: 13,
                      fontWeight: 800,
                      color: inputMode === 'text' ? 'var(--primary, #1E40AF)' : 'var(--text-primary)',
                      marginBottom: 2
                    }}>
                      2. Type or Paste Questions
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.3 }}>
                      Directly copy-paste questions into 2M &amp; 5M sections or text box
                    </div>
                  </div>
                </div>
              </div>

              {/* Mode 1: Multi-Page Upload */}
              {inputMode === 'files' && (
                <div>
                  <input
                    type="file"
                    ref={fileInputRef}
                    onChange={handleFileChange}
                    multiple
                    accept=".pdf,.docx,image/*,.txt,.md"
                    style={{ display: 'none' }}
                  />
                  <div
                    onClick={() => fileInputRef.current?.click()}
                    style={{
                      border: '1.5px dashed var(--border)',
                      borderRadius: 14,
                      padding: '24px 18px',
                      textAlign: 'center',
                      cursor: running || previewLoading ? 'not-allowed' : 'pointer',
                      background: 'var(--bg-glass)',
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'center',
                      gap: 6,
                      transition: 'all 0.2s ease'
                    }}
                  >
                    <div style={{ fontSize: 36, lineHeight: 1 }}>📑</div>
                    <div style={{ fontWeight: 800, fontSize: 14.5, color: 'var(--text-primary)' }}>
                      {selectedFiles.length > 0
                        ? `Selected ${selectedFiles.length} file(s) for Question Pool`
                        : 'Click or Drag to Upload Exam Paper'}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', maxWidth: 440 }}>
                      PDF, Word DOCX, Images · Multi-page supported · AI OCR &amp; Auto-Spellcheck
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{
                        fontSize: 12,
                        padding: '6px 18px',
                        marginTop: 6,
                        borderRadius: 8,
                        fontWeight: 700
                      }}
                      onClick={(e) => { e.stopPropagation(); fileInputRef.current?.click(); }}
                    >
                      + Choose Files
                    </button>
                  </div>

                  {/* Selected Files List */}
                  {selectedFiles.length > 0 && (
                    <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
                      {selectedFiles.map((f, i) => (
                        <div key={i} className="multi-file-item" style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          padding: '8px 12px',
                          background: 'var(--bg-glass)',
                          borderRadius: 8,
                          border: '1px solid var(--border)'
                        }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
                            <span>{getFileIcon(f)}</span>
                            <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{f.name}</span>
                            <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>({(f.size / 1024).toFixed(1)} KB)</span>
                          </div>
                          <button
                            type="button"
                            style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 14 }}
                            onClick={() => removeFile(i)}
                            title="Remove file"
                          >
                            ✕
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Mode 2: Type or Paste Questions */}
              {inputMode === 'text' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <div style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: 10,
                    padding: '10px 14px',
                    background: 'var(--bg-glass)',
                    borderRadius: 10,
                    border: '1px solid var(--border)'
                  }}>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      style={{
                        fontSize: 11.5,
                        padding: '4px 12px',
                        fontWeight: 800,
                        borderColor: 'var(--primary, #1E40AF)',
                        color: 'var(--primary, #1E40AF)'
                      }}
                      onClick={() => {
                        setTypedSubject('Information Retrieval');
                        if (examType === 'ese') {
                          setTypedContent2M(
                            "1. What is Precision and Recall in Information Retrieval?\n2. Explain Inverted Index with a neat diagram.\n3. Differentiate between Boolean and Vector Space Model.\n4. Explain TF-IDF term weighting calculation.\n5. Discuss Web Crawler architecture.\n6. Explain Latent Semantic Indexing (LSI)."
                          );
                          setTypedContent5M(
                            "1. Explain the Vector Space Model in detail with cosine similarity computation for query Q.\n2. Explain PageRank algorithm and HITS algorithm with graph examples.\n3. Describe Text Categorization using Naive Bayes classifier.\n4. Explain Query Expansion techniques and Rocchio Relevance Feedback."
                          );
                          toast.success('Loaded Mumbai University 80M ESE sample questions (5M & 10M)!');
                        } else {
                          setTypedContent2M("1. Differentiate between Information Retrieval and Data Retrieval.\n2. Differentiate between a Web Browser and a Search Engine.\n3. Define Information Retrieval.\n4. What is stop-word elimination?");
                          setTypedContent5M("1. Explain the major components of an Information System.\n2. Explain the taxonomy of Information Retrieval Models.\n3. Explain the Vector Space Model.\n4. Explain Query and Types of Query Language with suitable examples.");
                          toast.success('Loaded official VPPCOE 20M IA template questions (2M & 5M)!');
                        }
                      }}
                    >
                      ⚡ Auto-fill {examType === 'ese' ? 'MU 80M ESE Sample' : 'VPPCOE 20M IA Sample'}
                    </button>

                    <div style={{ display: 'flex', gap: 4, background: 'rgba(0,0,0,0.04)', padding: '2px', borderRadius: 8 }}>
                      <button
                        type="button"
                        className={`filter-btn ${quickPasteMode === 'pools' ? 'active' : ''}`}
                        style={{ padding: '4px 10px', fontSize: 11, borderRadius: 6 }}
                        onClick={() => setQuickPasteMode('pools')}
                      >
                        🔀 Two Separate Sections ({currentSchemeConfig.sections[0].label} &amp; {currentSchemeConfig.sections[1].label})
                      </button>
                      <button
                        type="button"
                        className={`filter-btn ${quickPasteMode === 'combined' ? 'active' : ''}`}
                        style={{ padding: '4px 10px', fontSize: 11, borderRadius: 6 }}
                        onClick={() => setQuickPasteMode('combined')}
                      >
                        📄 Single Box
                      </button>
                    </div>
                  </div>

                  {quickPasteMode === 'pools' ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                      {/* Section 1 */}
                      <div style={{
                        background: 'rgba(0, 242, 254, 0.03)',
                        border: '1px solid rgba(0, 242, 254, 0.25)',
                        borderRadius: 12,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                          <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--cyan)' }}>
                            📌 Section 1: {currentSchemeConfig.sections[0].label} ({currentSchemeConfig.sections[0].role})
                          </span>
                          <button
                            type="button"
                            className="spell-clean-btn"
                            style={{ fontSize: 10.5, padding: '2px 8px' }}
                            onClick={() => runLiveSpellcheck(typedContent2M, currentSchemeConfig.sections[0].key)}
                          >
                            ✨ Auto-Correct
                          </button>
                        </div>
                        <textarea
                          className="inp"
                          rows={4}
                          style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.5, fontSize: 12.5 }}
                          placeholder={currentSchemeConfig.sections[0].placeholder || `Paste ${currentSchemeConfig.sections[0].label} here...`}
                          value={typedContent2M}
                          onChange={e => setTypedContent2M(e.target.value)}
                        />
                      </div>

                      {/* Section 2 */}
                      <div style={{
                        background: 'rgba(245, 158, 11, 0.03)',
                        border: '1px solid rgba(245, 158, 11, 0.25)',
                        borderRadius: 12,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                          <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--amber)' }}>
                            📌 Section 2: {currentSchemeConfig.sections[1].label} ({currentSchemeConfig.sections[1].role})
                          </span>
                          <button
                            type="button"
                            className="spell-clean-btn"
                            style={{ fontSize: 10.5, padding: '2px 8px' }}
                            onClick={() => runLiveSpellcheck(typedContent5M, currentSchemeConfig.sections[1].key)}
                          >
                            ✨ Auto-Correct
                          </button>
                        </div>
                        <textarea
                          className="inp"
                          rows={4}
                          style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.5, fontSize: 12.5 }}
                          placeholder={currentSchemeConfig.sections[1].placeholder || `Paste ${currentSchemeConfig.sections[1].label} here...`}
                          value={typedContent5M}
                          onChange={e => setTypedContent5M(e.target.value)}
                        />
                      </div>
                    </div>
                  ) : (
                    <div>
                      <textarea
                        className="inp"
                        rows={7}
                        style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.5, fontSize: 12.5 }}
                        placeholder="Paste questions here..."
                        value={typedContent}
                        onChange={e => setTypedContent(e.target.value)}
                      />
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Box 4: Course Outcome (CO) System Configuration */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '14px 18px',
              boxShadow: 'var(--shadow-card)',
              display: 'flex',
              flexDirection: 'column',
              gap: 10
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 15 }}>🎯</span>
                  <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--text-primary)' }}>
                    Course Outcome (CO) System Configuration
                  </span>
                </div>
                <div style={{ display: 'flex', background: 'var(--bg-glass)', padding: 2, borderRadius: 8, border: '1px solid var(--border)' }}>
                  <button
                    type="button"
                    style={{
                      background: coOption === 'default' ? '#1c1917' : 'transparent',
                      color: coOption === 'default' ? '#ffffff' : 'var(--text-muted)',
                      border: 'none',
                      padding: '3px 10px',
                      borderRadius: 6,
                      fontSize: 10.5,
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    onClick={() => setCoOption('default')}
                  >
                    Default OBE (CO1–CO6)
                  </button>
                  <button
                    type="button"
                    style={{
                      background: coOption === 'custom' ? '#1c1917' : 'transparent',
                      color: coOption === 'custom' ? '#ffffff' : 'var(--text-muted)',
                      border: 'none',
                      padding: '3px 10px',
                      borderRadius: 6,
                      fontSize: 10.5,
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    onClick={() => setCoOption('custom')}
                  >
                    Custom Course Outcomes
                  </button>
                </div>
              </div>

              {coOption === 'default' ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  {['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                    <span key={c} style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 4,
                      padding: '2px 8px',
                      borderRadius: 6,
                      background: 'rgba(22, 101, 52, 0.08)',
                      color: '#166534',
                      fontSize: 11,
                      fontWeight: 800,
                      border: '1px solid rgba(22, 101, 52, 0.2)'
                    }}>
                      <span style={{ width: 6, height: 6, borderRadius: '50%', background: '#166534' }} />
                      {c}
                    </span>
                  ))}
                  <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 4 }}>
                    Standard Mumbai University OBE Outcomes
                  </span>
                </div>
              ) : (
                <div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 8 }}>
                    {customCos.map((c, i) => (
                      <div key={i} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(16,185,129,0.08)', border: '1px solid rgba(16,185,129,0.25)', padding: '4px 10px', borderRadius: 6, fontSize: 11.5 }}>
                        <span style={{ color: 'var(--emerald)', fontWeight: 600 }}>{c}</span>
                        <button
                          type="button"
                          style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 11 }}
                          onClick={() => handleRemoveCustomCo(i)}
                        >
                          ✕
                        </button>
                      </div>
                    ))}
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input
                      type="text"
                      className="inp"
                      style={{ flex: 1, fontSize: 11.5, padding: '4px 8px' }}
                      placeholder="e.g. CO5: Formulate intrusion detection strategies"
                      value={newCoText}
                      onChange={e => setNewCoText(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 11, padding: '4px 10px' }}
                      onClick={handleAddCustomCo}
                    >
                      + Add CO
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* PRIMARY ACTION BUTTON */}
            <button
              className={`btn btn-primary w-full ${previewLoading || running || noActiveStationBlocked ? 'btn-disabled' : ''}`}
              style={{
                padding: '14px 20px',
                fontSize: 14.5,
                fontWeight: 800,
                borderRadius: 12,
                boxShadow: '0 4px 14px rgba(30, 64, 175, 0.25)'
              }}
              onClick={openLastGlimpsePreview}
              disabled={previewLoading || running || noActiveStationBlocked}
              title={noActiveStationBlocked ? 'Activate at least one print station before uploading questions.' : undefined}
            >
              {noActiveStationBlocked
                ? '🚫 Blocked — No Active Print Station'
                : previewLoading
                ? '↻  Extracting Questions & Checking Spelling...'
                : '⚡ Extract & Review Questions — Proceed to Step 2 →'}
            </button>
          </div>

          {/* ── RIGHT COLUMN: SIDEBAR WIDGETS ── */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Sidebar Card 1: Scheme Card */}
            <div style={{
              background: 'rgba(30, 64, 175, 0.03)',
              border: '1px solid rgba(30, 64, 175, 0.25)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 17 }}>🏆</span>
                <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                  {currentSchemeConfig.title}
                </span>
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', lineHeight: 1.45 }}>
                {examType === 'ia1' || examType === 'ia2' ? (
                  <>
                    Q.1 compulsory: 3 sub-parts (2M + 2M + 1M = 5 Marks). Q.2–Q.5: 5 Marks each. Students attempt any 3 of 4 = 15 Marks.
                  </>
                ) : examType === 'ese' ? (
                  <>
                    Q.1 short notes: attempt 4 of 6 (5M each = 20M). Q.2–Q.6 long questions: attempt any 3 (20M each, sub-parts 10M+10M = 60M). Total: 80 Marks.
                  </>
                ) : (
                  'University scheme with comprehensive multi-tier examination syllabus blueprint.'
                )}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 6, borderTop: '1px solid var(--border)' }}>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Max Marks:</span>
                <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)', fontSize: 12.5 }}>
                  {currentSchemeConfig.maxMarks}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: '#166534', fontWeight: 700 }}>
                <span>✓</span> {currentSchemeConfig.sections.map(s => s.label).join(' & ')} Active
              </div>
            </div>

            {/* Sidebar Card 2: Confidential Sandbox */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              border: '1px solid var(--border)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 15 }}>🔒</span>
                <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--text-primary)' }}>
                  Confidential Sandbox
                </span>
              </div>
              <p style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.45, margin: 0 }}>
                Your questions are zero-knowledge encrypted with AES-256-GCM. No other faculty can inspect or view your questions.
              </p>
            </div>

            {/* Sidebar Card 3: POOL STATUS */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              border: '1px solid var(--border)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between'
              }}>
                <div style={{
                  fontSize: 10.5,
                  fontWeight: 800,
                  letterSpacing: '0.06em',
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase'
                }}>
                  POOL STATUS
                </div>
                <span style={{
                  fontSize: 10.5,
                  fontWeight: 800,
                  padding: '2px 7px',
                  borderRadius: 6,
                  background: 'rgba(30, 64, 175, 0.08)',
                  color: 'var(--primary, #1E40AF)',
                  border: '1px solid rgba(30, 64, 175, 0.2)'
                }}>
                  {currentSchemeConfig.shortTitle}
                </span>
              </div>

              {/* Dynamic Section 1 */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                  <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
                    {currentSchemeConfig.sections[0].label}
                  </span>
                  <span style={{ color: 'var(--text-muted)', fontWeight: 700 }}>
                    {poolMetrics.sec1Count}/{poolMetrics.sec1Target}
                  </span>
                </div>
                <div style={{ height: 5, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
                  <div style={{
                    height: '100%',
                    width: `${Math.min(100, (poolMetrics.sec1Count / Math.max(1, poolMetrics.sec1Target)) * 100)}%`,
                    background: poolMetrics.sec1Count >= poolMetrics.sec1Target ? '#166534' : 'var(--amber)',
                    borderRadius: 3,
                    transition: 'width 0.3s ease'
                  }} />
                </div>
              </div>

              {/* Dynamic Section 2 */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                  <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
                    {currentSchemeConfig.sections[1].label}
                  </span>
                  <span style={{ color: 'var(--text-muted)', fontWeight: 700 }}>
                    {poolMetrics.sec2Count}/{poolMetrics.sec2Target}
                  </span>
                </div>
                <div style={{ height: 5, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
                  <div style={{
                    height: '100%',
                    width: `${Math.min(100, (poolMetrics.sec2Count / Math.max(1, poolMetrics.sec2Target)) * 100)}%`,
                    background: poolMetrics.sec2Count >= poolMetrics.sec2Target ? '#166534' : 'var(--amber)',
                    borderRadius: 3,
                    transition: 'width 0.3s ease'
                  }} />
                </div>
              </div>

              {/* Any Other Extracted Mark Categories (e.g. 15M, 20M if present in pool) */}
              {poolMetrics.otherMarksList?.map((item) => (
                <div key={item.marks}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                    <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
                      {item.label}
                    </span>
                    <span style={{ color: 'var(--text-muted)', fontWeight: 700 }}>
                      {item.count} Questions
                    </span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
                    <div style={{
                      height: '100%',
                      width: '100%',
                      background: '#166534',
                      borderRadius: 3
                    }} />
                  </div>
                </div>
              ))}

              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                paddingTop: 6,
                borderTop: '1px solid var(--border)',
                fontSize: 10.5
              }}>
                <span style={{ color: 'var(--text-muted)' }}>Pool Question Value:</span>
                <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)' }}>
                  {poolMetrics.totalCalculatedMarks} Marks
                </span>
              </div>
            </div>

            {/* Sidebar Card 4: BLOOM'S TAXONOMY & OBE COGNITIVE RADAR */}
            <div className="blooms-radar-card">
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between'
              }}>
                <div style={{
                  fontSize: 10.5,
                  fontWeight: 800,
                  letterSpacing: '0.06em',
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6
                }}>
                  <span>📊</span> BLOOM'S OBE MATRIX
                </div>
                <span style={{
                  fontSize: 10,
                  fontWeight: 800,
                  padding: '2px 6px',
                  borderRadius: 6,
                  background: 'rgba(5, 150, 105, 0.1)',
                  color: '#059669',
                  border: '1px solid rgba(5, 150, 105, 0.25)'
                }}>
                  NBA L1–L6
                </span>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {/* L1-L2 Recall & Conceptual */}
                <div className="blooms-tier-bar">
                  <div className="blooms-tier-info">
                    <span style={{ color: '#0F2547', fontWeight: 700 }}>L1–L2 Remember &amp; Understand</span>
                    <span style={{ color: '#0284C7', fontWeight: 800 }}>40%</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: '#E2E8F0', overflow: 'hidden' }}>
                    <div style={{ height: '100%', width: '40%', background: '#0284C7', borderRadius: 3 }} />
                  </div>
                </div>

                {/* L3-L4 Apply & Analyze */}
                <div className="blooms-tier-bar">
                  <div className="blooms-tier-info">
                    <span style={{ color: '#0F2547', fontWeight: 700 }}>L3–L4 Apply &amp; Analyze</span>
                    <span style={{ color: '#059669', fontWeight: 800 }}>45%</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: '#E2E8F0', overflow: 'hidden' }}>
                    <div style={{ height: '100%', width: '45%', background: '#059669', borderRadius: 3 }} />
                  </div>
                </div>

                {/* L5-L6 Evaluate & Create */}
                <div className="blooms-tier-bar">
                  <div className="blooms-tier-info">
                    <span style={{ color: '#0F2547', fontWeight: 700 }}>L5–L6 Evaluate &amp; Create</span>
                    <span style={{ color: '#D97706', fontWeight: 800 }}>15%</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: '#E2E8F0', overflow: 'hidden' }}>
                    <div style={{ height: '100%', width: '15%', background: '#D97706', borderRadius: 3 }} />
                  </div>
                </div>
              </div>

              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                paddingTop: 8,
                borderTop: '1px solid #E2E8F0',
                fontSize: 10.5
              }}>
                <span style={{ color: 'var(--text-muted)' }}>Outcome Alignment:</span>
                <span style={{ fontWeight: 800, color: '#059669' }}>
                  ✓ 100% MU Compliant
                </span>
              </div>
            </div>

            {/* Sidebar Card 5: QUICK HELP */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              border: '1px solid var(--border)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase'
              }}>
                QUICK HELP
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                <button
                  type="button"
                  style={{
                    background: 'none', border: 'none', padding: 0,
                    display: 'flex', alignItems: 'center', gap: 8,
                    fontSize: 11.5, color: 'var(--text-secondary)', cursor: 'pointer', textAlign: 'left'
                  }}
                  onClick={() => toast('How to set questions: Upload your 2M and 5M question sheets or paste questions directly. The system extracts questions and preserves mark weights automatically.', { icon: '📖' })}
                >
                  <span>📖</span> How to set questions
                </button>
                <button
                  type="button"
                  style={{
                    background: 'none', border: 'none', padding: 0,
                    display: 'flex', alignItems: 'center', gap: 8,
                    fontSize: 11.5, color: 'var(--text-secondary)', cursor: 'pointer', textAlign: 'left'
                  }}
                  onClick={() => toast('Security & Encryption: All questions undergo client-side zero-knowledge AES-256-GCM encryption before reaching the vault. Only the air-gapped exam room USB token can decrypt them.', { icon: '⚙️' })}
                >
                  <span>⚙️</span> Security &amp; encryption guide
                </button>
                <button
                  type="button"
                  style={{
                    background: 'none', border: 'none', padding: 0,
                    display: 'flex', alignItems: 'center', gap: 8,
                    fontSize: 11.5, color: 'var(--text-secondary)', cursor: 'pointer', textAlign: 'left'
                  }}
                  onClick={() => toast('CO Mapping: Questions are automatically mapped to Mumbai University OBE Course Outcomes (CO1 to CO6). You can customize these mappings in Step 2.', { icon: '🗂️' })}
                >
                  <span>🗂️</span> CO mapping guide
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ── STEP 2: IN-PAGE REVIEW & VERIFY QUESTION POOL (NO POPUP MODAL) ── */}
      {wizardStep === 2 && (
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {/* Header with Dual View Mode Toggle */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <div>
              <h2 className="section-title" style={{ fontSize: 20, fontWeight: 800, display: 'flex', alignItems: 'center', gap: 10 }}>
                <span>👁️</span> Step 2: Review & Verify Question Pool
              </h2>
              <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 4 }}>
                Review extracted questions, edit marks/difficulty/COs, revert auto-spellchecks, or split composite questions.
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              {/* Dual View Mode Toggle: Cards vs Excel Grid */}
              <div className="view-mode-toggle">
                <button
                  type="button"
                  className={`view-mode-btn ${reviewViewMode === 'cards' ? 'active' : ''}`}
                  onClick={() => setReviewViewMode('cards')}
                  title="Visual question cards layout"
                >
                  <span>🗂️</span> Cards View
                </button>
                <button
                  type="button"
                  className={`view-mode-btn ${reviewViewMode === 'table' ? 'active' : ''}`}
                  onClick={() => setReviewViewMode('table')}
                  title="Compact Excel spreadsheet grid layout"
                >
                  <span>📊</span> Excel Grid View
                </button>
              </div>

              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 12, padding: '6px 12px' }}
                onClick={() => setWizardStep(1)}
              >
                ← Back to Step 1
              </button>
            </div>
          </div>

          {/* Per-File Extraction Summary & Scanned-PDF Dependency Guidance */}
          {(fileOutcomes.length > 0 || (previewData && Number(previewData.questions_count || reviewedQuestions.length) === 0)) && (
            <div style={{
              background: '#FFFFFF',
              border: '1px solid #CBD5E1',
              borderRadius: 12,
              padding: '12px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}>
              <div style={{ fontSize: 12.5, fontWeight: 800, color: '#0F172A' }}>
                📂 Uploaded File Extraction Status
              </div>
              {fileOutcomes.map((fo, i) => (
                <div
                  key={`${fo.name}-${i}`}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: 8,
                    padding: '6px 10px',
                    borderRadius: 8,
                    background: fo.status === 'success' ? '#F0FDF4' : '#FFFBEB',
                    border: `1px solid ${fo.status === 'success' ? '#BBF7D0' : '#FDE68A'}`,
                    fontSize: 12,
                  }}
                >
                  <div>
                    <strong>{fo.name}</strong>{' '}
                    <span style={{ color: '#64748B' }}>({fo.sizeKb} KB)</span>
                    {fo.warning && (
                      <div style={{ color: '#92400E', marginTop: 2 }}>{fo.warning}</div>
                    )}
                  </div>
                  <StatusPill
                    tone={fo.status === 'success' ? 'success' : fo.status === 'danger' ? 'danger' : 'warning'}
                    label={typeof fo.questionsCount === 'number' ? `${fo.questionsCount} Q(s)` : 'Extracted'}
                  />
                </div>
              ))}
              {fileOutcomes.some(fo => fo.status !== 'success') && (
                <div style={{ fontSize: 11.5, color: '#78350F', background: '#FEF3C7', borderRadius: 8, padding: '8px 10px' }}>
                  <strong>Scanned-PDF OCR Note:</strong> Image-only PDFs fail segmentation when OpenCV (<code>cv2</code>) / EasyOCR
                  runtime libraries are absent or the scan contrast is low. For reliable blind vaulting, upload a selectable-text (vector) PDF or <code>.docx</code>, or paste questions in Step 1.
                </div>
              )}
            </div>
          )}

          {/* Raw OCR Detected Text Review Panel (for manual correction / verification) */}
          {(previewData?.raw_extracted_text || previewData?.raw_ocr_fallback_count > 0) && (
            <div style={{
              background: previewData?.raw_ocr_fallback_count > 0 ? 'rgba(245, 158, 11, 0.08)' : 'var(--bg-panel)',
              border: `1px solid ${previewData?.raw_ocr_fallback_count > 0 ? 'rgba(245, 158, 11, 0.35)' : 'var(--border)'}`,
              borderRadius: 12,
              padding: '10px 14px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ fontSize: 12, fontWeight: 700, color: previewData?.raw_ocr_fallback_count > 0 ? '#B45309' : 'var(--text-primary)' }}>
                  {previewData?.raw_ocr_fallback_count > 0
                    ? '⚠️ Showing actual detected document text (standard numbering was not auto-matched — edit or split below before vaulting).'
                    : `📄 Detected Document Text Preview (${previewData?.filename || 'Uploaded Document'})`}
                </div>
                {previewData?.raw_extracted_text && (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '3px 10px' }}
                    onClick={() => setShowRawExtractedText(v => !v)}
                  >
                    {showRawExtractedText ? '▲ Hide Raw Extracted Text' : '👁️ View Raw Extracted Text'}
                  </button>
                )}
              </div>
              {showRawExtractedText && previewData?.raw_extracted_text && (
                <pre style={{
                  margin: 0,
                  padding: '10px 12px',
                  borderRadius: 8,
                  background: 'rgba(15, 23, 42, 0.05)',
                  border: '1px solid var(--border)',
                  fontSize: 11.5,
                  lineHeight: 1.5,
                  maxHeight: 200,
                  overflowY: 'auto',
                  whiteSpace: 'pre-wrap',
                  fontFamily: 'monospace',
                  color: 'var(--text-primary)',
                }}>
                  {previewData.raw_extracted_text}
                </pre>
              )}
            </div>
          )}

          {/* Auto-Spellcheck Banner with Delete / Revert Controls */}
          {spellingCorrections.length > 0 && (
            <div className="spell-banner" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 20 }}>✨</span>
                  <div>
                    <div style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 13.5 }}>
                      Auto-Spellcheck Suggestions ({spellingCorrections.filter(c => !c.reverted).length} Active, {spellingCorrections.filter(c => c.reverted).length} Reverted):
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                      If the AI made an incorrect change, click <strong>"✕ Keep Original"</strong> to delete that change and restore the teacher's original word.
                    </div>
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '4px 10px', color: 'var(--pink)' }}
                    onClick={handleRevertAllCorrections}
                    title="Discard all AI corrections and restore original teacher text"
                  >
                    ↩️ Revert All to Original
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '4px 10px', color: 'var(--emerald)' }}
                    onClick={handleAcceptAllCorrections}
                    title="Accept all AI corrections"
                  >
                    ✓ Accept All AI Fixes
                  </button>
                </div>
              </div>

              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {spellingCorrections.map((c, i) => (
                  <div
                    key={i}
                    className="spell-chip"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                      padding: '5px 10px',
                      borderRadius: 8,
                      background: c.reverted ? 'rgba(100, 116, 139, 0.15)' : 'rgba(245, 158, 11, 0.12)',
                      border: `1px solid ${c.reverted ? 'rgba(100, 116, 139, 0.3)' : 'rgba(245, 158, 11, 0.35)'}`,
                      fontSize: 12
                    }}
                  >
                    {c.reverted ? (
                      <>
                        <span style={{ color: 'var(--text-muted)' }}>Kept Original:</span>
                        <strong style={{ color: 'var(--text-primary)' }}>{c.original}</strong>
                        <button
                          type="button"
                          onClick={() => handleRevertCorrection(i)}
                          title={`Apply AI fix: "${c.original}" → "${c.corrected}"`}
                          style={{
                            background: 'rgba(16, 185, 129, 0.2)',
                            border: '1px solid rgba(16, 185, 129, 0.4)',
                            color: 'var(--emerald)',
                            borderRadius: 4,
                            padding: '2px 6px',
                            fontSize: 10,
                            cursor: 'pointer',
                            fontWeight: 700,
                            marginLeft: 4
                          }}
                        >
                          ↺ Use AI "{c.corrected}"
                        </button>
                      </>
                    ) : (
                      <>
                        <span style={{ textDecoration: 'line-through', opacity: 0.65, color: 'var(--text-muted)' }}>{c.original}</span>
                        <span>→</span>
                        <strong style={{ color: 'var(--amber)' }}>{c.corrected}</strong>
                        <button
                          type="button"
                          onClick={() => handleRevertCorrection(i)}
                          title={`Revert this word and keep original "${c.original}"`}
                          style={{
                            background: 'rgba(239, 68, 68, 0.15)',
                            border: '1px solid rgba(239, 68, 68, 0.35)',
                            color: 'var(--pink)',
                            borderRadius: 4,
                            padding: '2px 6px',
                            fontSize: 10,
                            cursor: 'pointer',
                            fontWeight: 700,
                            marginLeft: 4
                          }}
                        >
                          ✕ Keep "{c.original}"
                        </button>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Summary Metrics Bar */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'var(--bg-panel)', padding: '12px 18px', borderRadius: 12, border: '1px solid var(--border)', flexWrap: 'wrap', gap: 12 }}>
            <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ fontSize: 11, color: 'var(--text-muted)', fontWeight: 700 }}>Subject:</span>
                {scopeRestricted && Array.isArray(scopedAssignments) && scopedAssignments.length > 0 ? (
                  <select
                    className="inp"
                    aria-label="Assigned Subject"
                    style={{
                      padding: '2px 8px',
                      fontSize: 12,
                      fontWeight: 800,
                      color: '#0F766E',
                      width: 'auto',
                      minWidth: 200,
                      background: 'rgba(13, 148, 136, 0.08)',
                      borderColor: 'rgba(13, 148, 136, 0.35)',
                      height: 30,
                    }}
                    value={typedSubject}
                    onChange={e => {
                      const newSubj = e.target.value;
                      setTypedSubject(newSubj);
                      if (setControllerSubject) setControllerSubject(newSubj);
                      setReviewedQuestions(prev => prev.map(q => ({ ...q, subject: newSubj })));
                    }}
                    title="Restricted to subjects assigned by Institute Admin"
                  >
                    {scopedAssignments.map((c, i) => (
                      <option key={c.id || i} value={c.subject}>
                        {c.label || c.subject}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type="text"
                    className="inp"
                    list="paper-subject-suggestions"
                    style={{
                      padding: '3px 8px',
                      fontSize: 12,
                      fontWeight: 800,
                      color: 'var(--cyan)',
                      width: 'auto',
                      minWidth: 170,
                      background: 'rgba(0,242,254,0.06)',
                      borderColor: 'rgba(0,242,254,0.3)',
                      height: 28
                    }}
                    value={typedSubject}
                    onChange={e => {
                      const newSubj = e.target.value;
                      setTypedSubject(newSubj);
                      if (setControllerSubject) setControllerSubject(newSubj);
                      setReviewedQuestions(prev => prev.map(q => ({ ...q, subject: newSubj })));
                    }}
                    placeholder="Enter subject name..."
                    title="Click to edit subject name before vaulting"
                  />
                )}
              </div>
              <div>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Exam Target: </span>
                <strong style={{ color: 'var(--primary, #1E40AF)' }}>
                  {examType === 'ia1' || examType === 'ia2' ? '20 Marks (Autonomous IA)' : examType === 'ese' ? '60/80 Marks (Semester End)' : 'Custom Exam'}
                </strong>
              </div>
              <div>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Uploaded Question Pool: </span>
                <strong style={{ color: 'var(--emerald)' }}>{reviewedQuestions.length} Questions</strong>
                <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 6 }}>
                  (Bank Total: <strong style={{ color: 'var(--amber)' }}>{totalPreviewMarks}M</strong>)
                </span>
              </div>
              <div style={{
                fontSize: 10.5,
                background: 'rgba(30, 64, 175, 0.08)',
                color: 'var(--primary, #1E40AF)',
                border: '1px solid rgba(30, 64, 175, 0.25)',
                padding: '3px 8px',
                borderRadius: 6,
                fontWeight: 700
              }}>
                ℹ️ Question pool holds {totalPreviewMarks}M of questions so the system can randomize & offer choice brackets for your 20M exam.
              </div>
            </div>

            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <span className="tag tag-easy">🟢 {easyCount} Easy</span>
              <span className="tag tag-medium">🟡 {medCount} Medium</span>
              <span className="tag tag-hard">🔴 {hardCount} Hard</span>
            </div>
          </div>

          {/* VIEW MODE 1: CARDS VIEW */}
          {reviewViewMode === 'cards' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {reviewedQuestions.map((q, idx) => {
                const rawLineCount = (q.content || '').split('\n').map(l => l.trim()).filter(l => l.length > 5).length;
                const statementCount = parseStatementsFromQuestion(q.content || '').length;
                return (
                  <div key={idx} className="glimpse-card">
                    <div className="glimpse-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 14 }}>
                          {q.q_label ? `Q.${q.q_label}` : (q.question_number ? `Q.${q.question_number}` : `Question #${idx + 1}`)} [{q.question_id || `Q-${idx+1}`}]
                        </span>
                        <span className="tag" style={{ background: 'rgba(168, 85, 247, 0.15)', color: '#c084fc', border: '1px solid rgba(168, 85, 247, 0.3)', fontSize: 10.5, fontWeight: 700 }}>
                          🏷️ {q.pedagogical_type || (q.question_type === 'short_note' ? 'Short Note' : q.question_type === 'standard' ? 'Standard' : (q.question_type || 'Theoretical'))}
                        </span>
                        <label
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 4,
                            padding: '2px 8px',
                            borderRadius: 999,
                            fontSize: 10.5,
                            fontWeight: 800,
                            cursor: 'pointer',
                            background: q.question_type === 'short_note' ? 'rgba(16, 185, 129, 0.16)' : 'rgba(148, 163, 184, 0.12)',
                            color: q.question_type === 'short_note' ? '#10b981' : 'var(--text-muted)',
                            border: `1px solid ${q.question_type === 'short_note' ? 'rgba(16, 185, 129, 0.4)' : 'rgba(148, 163, 184, 0.28)'}`,
                          }}
                          title="Tag or untag question as Short Note for SHORT_NOTE_GROUP exam sections"
                        >
                          <input
                            type="checkbox"
                            checked={q.question_type === 'short_note'}
                            onChange={e => updateQuestion(idx, 'question_type', e.target.checked ? 'short_note' : 'standard')}
                            style={{ accentColor: '#10b981', margin: 0, cursor: 'pointer' }}
                          />
                          📝 Short Note
                        </label>
                        <span className="tag" style={{ background: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24', border: '1px solid rgba(245, 158, 11, 0.3)', fontSize: 10.5, fontWeight: 700 }} title="Calibrated Multi-Factor Score (0-100)">
                          🎯 Score: {q.difficulty_score !== undefined ? `${q.difficulty_score}/100` : (q.difficulty === 'Hard' ? '75/100' : q.difficulty === 'Medium' ? '50/100' : '25/100')}
                        </span>
                        {q.needs_review && (
                          <span className="tag" style={{ background: 'rgba(239, 68, 68, 0.15)', color: '#f87171', border: '1px solid rgba(239, 68, 68, 0.4)', fontSize: 10.5, fontWeight: 700 }} title="Borderline difficulty or ambiguous OCR boundary - please verify">
                            ⚠️ Needs Review
                          </span>
                        )}
                        {q.is_duplicate && (
                          <span
                            className="tag"
                            style={{
                              background: q.keep_duplicate ? 'rgba(16, 185, 129, 0.14)' : 'rgba(244, 63, 94, 0.16)',
                              color: q.keep_duplicate ? 'var(--emerald)' : '#f43f5e',
                              border: `1px solid ${q.keep_duplicate ? 'rgba(16, 185, 129, 0.35)' : 'rgba(244, 63, 94, 0.4)'}`,
                              fontSize: 10.5,
                              fontWeight: 700
                            }}
                            title={`Matches Q.${(q.duplicate_of_index ?? 0) + 1} (${Math.round(q.similarity_score || 0)}% similarity)`}
                          >
                            {q.keep_duplicate ? `✓ Kept Duplicate (${Math.round(q.similarity_score || 0)}%)` : `🔁 Duplicate of #${(q.duplicate_of_index ?? 0) + 1} (${Math.round(q.similarity_score || 0)}%)`}
                          </span>
                        )}
                        {q.ocr_confidence !== undefined && (
                          <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }} title="Visual OCR engine confidence">
                            OCR: {Math.round(q.ocr_confidence * 100)}%
                          </span>
                        )}
                        {q.subquestions && q.subquestions.length > 0 && (
                          <span className="tag" style={{ background: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa', fontSize: 10.5 }}>
                            🧩 {q.subquestions.length} Sub-parts
                          </span>
                        )}
                        {q.options && q.options.length > 0 && (
                          <span className="tag" style={{ background: 'rgba(168, 85, 247, 0.15)', color: '#34d399', fontSize: 10.5 }}>
                            🔘 {q.options.length} MCQ Options
                          </span>
                        )}
                        <span className="tag tag-lang">{q.source_lang || 'English'}</span>
                        {statementCount >= 2 && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{
                              padding: '3px 8px',
                              fontSize: 11,
                              fontWeight: 700,
                              color: 'var(--cyan)',
                              border: '1px solid rgba(0,242,254,0.4)',
                              background: 'rgba(0,242,254,0.08)',
                              borderRadius: 6
                            }}
                            onClick={() => handleSplitQuestion(idx)}
                            title="Split distinct statements into individual question cards"
                          >
                            ✂️ Split ({statementCount} Questions)
                          </button>
                        )}
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        {/* Marks selector */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Marks:</span>
                          <input
                            type="number"
                            className="inp"
                            aria-label={`Marks for question ${idx + 1}`}
                            style={{ width: 60, padding: '4px 8px', fontSize: 12, textAlign: 'center', fontWeight: 700, color: 'var(--amber)' }}
                            value={q.marks}
                            onChange={e => updateQuestion(idx, 'marks', Math.max(1, parseInt(e.target.value) || 1))}
                            min={1}
                          />
                        </div>

                        {/* Difficulty Selector */}
                        <select
                          className="inp"
                          aria-label={`Difficulty for question ${idx + 1}`}
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto' }}
                          value={q.difficulty || 'Medium'}
                          onChange={e => updateQuestion(idx, 'difficulty', e.target.value)}
                        >
                          <option value="Easy">🟢 Easy</option>
                          <option value="Medium">🟡 Medium</option>
                          <option value="Hard">🔴 Hard</option>
                        </select>

                        {/* Bloom Level Selector */}
                        <select
                          className="inp"
                          aria-label={`Bloom level for question ${idx + 1}`}
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto' }}
                          value={q.bloom_level || 'L2-Understand'}
                          onChange={e => updateQuestion(idx, 'bloom_level', e.target.value)}
                        >
                          <option value="L1-Remember">L1-Remember</option>
                          <option value="L2-Understand">L2-Understand</option>
                          <option value="L3-Apply">L3-Apply</option>
                          <option value="L4-Analyze">L4-Analyze</option>
                          <option value="L5-Evaluate">L5-Evaluate</option>
                          <option value="L6-Create">L6-Create</option>
                        </select>

                        {/* Course Outcome Selector */}
                        <select
                          className="inp"
                          aria-label={`Course outcome for question ${idx + 1}`}
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto', borderColor: 'var(--emerald)', color: 'var(--emerald)' }}
                          value={q.co_mapping || 'CO1'}
                          onChange={e => updateQuestion(idx, 'co_mapping', e.target.value)}
                        >
                          {coOption === 'custom' && customCos.length > 0 ? (
                            customCos.map((c, ci) => {
                              const tag = c.split(':')[0].trim();
                              return <option key={ci} value={tag}>{tag}</option>;
                            })
                          ) : (
                            ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                              <option key={c} value={c}>{c}</option>
                            ))
                          )}
                        </select>

                        {/* Delete Question */}
                        <button
                          className="btn btn-ghost"
                          style={{ padding: '4px 8px', color: 'var(--pink)', fontSize: 14 }}
                          onClick={() => deleteQuestion(idx)}
                          title="Delete question"
                        >
                          🗑️
                        </button>
                      </div>
                    </div>

                    <textarea
                      className="glimpse-textarea"
                      rows={rawLineCount >= 3 ? Math.min(8, rawLineCount + 1) : 3}
                      value={q.content}
                      onChange={e => updateQuestion(idx, 'content', e.target.value)}
                      placeholder="Question text..."
                    />

                    {/* Interactive MCQ Options & Official Answer Key Selector */}
                    {((q.options && q.options.length > 0) || q.pedagogical_type === 'MCQ' || q.question_type === 'MCQ' || paperFormatMode === 'mcq') && (
                      <div style={{
                        marginTop: 10,
                        background: 'rgba(124, 58, 237, 0.04)',
                        border: '1px solid rgba(124, 58, 237, 0.22)',
                        borderRadius: 10,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span style={{ fontSize: 13 }}>🔘</span>
                            <span style={{ fontWeight: 800, fontSize: 12, color: '#7C3AED' }}>
                              MCQ Options &amp; Answer Key
                            </span>
                            <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                              (Click letter circle to set official correct key)
                            </span>
                          </div>

                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            {q.correct_answer && (
                              <span style={{
                                fontSize: 11,
                                fontWeight: 800,
                                background: 'rgba(16, 185, 129, 0.15)',
                                color: '#059669',
                                border: '1px solid rgba(16, 185, 129, 0.35)',
                                padding: '2px 8px',
                                borderRadius: 6
                              }}>
                                ✓ Correct Answer Key: ({q.correct_answer})
                              </span>
                            )}
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ fontSize: 10.5, padding: '2px 8px', color: '#7C3AED', border: '1px solid rgba(124, 58, 237, 0.3)' }}
                              onClick={() => handleAddOptionToQuestion(idx)}
                            >
                              ➕ Add Option
                            </button>
                          </div>
                        </div>

                        {/* Options Grid */}
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 8, marginTop: 4 }}>
                          {(q.options && q.options.length > 0 ? q.options : ['(A) Option A', '(B) Option B', '(C) Option C', '(D) Option D']).map((opt, oIdx) => {
                            const optLetter = String.fromCharCode(65 + oIdx);
                            const isCorrect = (q.correct_answer || '').toUpperCase() === optLetter;
                            const cleanOptText = opt.replace(/^\(?([A-Da-d0-9])[\.\)]\s*/, '');
                            return (
                              <div
                                key={oIdx}
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: 6,
                                  background: isCorrect ? 'rgba(16, 185, 129, 0.08)' : 'var(--bg-glass)',
                                  border: isCorrect ? '1.5px solid #10B981' : '1px solid var(--border)',
                                  borderRadius: 8,
                                  padding: '4px 8px',
                                  transition: 'all 0.15s ease'
                                }}
                              >
                                <button
                                  type="button"
                                  onClick={() => handleSelectCorrectAnswer(idx, optLetter)}
                                  title={`Click to mark (${optLetter}) as correct answer key`}
                                  style={{
                                    width: 24,
                                    height: 24,
                                    borderRadius: '50%',
                                    border: isCorrect ? 'none' : '1px solid #CBD5E1',
                                    background: isCorrect ? '#10B981' : '#F1F5F9',
                                    color: isCorrect ? '#FFFFFF' : '#334155',
                                    fontWeight: 800,
                                    fontSize: 11,
                                    display: 'flex',
                                    alignItems: 'center',
                                    justifyContent: 'center',
                                    cursor: 'pointer',
                                    flexShrink: 0
                                  }}
                                >
                                  {optLetter}
                                </button>
                                <input
                                  type="text"
                                  className="inp"
                                  style={{
                                    flex: 1,
                                    fontSize: 12,
                                    padding: '4px 6px',
                                    height: 28,
                                    background: 'transparent',
                                    border: 'none',
                                    fontWeight: isCorrect ? 700 : 500,
                                    color: isCorrect ? '#065F46' : 'var(--text-primary)'
                                  }}
                                  value={cleanOptText}
                                  onChange={e => updateOptionText(idx, oIdx, `(${optLetter}) ${e.target.value}`)}
                                  placeholder={`Option ${optLetter}...`}
                                />
                                {(q.options && q.options.length > 2) && (
                                  <button
                                    type="button"
                                    onClick={() => handleRemoveOptionFromQuestion(idx, oIdx)}
                                    title="Remove this option"
                                    style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 11 }}
                                  >
                                    ✕
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {sanitizeDataImageUrl(q.diagram_data) && (
                      <div style={{ marginTop: 10, padding: 10, background: 'rgba(15, 23, 42, 0.55)', borderRadius: 8, border: '1px solid rgba(0, 242, 254, 0.25)', display: 'flex', alignItems: 'center', gap: 14 }}>
                        <img
                          src={sanitizeDataImageUrl(q.diagram_data)}
                          alt="Extracted Question Diagram"
                          style={{
                            maxHeight: 110,
                            maxWidth: 200,
                            objectFit: 'contain',
                            borderRadius: 6,
                            background: '#FFFFFF',
                            padding: 4,
                            border: '1px solid rgba(255, 255, 255, 0.2)'
                          }}
                        />
                        <div style={{ flex: 1 }}>
                          <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--cyan)', display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span>📊 Extracted Diagram / Schematic</span>
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                            Visual figure detected from PDF. Encrypted into vault & printed on official examination paper.
                          </div>
                          <div style={{ marginTop: 6 }}>
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ padding: '2px 8px', fontSize: 10.5, color: 'var(--pink)', border: '1px solid rgba(244, 63, 94, 0.3)' }}
                              onClick={() => updateQuestion(idx, 'diagram_data', null)}
                            >
                              🗑️ Detach Diagram
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {statementCount >= 2 && (
                      <div style={{ marginTop: 8, display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(0,242,254,0.06)', border: '1px dashed rgba(0,242,254,0.25)', borderRadius: 8, padding: '6px 12px', fontSize: 11.5, color: 'var(--cyan)' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span>💡</span>
                          <span><strong>{statementCount} distinct question statements</strong> detected in this card.</span>
                        </div>
                        <button
                          type="button"
                          style={{
                            background: 'rgba(0,242,254,0.15)',
                            border: '1px solid rgba(0,242,254,0.4)',
                            color: 'var(--cyan)',
                            padding: '3px 10px',
                            borderRadius: 6,
                            fontSize: 11,
                            fontWeight: 700,
                            cursor: 'pointer'
                          }}
                          onClick={() => handleSplitQuestion(idx)}
                        >
                          ✂️ Separate into {statementCount} Individual Question Cards →
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {/* VIEW MODE 2: EXCEL SPREADSHEET GRID VIEW */}
          {reviewViewMode === 'table' && (
            <div className="excel-table-wrap">
              <table className="excel-grid-table">
                <thead>
                  <tr>
                    <th style={{ width: 45, textAlign: 'center' }}>#</th>
                    <th style={{ minWidth: 280 }}>Question Statement / Text</th>
                    <th style={{ width: 80, textAlign: 'center' }}>Marks</th>
                    <th style={{ width: 110 }}>Difficulty</th>
                    <th style={{ width: 130 }}>Bloom Level</th>
                    <th style={{ width: 100 }}>Outcome (CO)</th>
                    <th style={{ width: 90, textAlign: 'center' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {reviewedQuestions.map((q, idx) => {
                    const rawLineCount = (q.content || '').split('\n').map(l => l.trim()).filter(l => l.length > 5).length;
                    const statementCount = parseStatementsFromQuestion(q.content || '').length;
                    return (
                      <tr key={idx}>
                        <td style={{ textAlign: 'center', fontWeight: 800, color: 'var(--cyan)' }}>
                          <div>{q.q_label ? `Q.${q.q_label}` : `${idx + 1}`}</div>
                          {(q.pedagogical_type || q.question_type) && (
                            <div style={{ fontSize: 9.5, color: '#c084fc', fontWeight: 700, marginTop: 2 }}>
                              {q.pedagogical_type || q.question_type}
                            </div>
                          )}
                          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 3, fontSize: 9.5, fontWeight: 800, color: q.question_type === 'short_note' ? '#10b981' : 'var(--text-muted)', marginTop: 3, cursor: 'pointer' }}>
                            <input
                              type="checkbox"
                              checked={q.question_type === 'short_note'}
                              onChange={e => updateQuestion(idx, 'question_type', e.target.checked ? 'short_note' : 'standard')}
                              style={{ accentColor: '#10b981', margin: 0 }}
                            />
                            Short Note
                          </label>
                          {q.needs_review && (
                            <div style={{ fontSize: 9, color: '#f87171', fontWeight: 800, marginTop: 2 }}>⚠️ Review</div>
                          )}
                        </td>
                        <td>
                          <textarea
                            className="excel-cell-input"
                            rows={rawLineCount >= 2 ? Math.min(5, rawLineCount) : 2}
                            value={q.content}
                            onChange={e => updateQuestion(idx, 'content', e.target.value)}
                            placeholder="Enter question statement..."
                            style={{ resize: 'vertical' }}
                          />
                          {statementCount >= 2 && (
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ padding: '2px 6px', fontSize: 10, color: 'var(--cyan)', marginTop: 2 }}
                              onClick={() => handleSplitQuestion(idx)}
                            >
                              ✂️ Split ({statementCount})
                            </button>
                          )}
                          {sanitizeDataImageUrl(q.diagram_data) && (
                            <div style={{ marginTop: 4, display: 'flex', alignItems: 'center', gap: 6, background: 'rgba(0,242,254,0.06)', padding: '2px 6px', borderRadius: 4 }}>
                              <img
                                src={sanitizeDataImageUrl(q.diagram_data)}
                                alt="Diagram thumbnail"
                                style={{ height: 26, width: 40, objectFit: 'contain', background: '#FFFFFF', borderRadius: 3, border: '1px solid #CBD5E1' }}
                              />
                              <span style={{ fontSize: 9.5, color: 'var(--cyan)', fontWeight: 600 }}>📊 Diagram</span>
                              <button
                                type="button"
                                style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 11, padding: '0 2px' }}
                                onClick={() => updateQuestion(idx, 'diagram_data', null)}
                                title="Remove diagram"
                              >
                                ✕
                              </button>
                            </div>
                          )}

                          {/* MCQ Options Summary in Table */}
                          {(q.options && q.options.length > 0) && (
                            <div style={{ marginTop: 5, display: 'flex', alignItems: 'center', gap: 5, flexWrap: 'wrap' }}>
                              <span style={{ fontSize: 9.5, color: '#7C3AED', fontWeight: 800 }}>MCQ:</span>
                              {q.options.map((opt, oi) => {
                                const optLetter = String.fromCharCode(65 + oi);
                                const isCorrect = (q.correct_answer || '').toUpperCase() === optLetter;
                                return (
                                  <span
                                    key={oi}
                                    onClick={() => handleSelectCorrectAnswer(idx, optLetter)}
                                    title={isCorrect ? `Correct Key: ${opt}` : `Click to designate (${optLetter}) as correct key`}
                                    style={{
                                      fontSize: 9.5,
                                      padding: '1px 6px',
                                      borderRadius: 4,
                                      cursor: 'pointer',
                                      background: isCorrect ? '#10B981' : 'rgba(124, 58, 237, 0.08)',
                                      color: isCorrect ? '#FFFFFF' : '#7C3AED',
                                      fontWeight: isCorrect ? 800 : 600,
                                      border: isCorrect ? 'none' : '1px solid rgba(124, 58, 237, 0.2)'
                                    }}
                                  >
                                    {isCorrect ? `✓ (${optLetter})` : `(${optLetter})`}
                                  </span>
                                );
                              })}
                            </div>
                          )}
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <input
                            type="number"
                            className="excel-cell-input excel-marks-input"
                            value={q.marks}
                            onChange={e => updateQuestion(idx, 'marks', Math.max(1, parseInt(e.target.value) || 1))}
                            min={1}
                          />
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            value={q.difficulty || 'Medium'}
                            onChange={e => updateQuestion(idx, 'difficulty', e.target.value)}
                          >
                            <option value="Easy">🟢 Easy</option>
                            <option value="Medium">🟡 Medium</option>
                            <option value="Hard">🔴 Hard</option>
                          </select>
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            value={q.bloom_level || 'L2-Understand'}
                            onChange={e => updateQuestion(idx, 'bloom_level', e.target.value)}
                          >
                            <option value="L1-Remember">L1-Remember</option>
                            <option value="L2-Understand">L2-Understand</option>
                            <option value="L3-Apply">L3-Apply</option>
                            <option value="L4-Analyze">L4-Analyze</option>
                            <option value="L5-Evaluate">L5-Evaluate</option>
                            <option value="L6-Create">L6-Create</option>
                          </select>
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            style={{ color: 'var(--emerald)', fontWeight: 700 }}
                            value={q.co_mapping || 'CO1'}
                            onChange={e => updateQuestion(idx, 'co_mapping', e.target.value)}
                          >
                            {coOption === 'custom' && customCos.length > 0 ? (
                              customCos.map((c, ci) => {
                                const tag = c.split(':')[0].trim();
                                return <option key={ci} value={tag}>{tag}</option>;
                              })
                            ) : (
                              ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                                <option key={c} value={c}>{c}</option>
                              ))
                            )}
                          </select>
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '4px 8px', color: 'var(--pink)', fontSize: 13 }}
                            onClick={() => deleteQuestion(idx)}
                            title="Delete this row"
                          >
                            🗑️
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Add Another Question Button */}
          <button
            type="button"
            className="btn btn-ghost w-full"
            style={{ border: '1px dashed var(--border)', padding: '10px' }}
            onClick={addNewQuestion}
          >
            + Add Another Question to Pool
          </button>

          {/* ── DUPLICATE CHECK & REVIEW PANEL ── */}
          <div
            style={{
              background: 'var(--bg-panel)',
              border: `1px solid ${unresolvedDupCount > 0 ? 'rgba(244, 63, 94, 0.45)' : 'rgba(16, 185, 129, 0.35)'}`,
              borderRadius: 14,
              padding: '16px 20px',
              display: 'flex',
              flexDirection: 'column',
              gap: 14
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <span style={{ fontSize: 15, fontWeight: 800, color: 'var(--text-primary)' }}>
                  🔍 Duplicate Check &amp; Review
                </span>
                <span
                  className="tag"
                  style={{
                    background: unresolvedDupCount > 0 ? 'rgba(244, 63, 94, 0.14)' : 'rgba(16, 185, 129, 0.14)',
                    color: unresolvedDupCount > 0 ? '#f43f5e' : 'var(--emerald)',
                    border: `1px solid ${unresolvedDupCount > 0 ? 'rgba(244, 63, 94, 0.4)' : 'rgba(16, 185, 129, 0.35)'}`,
                    fontSize: 11,
                    fontWeight: 800
                  }}
                >
                  {unresolvedDupCount > 0 ? `⚠️ ${unresolvedDupCount} Unresolved` : '✓ All Clear'}
                </span>
                {dedupLoading && (
                  <span style={{ fontSize: 11, color: 'var(--cyan)', fontWeight: 700 }}>
                    ↻ Scanning...
                  </span>
                )}
              </div>

              {unresolvedDupCount > 0 && (
                <button
                  type="button"
                  className="btn"
                  disabled={dedupLoading}
                  onClick={handleRemoveAllDuplicates}
                  style={{
                    background: 'rgba(244, 63, 94, 0.14)',
                    color: '#f43f5e',
                    border: '1px solid rgba(244, 63, 94, 0.4)',
                    padding: '6px 14px',
                    fontSize: 12,
                    fontWeight: 700,
                    borderRadius: 8
                  }}
                >
                  🗑️ Remove All Duplicates ({unresolvedDupCount})
                </button>
              )}
            </div>

            {/* Summary Counters + Similarity Threshold Slider */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14, padding: '10px 14px', borderRadius: 10, background: 'rgba(15, 23, 42, 0.04)', border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 12 }}>
                <span>Total: <strong>{activeDedupSummary.total}</strong></span>
                <span>Unique: <strong style={{ color: 'var(--emerald)' }}>{activeDedupSummary.unique_count}</strong></span>
                <span>Duplicates Found: <strong style={{ color: 'var(--amber)' }}>{activeDedupSummary.duplicate_count}</strong></span>
                <span>Unresolved: <strong style={{ color: unresolvedDupCount > 0 ? '#f43f5e' : 'var(--emerald)' }}>{activeDedupSummary.unresolved_count}</strong></span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 260 }}>
                <label htmlFor="dedup-threshold-slider" style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                  Similarity Threshold:
                </label>
                <input
                  id="dedup-threshold-slider"
                  type="range"
                  min={70}
                  max={100}
                  step={1}
                  value={dedupThreshold}
                  onChange={e => handleDedupThresholdChange(e.target.value)}
                  style={{ flex: 1, cursor: 'pointer', accentColor: '#2563EB' }}
                />
                <span style={{ fontFamily: 'Fira Code, monospace', fontSize: 12, fontWeight: 800, color: '#2563EB', minWidth: 42, textAlign: 'right' }}>
                  {dedupThreshold}%
                </span>
              </div>
            </div>

            {/* Side-by-side Original vs Duplicate Comparison Cards */}
            {flaggedDuplicates.length === 0 ? (
              <div style={{ fontSize: 12.5, color: 'var(--emerald)', fontWeight: 600, padding: '6px 2px' }}>
                ✓ No duplicate questions detected at {dedupThreshold}% similarity threshold.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {flaggedDuplicates.map(({ q, idx }) => {
                  const score = Number(q.similarity_score || 0);
                  const badgeStyle = score >= 95
                    ? { bg: 'rgba(239, 68, 68, 0.14)', color: '#ef4444', border: 'rgba(239, 68, 68, 0.4)' }
                    : score >= 85
                      ? { bg: 'rgba(245, 158, 11, 0.14)', color: '#d97706', border: 'rgba(245, 158, 11, 0.4)' }
                      : { bg: 'rgba(59, 130, 246, 0.14)', color: '#2563eb', border: 'rgba(59, 130, 246, 0.4)' };
                  const primaryIdx = q.duplicate_of_index ?? 0;

                  return (
                    <div
                      key={`${q.question_id || 'dup'}-${idx}`}
                      style={{
                        borderRadius: 12,
                        border: `1px solid ${q.keep_duplicate ? 'rgba(16, 185, 129, 0.35)' : badgeStyle.border}`,
                        background: q.keep_duplicate ? 'rgba(16, 185, 129, 0.04)' : 'rgba(255, 255, 255, 0.65)',
                        padding: 12,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 10
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span
                            className="tag"
                            style={{
                              background: badgeStyle.bg,
                              color: badgeStyle.color,
                              border: `1px solid ${badgeStyle.border}`,
                              fontSize: 11,
                              fontWeight: 800
                            }}
                          >
                            {score.toFixed(1)}% Similarity
                          </span>
                          <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-secondary)' }}>
                            Question #{idx + 1} matches Primary #{primaryIdx + 1}
                          </span>
                          {q.keep_duplicate && (
                            <span className="tag" style={{ background: 'rgba(16, 185, 129, 0.14)', color: 'var(--emerald)', border: '1px solid rgba(16, 185, 129, 0.35)', fontSize: 10.5, fontWeight: 700 }}>
                              ✓ Marked Keep Both
                            </span>
                          )}
                        </div>

                        <div style={{ display: 'flex', gap: 8 }}>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            disabled={dedupLoading}
                            onClick={() => handleKeepBothDuplicate(idx)}
                            style={{
                              padding: '4px 10px',
                              fontSize: 11.5,
                              fontWeight: 700,
                              color: q.keep_duplicate ? 'var(--emerald)' : '#2563eb',
                              border: `1px solid ${q.keep_duplicate ? 'rgba(16, 185, 129, 0.4)' : 'rgba(37, 99, 235, 0.3)'}`,
                              borderRadius: 7
                            }}
                          >
                            {q.keep_duplicate ? '↺ Undo Keep Both' : '✓ Keep Both'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            disabled={dedupLoading}
                            onClick={() => handleRemoveSingleDuplicate(idx)}
                            style={{
                              padding: '4px 10px',
                              fontSize: 11.5,
                              fontWeight: 700,
                              color: '#ef4444',
                              border: '1px solid rgba(239, 68, 68, 0.35)',
                              borderRadius: 7
                            }}
                          >
                            🗑️ Remove
                          </button>
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 10 }}>
                        <div style={{ padding: '8px 10px', borderRadius: 8, background: 'rgba(16, 185, 129, 0.06)', border: '1px solid rgba(16, 185, 129, 0.25)' }}>
                          <div style={{ fontSize: 10.5, fontWeight: 800, color: 'var(--emerald)', marginBottom: 4 }}>
                            ORIGINAL (Question #{primaryIdx + 1})
                          </div>
                          <div style={{ fontSize: 12, color: 'var(--text-primary)', lineHeight: 1.45, whiteSpace: 'pre-wrap' }}>
                            {q.matched_question_text || '(Original text)'}
                          </div>
                        </div>
                        <div style={{ padding: '8px 10px', borderRadius: 8, background: 'rgba(244, 63, 94, 0.05)', border: '1px solid rgba(244, 63, 94, 0.25)' }}>
                          <div style={{ fontSize: 10.5, fontWeight: 800, color: '#e11d48', marginBottom: 4 }}>
                            DUPLICATE (Question #{idx + 1})
                          </div>
                          <div style={{ fontSize: 12, color: 'var(--text-primary)', lineHeight: 1.45, whiteSpace: 'pre-wrap' }}>
                            {q.content || q.question_text || ''}
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Verification Bar and Confirm Action */}
          <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: 14, padding: '16px 20px', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <label className="verify-box">
              <input
                type="checkbox"
                checked={verifiedChecked}
                onChange={e => setVerifiedChecked(e.target.checked)}
              />
              <span style={{ fontSize: 13, fontWeight: 600, color: verifiedChecked ? 'var(--emerald)' : 'var(--text-primary)' }}>
                I have reviewed, verified, and approved all questions, marks distribution, and CO mappings for zero-knowledge vault encryption.
              </span>
            </label>

            {unresolvedDupCount > 0 && (
              <div style={{ fontSize: 12, fontWeight: 700, color: '#e11d48', background: 'rgba(244, 63, 94, 0.08)', border: '1px solid rgba(244, 63, 94, 0.3)', borderRadius: 8, padding: '8px 12px' }}>
                ⚠️ {unresolvedDupCount} unresolved duplicate question{unresolvedDupCount === 1 ? '' : 's'} must be removed or marked &quot;Keep Both&quot; before you can confirm &amp; encrypt to the vault.
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setWizardStep(1)}
              >
                ← Return to Step 1 & Edit
              </button>
              <button
                type="button"
                className={`btn btn-primary ${!verifiedChecked || running || unresolvedDupCount > 0 || noActiveStationBlocked ? 'btn-disabled' : ''}`}
                disabled={!verifiedChecked || running || unresolvedDupCount > 0 || noActiveStationBlocked}
                onClick={handleConfirmAndVault}
                style={{ padding: '12px 24px', fontSize: 14, fontWeight: 800 }}
              >
                {noActiveStationBlocked
                  ? '🚫 Blocked — No Active Print Station'
                  : running
                  ? '🔒 Encrypting into Blind Vault...'
                  : '🔒 Confirm & Vault Questions (Zero-Knowledge) →'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── STEP 3: VAULT LOCKED CONFIRMATION & BLUEPRINT SHORTCUT ── */}
      {wizardStep === 3 && (
        <div className="glass-card" style={{ textAlign: 'center', padding: '36px 24px' }}>
          <div style={{ fontSize: 52, marginBottom: 12 }}>🔒</div>
          <h2 style={{ fontSize: 22, fontWeight: 800, color: 'var(--emerald)', marginBottom: 8 }}>
            Questions Successfully Encrypted & Locked in Blind Vault!
          </h2>
          <p style={{ fontSize: 14, color: 'var(--text-secondary)', maxWidth: 540, margin: '0 auto 24px auto', lineHeight: 1.6 }}>
            {uploadedMeta?.count || reviewedQuestions.length} questions for <strong>{uploadedMeta?.subject || typedSubject}</strong> have been encrypted using AES-256-GCM and wrapped with ML-KEM-768 station envelopes. Plaintext has been completely wiped from system memory.
          </p>

          <div style={{ display: 'inline-flex', gap: 16, background: 'var(--bg-panel)', padding: '12px 24px', borderRadius: 12, border: '1px solid var(--border)', marginBottom: 28, flexWrap: 'wrap', justifyContent: 'center' }}>
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Subject</div>
              <div style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 14 }}>{uploadedMeta?.subject || typedSubject}</div>
            </div>
            <div style={{ width: 1, background: 'var(--border)' }} />
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Verified Questions</div>
              <div style={{ fontWeight: 800, color: 'var(--emerald)', fontSize: 14 }}>{uploadedMeta?.count || reviewedQuestions.length}</div>
            </div>
            <div style={{ width: 1, background: 'var(--border)' }} />
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Total Pool Marks</div>
              <div style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 14 }}>{uploadedMeta?.marks || totalPreviewMarks}M</div>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'center', gap: 12, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              style={{ padding: '14px 28px', fontSize: 14, fontWeight: 800 }}
              onClick={() => onGoToBlueprint ? onGoToBlueprint() : onVaultSuccess && onVaultSuccess(uploadedMeta?.subject || typedSubject)}
            >
              📐 Configure Examination Blueprint & Pattern →
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '14px 20px', fontSize: 13 }}
              onClick={() => {
                setWizardStep(1);
                setReviewedQuestions([]);
                setSelectedFiles([]);
                setPreviewData(null);
                setUploadedMeta(null);
                setVerifiedChecked(false);
                setShowRawExtractedText(false);
              }}
            >
              ➕ Add Another Question Pool
            </button>
          </div>
        </div>
      )}

      {/* ── MINIMIZED ZERO-KNOWLEDGE SECURITY PIPELINE DRAWER ── */}
      <div className="mini-security-strip">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 20 }}>🛡️</span>
            <div>
              <div style={{ fontWeight: 700, fontSize: 13, color: 'var(--text-primary)' }}>
                Zero-Knowledge Blind Security Engine Active
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                ML-KEM-768 multi-recipient envelopes, AES-256-GCM question encryption, and post-print RAM memory shredding.
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="badge badge-online" style={{ fontSize: 11 }}>ALL 7 STAGES SECURE</span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 11, padding: '4px 10px' }}
              onClick={() => setShowSecurityDetails(!showSecurityDetails)}
            >
              {showSecurityDetails ? '▲ Hide Details' : '⚙️ View Cryptographic Pipeline ▼'}
            </button>
          </div>
        </div>

        {showSecurityDetails && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            {stages.map(s => (
              <div key={s.id} className={`encrypt-stage stage-${s.status}`} style={{ padding: '8px 12px' }}>
                <span style={{ fontSize: 16 }}>{s.icon}</span>
                <span style={{ flex: 1, fontSize: 11, color: 'var(--text-primary)' }}>{s.label}</span>
                <span style={{ fontSize: 10, fontWeight: 700 }}>
                  {s.status === 'done' ? '✅ DONE' : s.status === 'active' ? '⟳ ACTIVE' : '○ PENDING'}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* ── ANIMATED MULTI-STAGE PROGRESS BAR OVERLAY (WHILE EXTRACTING) ── */}
      {previewLoading && (
        <ExtractionProgressBar
          progress={extractProgress}
          currentStage={extractStage}
          currentMessage={extractMessage}
        />
      )}
    </div>
  );
}

// ── DYNAMIC EXAM DURATION & OFFICIAL FORMAT HELPER ─────────────────────────────
