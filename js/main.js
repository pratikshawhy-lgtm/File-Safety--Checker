/* ============================================
   FileGuard Sky — main.js
   Beginner-level JavaScript for interactivity
============================================ */

// ---------- Mobile nav toggle ----------
const navToggle = document.querySelector('.nav-toggle');
const navLinks = document.querySelector('.nav-links');

if (navToggle) {
  navToggle.addEventListener('click', () => {
    navLinks.classList.toggle('open');
  });
}

// Close mobile menu after clicking a link
document.querySelectorAll('.nav-links a').forEach(link => {
  link.addEventListener('click', () => {
    navLinks.classList.remove('open');
  });
});

// ---------- Scroll reveal animation ----------
const revealEls = document.querySelectorAll('.reveal');

const revealObserver = new IntersectionObserver((entries) => {
  entries.forEach(entry => {
    if (entry.isIntersecting) {
      entry.target.classList.add('in-view');
    }
  });
}, { threshold: 0.15 });

revealEls.forEach(el => revealObserver.observe(el));

// ============================================
// FILE SCAN SIMULATION (Home Page)
// ============================================
// This is a BEGINNER-LEVEL, CLIENT-SIDE-ONLY demo.
// It looks at simple, surface-level signals:
//   - file extension
//   - file size
//   - "double extension" trick (e.g. invoice.pdf.exe)
// It does NOT actually scan file contents for malware.
// A real antivirus engine reads file bytes/signatures —
// that part is simulated here in scanner.py for learning.

const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('file-input');
const selectedFileText = document.getElementById('selected-file');
const verdictCard = document.getElementById('verdict-card');
const scanProgress = document.getElementById('scan-progress');

// Risky extensions a beginner project should flag
const HIGH_RISK_EXTENSIONS = ['exe', 'bat', 'cmd', 'scr', 'vbs', 'js', 'jar', 'msi', 'ps1'];
const MEDIUM_RISK_EXTENSIONS = ['zip', 'rar', '7z', 'docm', 'xlsm'];
const MAX_SAFE_SIZE_MB = 25;

if (dropzone) {
  // Drag & drop events
  ['dragenter', 'dragover'].forEach(evt => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
  });

  ['dragleave', 'drop'].forEach(evt => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
    });
  });

  dropzone.addEventListener('drop', (e) => {
    const file = e.dataTransfer.files[0];
    if (file) handleFile(file);
  });

  // Click-to-browse
  dropzone.addEventListener('click', (e) => {
    if (e.target.tagName !== 'INPUT') fileInput.click();
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files[0]) handleFile(fileInput.files[0]);
  });
}

function handleFile(file) {
  selectedFileText.textContent = `Selected file: ${file.name} (${formatBytes(file.size)})`;
  verdictCard.classList.remove('show', 'safe', 'warning', 'danger');
  scanProgress.classList.add('show');

  // Simulate scan delay so it feels like real analysis is happening
  setTimeout(() => {
    scanProgress.classList.remove('show');
    const result = analyzeFile(file);
    showVerdict(result);
  }, 1400);
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
}

// Core beginner "detection" logic — pattern checks, not real malware scanning
function analyzeFile(file) {
  const name = file.name.toLowerCase();
  const parts = name.split('.');
  const ext = parts.length > 1 ? parts[parts.length - 1] : '';
  const sizeMB = file.size / (1024 * 1024);
  const reasons = [];
  let riskLevel = 'safe';

  // Check 1: double extension trick, e.g. "invoice.pdf.exe"
  if (parts.length > 2) {
    const secondLastExt = parts[parts.length - 2];
    const commonDocExts = ['pdf', 'doc', 'docx', 'jpg', 'png', 'txt', 'xls', 'xlsx'];
    if (commonDocExts.includes(secondLastExt) && HIGH_RISK_EXTENSIONS.includes(ext)) {
      reasons.push(`Disguised file name: looks like a "${secondLastExt}" but is really a "${ext}" file`);
      riskLevel = 'danger';
    }
  }

  // Check 2: high-risk extension
  if (HIGH_RISK_EXTENSIONS.includes(ext)) {
    reasons.push(`File type ".${ext}" can run code on your computer`);
    riskLevel = 'danger';
  }

  // Check 3: medium-risk extension (only escalate if not already danger)
  if (riskLevel !== 'danger' && MEDIUM_RISK_EXTENSIONS.includes(ext)) {
    reasons.push(`File type ".${ext}" can contain hidden or compressed content`);
    riskLevel = 'warning';
  }

  // Check 4: unusually large file
  if (sizeMB > MAX_SAFE_SIZE_MB) {
    reasons.push(`File is larger than ${MAX_SAFE_SIZE_MB} MB — worth a closer look`);
    if (riskLevel === 'safe') riskLevel = 'warning';
  }

  // Check 5: no extension at all
  if (ext === '' || parts.length === 1) {
    reasons.push('File has no extension — unclear what type it really is');
    if (riskLevel === 'safe') riskLevel = 'warning';
  }

  if (reasons.length === 0) {
    reasons.push('No risky extension, disguised name, or unusual size detected');
  }

  return { riskLevel, reasons, fileName: file.name };
}

function showVerdict({ riskLevel, reasons }) {
  verdictCard.classList.add('show', riskLevel);

  const icons = { safe: '🌤️', warning: '⛅', danger: '⛈️' };
  const titles = {
    safe: 'Clear skies — file looks safe',
    warning: 'Caution — proceed carefully',
    danger: 'Storm warning — suspicious file'
  };
  const messages = {
    safe: 'This file passed our beginner-level checks. Always still scan with real antivirus software before opening unknown files.',
    warning: 'This file has some traits worth double-checking before you open it.',
    danger: 'This file shows strong warning signs of being unsafe. Do not open it.'
  };

  verdictCard.innerHTML = `
    <div class="verdict-icon">${icons[riskLevel]}</div>
    <div class="verdict-text">
      <h4>${titles[riskLevel]}</h4>
      <p>${messages[riskLevel]}</p>
      <ul class="verdict-reasons">
        ${reasons.map(r => `<li>${r}</li>`).join('')}
      </ul>
    </div>
  `;
}
