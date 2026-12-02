import {
  decodeMigrationUri,
  parseOtpauthUri,
  buildTxt,
  entryLabel,
} from './migration.js';

const $ = (id) => document.getElementById(id);

const scrim = $('scrim');
const toastBox = $('toast');
const fileInput = $('file-input');
const canvas = $('canvas');

const cameraSheet = $('camera-sheet');
const video = $('camera');
const cameraNote = $('camera-note');
const viewKeysButton = $('view-keys');
const keysCount = $('keys-count');

const pasteSheet = $('paste-sheet');
const linkInput = $('link-input');

const resultSheet = $('result-sheet');
const summary = $('summary');
const entriesBox = $('entries');
const unsupportedNote = $('unsupported-note');
const downloadButton = $('download');
const copyButton = $('copy');
const showSecrets = $('show-secrets');

const sheets = {
  camera: cameraSheet,
  paste: pasteSheet,
  result: resultSheet,
};

const state = {
  entries: [],
  lastBatch: null,
  batchPending: false,
  stream: null,
  timer: null,
  pauseTimer: null,
  paused: false,
  detector: null,
  detectorFailures: 0,
  scanId: 0,
  activeSheet: null,
  cameraFound: false,
};

let toastTimer = null;

/* ---------------------------------------------------------------- UI bits */

function showToast(message, ms = 3200) {
  toastBox.textContent = message;
  toastBox.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastBox.classList.remove('show'), ms);
}

function setCameraNote(message, isError = false) {
  cameraNote.textContent = message;
  cameraNote.classList.toggle('error', isError);
}

function openSheet(name) {
  if (state.activeSheet && state.activeSheet !== name) {
    closeSheet(state.activeSheet);
  }
  state.activeSheet = name;
  const sheet = sheets[name];
  sheet.classList.add('open');
  sheet.setAttribute('aria-hidden', 'false');
  scrim.classList.add('open');
  document.body.classList.add('sheet-open');
}

function closeSheet(name) {
  const sheet = sheets[name];
  if (!sheet) return;
  sheet.classList.remove('open', 'dragging');
  sheet.style.transform = '';
  sheet.setAttribute('aria-hidden', 'true');
  if (name === 'camera') stopCamera();
  if (state.activeSheet === name) state.activeSheet = null;
  if (!state.activeSheet) {
    scrim.classList.remove('open');
    document.body.classList.remove('sheet-open');
  }
}

/* ------------------------------------------------------------- bottom sheet drag */

function setupDrag(sheet, onDismiss) {
  let dragging = false;
  let startY = 0;
  let dy = 0;
  let startedAt = 0;

  for (const handle of sheet.querySelectorAll('[data-drag]')) {
    handle.addEventListener('pointerdown', (event) => {
      if (!sheet.classList.contains('open') || event.button > 0) return;
      dragging = true;
      startY = event.clientY;
      dy = 0;
      startedAt = performance.now();
      sheet.classList.add('dragging');
      handle.setPointerCapture(event.pointerId);
    });

    handle.addEventListener('pointermove', (event) => {
      if (!dragging) return;
      dy = Math.max(0, event.clientY - startY);
      sheet.style.transform = `translateY(${dy}px)`;
    });

    const finish = () => {
      if (!dragging) return;
      dragging = false;
      const quickFlick = dy > 28 && performance.now() - startedAt < 260;
      sheet.classList.remove('dragging');
      sheet.style.transform = '';
      if (dy > 110 || quickFlick) onDismiss();
    };

    handle.addEventListener('pointerup', finish);
    handle.addEventListener('pointercancel', finish);
  }
}

setupDrag(cameraSheet, () => dismissCamera());
setupDrag(pasteSheet, () => closeSheet('paste'));
setupDrag(resultSheet, () => dismissResults());

function dismissCamera() {
  // Nothing is lost if a code was read in this camera session, so land on the
  // results instead of dropping them. Otherwise just close.
  if (state.cameraFound && state.entries.length > 0) {
    showResults();
    return;
  }
  closeSheet('camera');
}

function dismissResults() {
  const pending = state.batchPending;
  const kept = state.entries.length;
  closeSheet('result');
  if (pending) {
    showToast(`${kept} account(s) kept. Scan the next code to add the rest.`, 4200);
  } else {
    resetAll();
  }
}

/* --------------------------------------------------------------- decoding */

function entryKey(entry) {
  return `${entry.secret}|${entry.issuer}|${entry.name}|${entry.type}|${entry.counter}`;
}

function ingest(decoded) {
  const known = new Set(state.entries.map(entryKey));
  let added = 0;
  for (const entry of decoded.entries) {
    const key = entryKey(entry);
    if (!known.has(key)) {
      state.entries.push(entry);
      known.add(key);
      added++;
    }
  }
  state.lastBatch = decoded;
  return added;
}

function handleText(text) {
  const value = String(text || '').trim();
  if (!value) {
    reportProblem('No link was found in that QR code.');
    return false;
  }

  let decoded;
  try {
    if (/^otpauth-migration:/i.test(value)) {
      decoded = decodeMigrationUri(value);
    } else if (/^otpauth:\/\//i.test(value)) {
      decoded = {
        entries: [parseOtpauthUri(value)],
        version: 1,
        batchSize: 1,
        batchIndex: 0,
        batchId: 0,
      };
    } else {
      throw new Error('This QR code is not a Google Authenticator export.');
    }
  } catch (error) {
    reportProblem(error && error.message ? error.message : String(error));
    return false;
  }

  const added = ingest(decoded);
  const batchLeft = decoded.batchSize > 1 && decoded.batchIndex + 1 < decoded.batchSize;
  state.batchPending = batchLeft;
  if (state.activeSheet === 'camera') state.cameraFound = true;

  if (state.activeSheet === 'camera' && batchLeft) {
    setCameraNote(
      `${state.entries.length} account(s) ready. Scan QR ${decoded.batchIndex + 2} of ${decoded.batchSize}.`,
    );
    pauseScan(1600);
    return true;
  }

  if (state.activeSheet === 'camera' && added === 0) {
    showToast('That code was already added. Scan the next one.');
    pauseScan(1200);
    return true;
  }

  showResults();
  return true;
}

function reportProblem(message) {
  if (state.activeSheet === 'camera') {
    setCameraNote(message, true);
    pauseScan(900);
  } else {
    showToast(message, 5000);
  }
}

/* ---------------------------------------------------------------- results */

function showResults() {
  render();
  closeSheet('camera');
  closeSheet('paste');
  openSheet('result');
}

function render() {
  entriesBox.replaceChildren();

  const supported = state.entries.filter((entry) => entry.supported);
  const skipped = state.entries.length - supported.length;
  const batch = state.lastBatch;
  const batchInfo = batch && batch.batchSize > 1
    ? ` Batch ${batch.batchIndex + 1} of ${batch.batchSize}.`
    : '';
  summary.textContent =
    `${state.entries.length} account(s) found · ${supported.length} compatible with sym2fa.${batchInfo}`;

  for (const entry of state.entries) {
    entriesBox.appendChild(renderEntry(entry));
  }

  downloadButton.disabled = supported.length === 0;
  copyButton.disabled = supported.length === 0;

  if (skipped > 0) {
    unsupportedNote.hidden = false;
    unsupportedNote.textContent =
      `${skipped} account(s) cannot be used in sym2fa because they are not SHA1 with 6/8 digits. ` +
      'They stay in Google Authenticator; another app can export them.';
  } else {
    unsupportedNote.hidden = true;
  }

  keysCount.textContent = String(state.entries.length);
  viewKeysButton.hidden = state.entries.length === 0;
}

function renderEntry(entry) {
  const card = document.createElement('article');
  card.className = 'entry' + (entry.supported ? '' : ' unsupported');
  card.setAttribute('role', 'listitem');

  const head = document.createElement('div');
  head.className = 'entry-head';

  const label = entryLabel(entry);
  const avatar = document.createElement('span');
  avatar.className = 'avatar';
  avatar.setAttribute('aria-hidden', 'true');
  avatar.textContent = (entry.issuer || entry.name || '?').trim().charAt(0) || '?';

  const name = document.createElement('span');
  name.className = 'entry-name';
  name.textContent = label;

  const badge = document.createElement('span');
  badge.className = 'badge';
  badge.textContent = entry.supported ? `${entry.type} · ${entry.digits} digits` : 'Not compatible';

  head.append(avatar, name, badge);

  const dl = document.createElement('dl');
  addRow(dl, 'Type', entry.type);
  addRow(dl, 'Algorithm', entry.algorithm);
  addRow(dl, 'Digits', String(entry.digits || '—'));
  if (entry.type === 'HOTP') addRow(dl, 'Counter', String(entry.counter || 0));
  if (!entry.supported && entry.reason) addRow(dl, 'Reason', entry.reason);

  const secretRow = document.createElement('div');
  secretRow.className = 'secret-row';
  secretRow.append('Secret ');
  const secret = document.createElement('code');
  secret.className = 'secret';
  secret.textContent = entry.secret || '—';
  secretRow.append(secret);

  card.append(head, dl, secretRow);
  return card;
}

function addRow(dl, term, value) {
  const dt = document.createElement('dt');
  dt.textContent = term;
  const dd = document.createElement('dd');
  dd.textContent = value;
  dl.append(dt, dd);
}

/* ---------------------------------------------------------------- camera */

function stopCamera() {
  state.scanId++;
  state.paused = false;
  clearTimeout(state.timer);
  clearTimeout(state.pauseTimer);
  state.timer = null;
  state.pauseTimer = null;
  if (state.stream) {
    for (const track of state.stream.getTracks()) track.stop();
    state.stream = null;
  }
  video.srcObject = null;
  setCameraNote('Hold the phone steady and fill the frame with the code. It is read automatically.');
}

function pauseScan(ms) {
  state.paused = true;
  clearTimeout(state.pauseTimer);
  state.pauseTimer = setTimeout(() => { state.paused = false; }, ms);
}

async function findQrDetector() {
  if (!('BarcodeDetector' in window)) return null;
  try {
    const formats = await window.BarcodeDetector.getSupportedFormats();
    if (!formats.includes('qr_code')) return null;
    return new window.BarcodeDetector({ formats: ['qr_code'] });
  } catch (error) {
    return null;
  }
}

async function startCamera() {
  if (!window.isSecureContext) {
    setCameraNote('The camera needs HTTPS. Upload a screenshot instead — it works the same.', true);
    return;
  }
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    setCameraNote('This browser does not expose the camera. Upload an image instead.', true);
    return;
  }

  setCameraNote('Asking for camera permission…');

  let stream = null;
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      audio: false,
      video: {
        facingMode: { ideal: 'environment' },
        width: { ideal: 1920 },
        height: { ideal: 1080 },
      },
    });
  } catch (firstError) {
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: false, video: true });
    } catch (secondError) {
      setCameraNote(
        'Could not open the camera: ' + (secondError.message || secondError.name) +
        '. Check the permission or upload a photo instead.',
        true,
      );
      return;
    }
  }

  // The sheet may have been closed while the permission dialog was open.
  if (state.activeSheet !== 'camera') {
    for (const track of stream.getTracks()) track.stop();
    return;
  }

  state.stream = stream;
  state.cameraFound = false;
  state.detectorFailures = 0;
  state.detector = await findQrDetector();

  try {
    video.srcObject = stream;
    await video.play();
  } catch (error) {
    stopCamera();
    setCameraNote('The camera started but the preview failed. Upload a screenshot instead.', true);
    return;
  }

  setCameraNote('Point at the QR. It is read automatically — no shutter needed.');
  scanFrame();
}

async function scanFrame() {
  if (!state.stream) return;
  if (state.paused) {
    state.timer = setTimeout(scanFrame, 220);
    return;
  }

  const scanId = state.scanId;
  let text = null;

  try {
    if (state.detector) {
      const codes = await state.detector.detect(video);
      if (scanId !== state.scanId) return;
      if (codes.length > 0 && codes[0].rawValue) text = codes[0].rawValue;
    } else if (video.readyState >= 2 && video.videoWidth > 0) {
      text = grabFrame(video);
      if (scanId !== state.scanId) return;
    }
  } catch (error) {
    // A frame can fail while the camera is still warming up. If the native
    // detector keeps failing, drop it and let jsQR handle the frames.
    state.detectorFailures++;
    if (state.detectorFailures > 3) state.detector = null;
  }

  if (text) {
    const handled = handleText(text);
    if (!state.stream) return;
    if (!handled) pauseScan(900);
    state.timer = setTimeout(scanFrame, 240);
    return;
  }

  if (state.stream) state.timer = setTimeout(scanFrame, 200);
}

function grabFrame(source) {
  const nativeWidth = source.videoWidth || source.width;
  const nativeHeight = source.videoHeight || source.height;
  const scale = Math.min(1, 1400 / Math.max(nativeWidth, nativeHeight));
  const width = Math.max(1, Math.round(nativeWidth * scale));
  const height = Math.max(1, Math.round(nativeHeight * scale));
  const ctx = prepareCanvas(width, height);
  ctx.drawImage(source, 0, 0, width, height);
  const image = ctx.getImageData(0, 0, width, height);
  const code = window.jsQR(image.data, width, height, { inversionAttempts: 'attemptBoth' });
  return code && code.data ? code.data : null;
}

function prepareCanvas(width, height) {
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.clearRect(0, 0, width, height);
  return ctx;
}

/* ----------------------------------------------------------------- images */

function decodeRegion(bitmap, sx, sy, sw, sh, outWidth, outHeight, rotation) {
  const ctx = prepareCanvas(outWidth, outHeight);
  ctx.save();
  if (rotation) {
    ctx.translate(outWidth / 2, outHeight / 2);
    ctx.rotate(rotation);
    ctx.translate(-outWidth / 2, -outHeight / 2);
  }
  ctx.drawImage(bitmap, sx, sy, sw, sh, 0, 0, outWidth, outHeight);
  ctx.restore();
  const image = ctx.getImageData(0, 0, outWidth, outHeight);
  return window.jsQR(image.data, outWidth, outHeight, { inversionAttempts: 'attemptBoth' });
}

async function scanImage(file) {
  showToast('Reading the image…', 1600);

  let bitmap;
  try {
    bitmap = await loadBitmap(file);
  } catch (error) {
    showToast('This image format could not be opened. Try a PNG or JPEG photo.', 5000);
    return;
  }

  const width = bitmap.width;
  const height = bitmap.height;
  const maxDim = Math.max(width, height);
  const sizes = [];
  if (maxDim <= 2600) sizes.push(maxDim);
  for (const target of [2400, 1800, 1200, 800, 520]) {
    const out = Math.min(maxDim, target);
    if (!sizes.includes(out)) sizes.push(out);
  }

  try {
    for (const size of sizes) {
      await nextTask();
      const scale = size / maxDim;
      const code = decodeRegion(bitmap, 0, 0, width, height,
        Math.round(width * scale), Math.round(height * scale), 0);
      if (code) {
        handleText(code.data);
        return;
      }
    }

    // A photo often has the QR code in the middle with lots of background.
    for (const fraction of [0.7, 0.55]) {
      await nextTask();
      const cropW = Math.round(width * fraction);
      const cropH = Math.round(height * fraction);
      const cropX = Math.round((width - cropW) / 2);
      const cropY = Math.round((height - cropH) / 2);
      const out = Math.min(2000, cropW, cropH);
      const code = decodeRegion(bitmap, cropX, cropY, cropW, cropH, out, out, 0);
      if (code) {
        handleText(code.data);
        return;
      }
    }

    // Last resort: rotated copies, for photos taken sideways on older phones.
    for (const rotation of [Math.PI / 2, Math.PI, -Math.PI / 2]) {
      await nextTask();
      const size = Math.min(1800, maxDim);
      const scale = size / maxDim;
      const code = decodeRegion(bitmap, 0, 0, width, height,
        Math.round(width * scale), Math.round(height * scale), rotation);
      if (code) {
        handleText(code.data);
        return;
      }
    }
  } finally {
    if (bitmap.close) bitmap.close();
  }

  showToast('No QR code could be read from this image. Use a sharp, straight photo of the whole QR.', 6000);
}

function nextTask() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function loadBitmap(file) {
  if ('createImageBitmap' in window) {
    return createImageBitmap(file).catch(() => loadImageElement(file));
  }
  return loadImageElement(file);
}

function loadImageElement(file) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      resolve(img);
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('unsupported image'));
    };
    img.src = url;
  });
}

/* ------------------------------------------------------------------ export */

function currentTxt() {
  return buildTxt(state.entries);
}

function resetAll() {
  state.entries = [];
  state.lastBatch = null;
  state.batchPending = false;
  linkInput.value = '';
  fileInput.value = '';
  showSecrets.checked = false;
  entriesBox.classList.add('masked');
  entriesBox.replaceChildren();
  summary.textContent = '';
  viewKeysButton.hidden = true;
  keysCount.textContent = '0';
}

function downloadTxt() {
  const blob = new Blob([currentTxt()], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'sym2fa-keys.txt';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  showToast('sym2fa-keys.txt saved.');
}

async function copyTxt() {
  try {
    await navigator.clipboard.writeText(currentTxt());
    showToast('TXT copied to the clipboard.');
  } catch (error) {
    showToast('Could not copy. Use Save and send the file instead.', 4600);
  }
}

/* -------------------------------------------------------------- listeners */

$('open-camera').addEventListener('click', () => {
  state.cameraFound = false;
  openSheet('camera');
  startCamera();
});

$('close-camera').addEventListener('click', dismissCamera);
viewKeysButton.addEventListener('click', showResults);

$('open-paste').addEventListener('click', () => {
  openSheet('paste');
  setTimeout(() => linkInput.focus(), 360);
});

$('close-paste').addEventListener('click', () => closeSheet('paste'));

$('decode-link').addEventListener('click', () => {
  if (handleText(linkInput.value)) {
    linkInput.value = '';
    if (state.activeSheet === 'paste') showResults();
  }
});

scrim.addEventListener('click', () => {
  if (state.activeSheet === 'camera') dismissCamera();
  else if (state.activeSheet === 'result') dismissResults();
  else if (state.activeSheet === 'paste') closeSheet('paste');
});

document.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape' || !state.activeSheet) return;
  if (state.activeSheet === 'camera') dismissCamera();
  else if (state.activeSheet === 'result') dismissResults();
  else if (state.activeSheet === 'paste') closeSheet('paste');
});

fileInput.addEventListener('change', () => {
  if (fileInput.files && fileInput.files[0]) {
    closeSheet('camera');
    scanImage(fileInput.files[0]);
  }
});

downloadButton.addEventListener('click', downloadTxt);
copyButton.addEventListener('click', copyTxt);

showSecrets.addEventListener('change', () => {
  entriesBox.classList.toggle('masked', !showSecrets.checked);
});

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) return;
  if (state.activeSheet === 'camera') closeSheet('camera');
  else stopCamera();
});
