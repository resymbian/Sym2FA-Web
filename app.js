import {
  decodeMigrationUri,
  parseOtpauthUri,
  buildTxt,
  entryLabel,
} from './migration.js';

const $ = (id) => document.getElementById(id);
const scanButton = $('scan-button');
const stopButton = $('stop-button');
const cameraWrap = $('camera-wrap');
const video = $('camera');
const canvas = $('canvas');
const fileInput = $('file-input');
const linkInput = $('link-input');
const decodeLink = $('decode-link');
const statusBox = $('status');
const result = $('result');
const summary = $('summary');
const entriesBox = $('entries');
const unsupportedNote = $('unsupported-note');
const downloadButton = $('download');
const copyButton = $('copy');
const resetButton = $('reset');
const showSecrets = $('show-secrets');

const state = {
  entries: [],
  lastBatch: null,
  stream: null,
  timer: null,
  detector: null,
  detectorFailures: 0,
  scanId: 0,
};

function showStatus(message) {
  statusBox.textContent = message;
  statusBox.hidden = false;
}

function clearStatus() {
  statusBox.hidden = true;
  statusBox.textContent = '';
}

function entryKey(entry) {
  return `${entry.secret}|${entry.issuer}|${entry.name}|${entry.type}|${entry.counter}`;
}

function ingest(decoded) {
  clearStatus();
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
  render();
  if (added === 0) {
    showStatus('That QR code is already included. If the export has several, scan the next one.');
  }
}

function render() {
  result.hidden = false;
  entriesBox.replaceChildren();

  const supported = state.entries.filter((e) => e.supported);
  const skipped = state.entries.length - supported.length;
  const batch = state.lastBatch;
  const batchInfo = batch && batch.batchSize > 1
    ? ` Batch ${batch.batchIndex + 1} of ${batch.batchSize}.`
    : '';
  summary.textContent =
    `${state.entries.length} account(s) found; ${supported.length} will be included in the TXT.${batchInfo}`;

  for (const entry of state.entries) {
    entriesBox.appendChild(renderEntry(entry));
  }

  downloadButton.disabled = supported.length === 0;
  copyButton.disabled = supported.length === 0;

  if (skipped > 0) {
    unsupportedNote.hidden = false;
    unsupportedNote.textContent =
      `${skipped} account(s) cannot be used in sym2fa because they are not SHA1 with 6/8 digits. ` +
      'They remain in Google Authenticator; another app can export them.';
  } else {
    unsupportedNote.hidden = true;
  }
}

function renderEntry(entry) {
  const card = document.createElement('article');
  card.className = 'entry' + (entry.supported ? '' : ' unsupported');

  const head = document.createElement('div');
  head.className = 'entry-head';
  const name = document.createElement('span');
  name.className = 'entry-name';
  name.textContent = entryLabel(entry);
  const badge = document.createElement('span');
  badge.className = 'badge';
  badge.textContent = entry.supported ? `${entry.type} · ${entry.digits} digits` : 'Not compatible';
  head.append(name, badge);

  const dl = document.createElement('dl');
  addRow(dl, 'Type', entry.type);
  addRow(dl, 'Algorithm', entry.algorithm);
  addRow(dl, 'Digits', String(entry.digits || '—'));
  if (entry.type === 'HOTP') addRow(dl, 'Counter', String(entry.counter || 0));
  if (!entry.supported && entry.reason) addRow(dl, 'Reason', entry.reason);

  const secretRow = document.createElement('div');
  secretRow.className = 'secret-row';
  const label = document.createElement('span');
  label.textContent = 'Secret: ';
  const secret = document.createElement('code');
  secret.className = 'secret';
  secret.textContent = entry.secret || '—';
  secretRow.append(label, secret);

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

function handleText(text) {
  const value = String(text || '').trim();
  if (!value) {
    showStatus('No link was found in the QR code.');
    return false;
  }
  try {
    let decoded;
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
    ingest(decoded);
    return true;
  } catch (error) {
    showStatus(error && error.message ? error.message : String(error));
    return false;
  }
}

function stopCamera() {
  state.scanId++;
  if (state.timer) {
    clearTimeout(state.timer);
    state.timer = null;
  }
  if (state.stream) {
    for (const track of state.stream.getTracks()) track.stop();
    state.stream = null;
  }
  video.srcObject = null;
  cameraWrap.hidden = true;
  scanButton.disabled = false;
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
  clearStatus();
  if (!window.isSecureContext) {
    showStatus('Camera access requires HTTPS (or localhost). Serve this page over HTTPS, ' +
      'or use "Upload an image" instead.');
    return;
  }
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    showStatus('This browser does not expose the camera. Use "Upload an image" or paste the link.');
    return;
  }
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
      showStatus('Could not open the camera: ' + (secondError.message || secondError.name) +
        '. Check the permission or upload a photo instead.');
      return;
    }
  }
  state.stream = stream;
  state.detectorFailures = 0;
  state.detector = await findQrDetector();
  try {
    video.srcObject = stream;
    await video.play();
  } catch (error) {
    stopCamera();
    showStatus('The camera started but the preview failed. Try uploading a photo instead.');
    return;
  }
  cameraWrap.hidden = false;
  scanButton.disabled = true;
  scanFrame();
}

async function scanFrame() {
  if (!state.stream) return;
  const scanId = state.scanId;
  try {
    if (state.detector) {
      const codes = await state.detector.detect(video);
      if (scanId !== state.scanId) return;
      if (codes.length > 0 && codes[0].rawValue) {
        const text = codes[0].rawValue;
        stopCamera();
        handleText(text);
        return;
      }
    } else if (video.readyState >= 2 && video.videoWidth > 0) {
      const text = grabFrame(video);
      if (scanId !== state.scanId) return;
      if (text) {
        stopCamera();
        handleText(text);
        return;
      }
    }
  } catch (error) {
    // A frame can fail while the camera is still warming up. If the native
    // detector keeps failing, drop it and let jsQR handle the frames.
    state.detectorFailures++;
    if (state.detectorFailures > 3) state.detector = null;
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
  clearStatus();
  showStatus('Reading the image…');
  let bitmap;
  try {
    bitmap = await loadBitmap(file);
  } catch (error) {
    showStatus('This image format could not be opened. Try a PNG or JPEG photo.');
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

  showStatus('No QR code could be read from this image. Use a sharp, straight photo of the ' +
    'whole QR with good light, or upload a screenshot of the export screen.');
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

function currentTxt() {
  return buildTxt(state.entries);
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
}

async function copyTxt() {
  try {
    await navigator.clipboard.writeText(currentTxt());
    showStatus('TXT copied to the clipboard.');
  } catch (error) {
    showStatus('Could not copy. Download the file or select the text manually.');
  }
}

function resetAll() {
  stopCamera();
  state.entries = [];
  state.lastBatch = null;
  result.hidden = true;
  linkInput.value = '';
  fileInput.value = '';
  showSecrets.checked = false;
  entriesBox.classList.add('masked');
  clearStatus();
}

scanButton.addEventListener('click', startCamera);
stopButton.addEventListener('click', stopCamera);
fileInput.addEventListener('change', () => {
  if (fileInput.files && fileInput.files[0]) {
    stopCamera();
    scanImage(fileInput.files[0]);
  }
});
decodeLink.addEventListener('click', () => {
  if (handleText(linkInput.value)) linkInput.value = '';
});
downloadButton.addEventListener('click', downloadTxt);
copyButton.addEventListener('click', copyTxt);
resetButton.addEventListener('click', resetAll);
showSecrets.addEventListener('change', () => {
  entriesBox.classList.toggle('masked', !showSecrets.checked);
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden) stopCamera();
});
