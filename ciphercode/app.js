let currentCipher = 'caesar';
let currentMode = 'encode';


const cipherInfo = {
  caesar: {
    desc: '<strong>Caesar Cipher</strong> — A substitution cipher shifting each letter by a fixed number (key). Julius Caesar used a shift of 3. Security: Trivially breakable with only 25 possible keys.',
    opts: '<span class="opt-label">Shift:</span><input class="opt-input" type="number" id="caesar-shift" value="13" min="1" max="25" oninput="autoProcess()">',
    brute: true
  },
  rot13: {
    desc: '<strong>ROT-13</strong> — A special case of Caesar cipher with a fixed shift of 13. Applying it twice returns the original text. Encode and decode are identical operations.',
    opts: '',
    brute: false
  },
  vigenere: {
    desc: '<strong>Vigenère Cipher</strong> — Uses a keyword to apply multiple Caesar shifts cyclically. Much stronger than Caesar. Used extensively in the 16th–19th century.',
    opts: '<span class="opt-label">Key:</span><input class="opt-input wide" type="text" id="vig-key" value="SECRET" placeholder="keyword" oninput="autoProcess()">',
    brute: false
  },
  base64: {
    desc: '<strong>Base64 Encoding</strong> — Encodes binary data into ASCII characters using 64 printable characters. Not encryption — easily reversible. Used in JWT tokens, email attachments, and data URIs.',
    opts: '',
    brute: false
  },
  binary: {
    desc: '<strong>Binary (ASCII)</strong> — Converts each character to its 8-bit binary representation. Fundamental to digital communication and computer memory.',
    opts: '',
    brute: false
  },
  hex: {
    desc: '<strong>Hexadecimal</strong> — Converts text to hexadecimal (base-16) encoding. Widely used in debugging, memory dumps, network packets, and hash representation.',
    opts: '<span class="opt-label">Separator:</span><select class="opt-input" id="hex-sep" onchange="autoProcess()"><option value=" ">Space</option><option value="">None</option><option value=":">Colon</option><option value="-">Dash</option></select>',
    brute: false
  },
  xor: {
    desc: '<strong>XOR Cipher</strong> — Applies bitwise XOR with a key. Core to modern stream ciphers and one-time pads. With a truly random key equal to message length, it\'s theoretically unbreakable.',
    opts: '<span class="opt-label">Key:</span><input class="opt-input wide" type="text" id="xor-key" value="0xFF" placeholder="key or 0xHEX" oninput="autoProcess()">',
    brute: false
  },
  morse: {
    desc: '<strong>Morse Code</strong> — Encodes text using dots (.) and dashes (−) originally for telegraph. Used internationally in aviation, amateur radio, and emergency signaling.',
    opts: '',
    brute: false
  },
  atbash: {
    desc: '<strong>Atbash Cipher</strong> — A Hebrew substitution cipher where each letter is mapped to its mirror position (A↔Z, B↔Y). Originally used to encode the Hebrew alphabet.',
    opts: '',
    brute: false
  },
  reverse: {
    desc: '<strong>Reverse</strong> — Reverses the input string. Simple but sometimes used in combination with other transforms in obfuscation.',
    opts: '',
    brute: false
  }
};

// ─── MORSE TABLE ─────────────────────────────────────────────────────────
const MORSE = {
  A:'.-', B:'-...', C:'-.-.', D:'-..', E:'.', F:'..-.', G:'--.', H:'....', I:'..', J:'.---',
  K:'-.-', L:'.-..', M:'--', N:'-.', O:'---', P:'.--.', Q:'--.-', R:'.-.', S:'...', T:'-',
  U:'..-', V:'...-', W:'.--', X:'-..-', Y:'-.--', Z:'--..',
  '0':'-----','1':'.----','2':'..---','3':'...--','4':'....-','5':'.....',
  '6':'-....','7':'--...','8':'---..','9':'----.',
  '.':'.-.-.-',',':'--..--','?':'..--..','!':'-.-.--','/':'-..-.','(':'-.--.',')':'-.--.-'
};
const MORSE_REV = Object.fromEntries(Object.entries(MORSE).map(([k,v])=>[v,k]));

// ─── CIPHER FUNCTIONS ─────────────────────────────────────────────────────
function caesarShift(text, shift, encode) {
  shift = ((encode ? shift : -shift) % 26 + 26) % 26;
  return text.split('').map(c => {
    if (/[A-Z]/.test(c)) return String.fromCharCode((c.charCodeAt(0) - 65 + shift) % 26 + 65);
    if (/[a-z]/.test(c)) return String.fromCharCode((c.charCodeAt(0) - 97 + shift) % 26 + 97);
    return c;
  }).join('');
}

const ciphers = {
  caesar: (text, encode) => {
    const shift = parseInt(document.getElementById('caesar-shift')?.value) || 13;
    return caesarShift(text, shift, encode);
  },
  rot13: (text, encode) => caesarShift(text, 13, true),
  vigenere: (text, encode) => {
    const key = (document.getElementById('vig-key')?.value || 'SECRET').toUpperCase().replace(/[^A-Z]/g,'');
    if (!key.length) return text;
    let ki = 0;
    return text.split('').map(c => {
      const isUpper = /[A-Z]/.test(c), isLower = /[a-z]/.test(c);
      if (!isUpper && !isLower) return c;
      const base = isUpper ? 65 : 97;
      const shift = key.charCodeAt(ki++ % key.length) - 65;
      const cc = c.charCodeAt(0) - base;
      const nc = encode ? (cc + shift) % 26 : (cc - shift + 26) % 26;
      return String.fromCharCode(nc + base);
    }).join('');
  },
  base64: (text, encode) => {
    try {
      return encode ? btoa(unescape(encodeURIComponent(text))) : decodeURIComponent(escape(atob(text.trim())));
    } catch { return '[ERROR: Invalid Base64 input]'; }
  },
  binary: (text, encode) => {
    if (encode) return text.split('').map(c => c.charCodeAt(0).toString(2).padStart(8,'0')).join(' ');
    try {
      return text.trim().split(/\s+/).map(b => String.fromCharCode(parseInt(b,2))).join('');
    } catch { return '[ERROR: Invalid binary input]'; }
  },
  hex: (text, encode) => {
    const sep = document.getElementById('hex-sep')?.value ?? ' ';
    if (encode) return text.split('').map(c => c.charCodeAt(0).toString(16).padStart(2,'0')).join(sep);
    try {
      return text.trim().replace(/[^0-9a-fA-F]/g,' ').trim().split(/\s+/).map(h => String.fromCharCode(parseInt(h,16))).join('');
    } catch { return '[ERROR: Invalid hex input]'; }
  },
  xor: (text, encode) => {
    let keyRaw = document.getElementById('xor-key')?.value || '0xFF';
    let key;
    if (keyRaw.startsWith('0x') || keyRaw.startsWith('0X')) {
      key = [parseInt(keyRaw, 16)];
    } else {
      key = keyRaw.split('').map(c => c.charCodeAt(0));
    }
    if (!key.length || key.some(isNaN)) return '[ERROR: Invalid key]';
    const result = text.split('').map((c,i) => String.fromCharCode(c.charCodeAt(0) ^ key[i % key.length]));
    if (encode) return result.map(c => c.charCodeAt(0).toString(16).padStart(2,'0')).join(' ');
    // decode from hex
    try {
      return text.trim().split(/\s+/).map((h,i) => {
        const byte = parseInt(h,16) ^ key[i % key.length];
        return String.fromCharCode(byte);
      }).join('');
    } catch { return '[ERROR: Invalid hex input for XOR decode]'; }
  },
  morse: (text, encode) => {
    if (encode) {
      return text.toUpperCase().split('').map(c => c === ' ' ? '/' : (MORSE[c] || '?')).join(' ');
    } else {
      return text.trim().split(' / ').map(word =>
        word.trim().split(' ').map(code => MORSE_REV[code] || '?').join('')
      ).join(' ');
    }
  },
  atbash: (text, encode) => text.split('').map(c => {
    if (/[A-Z]/.test(c)) return String.fromCharCode(90 - (c.charCodeAt(0) - 65));
    if (/[a-z]/.test(c)) return String.fromCharCode(122 - (c.charCodeAt(0) - 97));
    return c;
  }).join(''),
  reverse: (text, encode) => text.split('').reverse().join('')
};

// ─── UI FUNCTIONS ─────────────────────────────────────────────────────────
function setMode(mode) {
  currentMode = mode;
  document.getElementById('btn-encode').classList.toggle('active', mode === 'encode');
  document.getElementById('btn-decode').classList.toggle('active', mode === 'decode');
  autoProcess();
  addLog(`Mode: ${mode.toUpperCase()}`, 'info');
}

function setcipher(name) {
  currentCipher = name;
  document.querySelectorAll('.tab-btn').forEach((b,i) => {
    b.classList.toggle('active', Object.keys(cipherInfo)[i] === name);
  });
  const info = cipherInfo[name];
  document.getElementById('cipher-desc').innerHTML = info.desc;
  document.getElementById('extra-opts').innerHTML = info.opts;
  document.getElementById('bf-btn').style.display = info.brute ? 'block' : 'none';
  document.getElementById('bf-panel').style.display = 'none';
  autoProcess();
  addLog(`Cipher: ${name.toUpperCase()} loaded`, 'info');
}

function processText() {
  const input = document.getElementById('input-text').value;
  if (!input.trim()) { addLog('No input provided', 'error'); return; }
  const fn = ciphers[currentCipher];
  const result = fn(input, currentMode === 'encode');
  document.getElementById('output-text').value = result;
  updateMeta();
  document.getElementById('output-text').classList.add('glitch');
  setTimeout(() => document.getElementById('output-text').classList.remove('glitch'), 350);
  addLog(`${currentCipher.toUpperCase()} ${currentMode} — ${input.length} chars → ${result.length} chars`, 'success');
}

function autoProcess() {
  const input = document.getElementById('input-text').value;
  document.getElementById('input-len').textContent = input.length;
  if (input.trim()) processText();
}

function updateMeta() {
  const out = document.getElementById('output-text').value;
  document.getElementById('output-len').textContent = out.length;
}

function swapIO() {
  const inp = document.getElementById('input-text');
  const out = document.getElementById('output-text');
  const tmp = inp.value;
  inp.value = out.value;
  out.value = tmp;
  setMode(currentMode === 'encode' ? 'decode' : 'encode');
  addLog('Input/Output swapped', 'info');
}

function clearAll() {
  document.getElementById('input-text').value = '';
  document.getElementById('output-text').value = '';
  document.getElementById('input-len').textContent = 0;
  document.getElementById('output-len').textContent = 0;
  document.getElementById('bf-panel').style.display = 'none';
  addLog('Workspace cleared', 'info');
}

function copyOutput() {
  const out = document.getElementById('output-text').value;
  if (!out) { addLog('Nothing to copy', 'error'); return; }
  navigator.clipboard.writeText(out).then(() => {
    showToast('// COPIED TO CLIPBOARD');
    addLog('Output copied to clipboard', 'success');
  });
}

function bruteForce() {
  const input = document.getElementById('input-text').value;
  if (!input.trim()) { addLog('No input for brute force', 'error'); return; }
  const panel = document.getElementById('bf-panel');
  const results = document.getElementById('bf-results');
  panel.style.display = 'block';
  results.innerHTML = '';
  for (let i = 1; i <= 25; i++) {
    const row = document.createElement('div');
    row.className = 'bf-row';
    row.innerHTML = `<span class="bf-key">+${i}</span><span class="bf-text">${caesarShift(input, i, currentMode === 'decode' ? false : true)}</span>`;
    results.appendChild(row);
  }
  addLog(`Brute force: 25 Caesar shifts generated`, 'success');
}

function addLog(msg, type = 'info') {
  const container = document.getElementById('log-entries');
  const now = new Date();
  const time = `${now.getHours().toString().padStart(2,'0')}:${now.getMinutes().toString().padStart(2,'0')}:${now.getSeconds().toString().padStart(2,'0')}`;
  const entry = document.createElement('div');
  entry.className = 'log-entry';
  entry.innerHTML = `<span class="log-time">[${time}]</span><span class="log-msg ${type}">> ${msg}</span>`;
  container.insertBefore(entry, container.firstChild);
  if (container.children.length > 20) container.removeChild(container.lastChild);
}

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 2200);
}

// ─── CLOCK ────────────────────────────────────────────────────────────────
function updateClock() {
  const now = new Date();
  document.getElementById('clock').textContent =
    `${now.toLocaleDateString('en-GB')} ${now.toTimeString().slice(0,8)}`;
}

function genSession() {
  document.getElementById('session-id').textContent =
    Math.random().toString(36).substr(2,8).toUpperCase();
}

// ─── INIT ─────────────────────────────────────────────────────────────────
setInterval(updateClock, 1000);
updateClock();
genSession();
setcipher('caesar');
addLog('CIPHER//CORE initialized — 10 ciphers loaded', 'success');
addLog('Session established. Awaiting input.', 'info');