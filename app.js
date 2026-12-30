/* ============================================================
   CHARON SHOP — 2FA по ключу
   TOTP (RFC 6238) считается целиком в браузере через WebCrypto.
   Ключ не отправляется на сервер и не сохраняется.
   ============================================================ */
'use strict';

/* ---------- глобальное состояние ---------- */
const state = {
  offset: 0,          // серверное время − локальное, мс
  lastStep: -1,       // последний 30-секундный интервал
  code: '',           // текущий код
};

const $ = (s) => document.querySelector(s);
const input = $('#keyInput');
const msgEl = $('#genMsg');
const outEl = $('#genOut');
const codeBox = $('#codeBox');
const cells = [...codeBox.querySelectorAll('.code__cell')];
const ticksEl = $('#ticks');
const ticks = [...ticksEl.children];
const timeLeftEl = $('#timeLeft');
const nextEl = $('#nextCode');
const clockEl = $('#genClock');
const copyBtn = $('#copyBtn');
const copyBtnText = $('#copyBtnText');
const pasteBtn = $('#pasteBtn');
const clearBtn = $('#clearBtn');

const PERIOD = 30;

/* ---------- Base32 ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32clean(s) {
  return s.toUpperCase().replace(/[^A-Z2-7]/g, '');
}

function b32decode(s) {
  const cl = b32clean(s);
  if (cl.length < 8) return null;
  const out = [];
  let bits = 0, val = 0;
  for (const ch of cl) {
    val = (val << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return out.length >= 5 ? new Uint8Array(out) : null;
}

/* ---------- TOTP (RFC 6238, HMAC-SHA1, 6 цифр) ---------- */
async function totp(secretBytes, counter) {
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setUint32(0, Math.floor(counter / 0x100000000));
  dv.setUint32(4, counter >>> 0);
  const key = await crypto.subtle.importKey(
    'raw', secretBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const off = mac[mac.length - 1] & 0x0f;
  const num =
    ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) |
    (mac[off + 2] << 8) | mac[off + 3];
  return String(num % 1000000).padStart(6, '0');
}

const now = () => Date.now() + state.offset;
const step = (t) => Math.floor(t / 1000 / PERIOD);

/* ---------- разбор вставленного текста ---------- */

// ключ из текста: otpauth-ссылка, строка бота или сам ключ
function parseKey(text) {
  // otpauth://totp/…?…secret=КЛЮЧ…
  const m = text.match(/secret=([A-Za-z2-7]{8,})/i);
  if (/otpauth:/i.test(text) && m) return m[1];
  if (/otpauth-migration:/i.test(text)) return { err: 'migration' };

  // почта | пароль | ключ | ссылка (или короче)
  if (text.includes('|')) {
    const parts = text.split('|').map((p) => p.trim());
    if (parts.length >= 3) return parts[2];
    // два поля: ищем похожее на base32
    const cand = parts.find((p) => b32clean(p).length >= 8 && b32clean(p) === p.replace(/[\s-]/g, '').toUpperCase());
    if (cand) return cand;
    return null;
  }
  return text;
}

/* ---------- вывод кода ---------- */

let secret = null; // Uint8Array текущего секрета

async function refreshCode() {
  if (!secret) return;
  const s = step(now());
  state.code = await totp(secret, s);
  const next = await totp(secret, s + 1);
  paintCode(state.code);
  nextEl.textContent = next;
  copyBtn.disabled = false;
  codeBox.setAttribute('aria-label', 'Код ' + state.code + '. Нажмите, чтобы скопировать');
}

function paintCode(code) {
  outEl.classList.remove('empty');
  cells.forEach((c, i) => {
    c.textContent = code[i];
    c.style.setProperty('--i', i);
    c.classList.remove('pop');
    void c.offsetWidth; // перезапуск анимации
    c.classList.add('pop');
  });
}

function clearOutput() {
  secret = null;
  state.code = '';
  state.lastStep = -1;
  outEl.classList.add('empty');
  cells.forEach((c) => (c.textContent = '·'));
  nextEl.textContent = '······';
  timeLeftEl.textContent = 'Введите ключ — код появится здесь';
  copyBtn.disabled = true;
  codeBox.setAttribute('aria-label', 'Код появится после ввода ключа. Нажмите, чтобы скопировать');
}

/* ---------- главный цикл ---------- */

function loop() {
  if (!secret) return;
  const s = step(now());
  const secLeft = PERIOD - (Math.floor(now() / 1000) % PERIOD);

  // смена кода
  if (s !== state.lastStep) {
    state.lastStep = s;
    refreshCode();
  }

  // шкала
  ticks.forEach((t, i) => t.classList.toggle('off', i >= secLeft));
  ticksEl.classList.toggle('warn', secLeft <= 10 && secLeft > 5);
  ticksEl.classList.toggle('crit', secLeft <= 5);
  timeLeftEl.textContent =
    'Код живёт ещё ' + secLeft + ' ' + plural(secLeft, 'секунду', 'секунды', 'секунд');
}

const plural = (n, a, b, c) => {
  const m10 = n % 10, m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return a;
  if (m10 >= 2 && m10 <= 4 && (m100 < 10 || m100 >= 20)) return b;
  return c;
};

/* ---------- реакции на ввод ---------- */

let debounce = 0;
input.addEventListener('input', () => {
  clearBtn.hidden = !input.value;
  clearTimeout(debounce);
  debounce = setTimeout(handleInput, 120);
});

async function handleInput() {
  const text = input.value.trim();
  clearOutput();
  outEl.hidden = !text;

  if (!text) {
    setMsg('Пробелы и строчные буквы не мешают.', '');
    return;
  }
  if (!crypto.subtle) {
    setMsg('Нужен HTTPS: откройте страницу по защищённому адресу.', 'warn');
    return;
  }

  const res = parseKey(text);
  if (res && res.err === 'migration') {
    setMsg('Это ссылка вида otpauth-migration (из Google Authenticator). Нужен сам ключ или обычная ссылка otpauth://totp.', 'warn');
    return;
  }

  secret = res ? b32decode(res) : null;
  if (!secret) {
    setMsg('Ключ не найден. Вставьте ключ, строку из бота или ссылку otpauth.', 'warn');
    return;
  }

  setMsg('Ключ распознан: ' + b32clean(res).length + ' символов. Код обновляется каждые 30 секунд.', 'ok');
  loop();
}

function setMsg(text, kind) {
  msgEl.textContent = text;
  msgEl.className = 'gen-msg' + (kind ? ' gen-msg--' + kind : '');
}

/* ---------- буфер обмена ---------- */

async function copyCode() {
  if (!state.code) return;
  try {
    await navigator.clipboard.writeText(state.code);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = state.code;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch {}
    ta.remove();
  }
  copyBtn.classList.add('copied');
  copyBtnText.textContent = 'Скопировано';
  setTimeout(() => {
    copyBtn.classList.remove('copied');
    copyBtnText.textContent = 'Скопировать код';
  }, 1800);
}

async function pasteKey() {
  try {
    const t = await navigator.clipboard.readText();
    if (t) {
      input.value = t.trim();
      input.dispatchEvent(new Event('input'));
    }
  } catch {
    setMsg('Браузер не дал доступ к буферу. Вставьте вручную: Ctrl+V (⌘V).', 'warn');
  }
}

copyBtn.addEventListener('click', copyCode);
codeBox.addEventListener('click', copyCode);
codeBox.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); copyCode(); }
});
pasteBtn.addEventListener('click', pasteKey);
clearBtn.addEventListener('click', () => {
  input.value = '';
  input.dispatchEvent(new Event('input'));
  input.focus();
});

/* ---------- синхронизация времени с сервером ---------- */

async function syncTime() {
  try {
    const r = await fetch(location.href, { method: 'HEAD', cache: 'no-store' });
    const d = r.headers.get('date');
    if (!d) throw 0;
    const server = new Date(d).getTime();
    const drift = server - Date.now();
    if (Math.abs(drift) < 60_000) {
      state.offset = 0; // расхождение копеечное — не трогаем
    } else {
      state.offset = drift;
    }
    clockEl.innerHTML = 'Время сверено с сервером' +
      (state.offset ? ' — часы устройства сбиты на ' + Math.round(Math.abs(state.offset) / 1000) + ' с' : '');
  } catch {
    state.offset = 0;
    clockEl.textContent = 'Время берётся с устройства';
  }
}

/* ---------- скролл-анимации, прожектор ---------- */

const io = new IntersectionObserver((ents) => {
  ents.forEach((en) => {
    if (en.isIntersecting) { en.target.classList.add('in'); io.unobserve(en.target); }
  });
}, { threshold: 0.12 });
document.querySelectorAll('.rv').forEach((el) => io.observe(el));

/* кнопка «Вставить» видна только там, где есть Clipboard API */
if (navigator.clipboard && navigator.clipboard.readText) pasteBtn.hidden = false;

const spot = document.querySelector('[data-spot]');
if (spot && matchMedia('(pointer:fine)').matches) {
  spot.addEventListener('pointermove', (e) => {
    const r = spot.getBoundingClientRect();
    spot.querySelector('.gen-card__spot').style.setProperty('--mx', (e.clientX - r.left) + 'px');
    spot.querySelector('.gen-card__spot').style.setProperty('--my', (e.clientY - r.top) + 'px');
  });
}

/* ---------- старт ---------- */
clearOutput();
syncTime();
setInterval(syncTime, 5 * 60 * 1000);
setInterval(loop, 250);
