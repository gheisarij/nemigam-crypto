/*
 * Nemigam — layer 2 (shared chat password) crypto
 * ------------------------------------------------
 * Extracted verbatim from Nemigam's chat.js (functions between "convKeyBytesToHex"
 * and the end of the "CONV-L2" block, plus __buildConvKeyCommitment). Comments are
 * in Persian as in the original. Nothing was changed in the code.
 *
 * What it does: derives an AES-256-GCM key from the password shared by the two people
 * in a chat (PBKDF2-SHA256, 600,000 iterations, per-chat salt; Argon2id optionally,
 * enabled by a server setting) and encrypts/decrypts messages (format v2: binds each
 * message to sender and recipient with AAD, pads to fixed sizes).
 *
 * Not self-contained. It expects these globals from the rest of the app:
 *   currentUsername, selectedUsername          (who is chatting with whom)
 *   normalizeDeniableSecret, deniablePasswordIssue   (from crypto_utils.js, optional)
 *   window.argon2 / argon2-bundled.min.js      (only if Argon2id is enabled)
 * Old formats (100k-iteration PBKDF2, v1 messages) are still readable for backward compatibility.
 */

function convKeyBytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function convKeyHexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes;
}


// item 4: salt اجباری — fallback به salt ثابت حذف شد
// item 7: PBKDF2 → ۶۰۰٬۰۰۰ تکرار (استاندارد OWASP 2023)
// item 8: Argon2id اگر argon2-browser لود باشد

// ⚠️ Argon2 کاملاً حذف شد — فقط PBKDF2 برای اطمینان از یکسان بودن کلیدها در همه‌ی دستگاه‌ها

async function deriveConvKey(password, saltHex = null) {
    if (!saltHex) throw new Error('salt گفتگو یافت نشد؛ لطفاً گفتگو را دوباره باز کنید');
    const enc = new TextEncoder();
    const salt = convKeyHexToBytes(saltHex);
    
    // ✅ نرمال‌سازی اجباری: حذف کاراکترهای مخفی IME و یکسان‌سازی Unicode
    const normalizedPassword = String(password).normalize('NFC').trim();
    
    const keyMaterial = await crypto.subtle.importKey(
        'raw', 
        enc.encode(normalizedPassword),
        'PBKDF2', false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
        keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
}


// سازگاری عقب‌رو: فقط برای پیام‌های قدیمی
async function deriveConvKeyLegacy100k(password, saltHex) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: convKeyHexToBytes(saltHex), iterations: 100000, hash: 'SHA-256' },
        keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
}

// ===== CONV-L2 BEGIN (لایه ۲ — نسخه‌ی ۲: وصل‌شدن به فرستنده/گیرنده، پد، نرمال‌سازی رمز، Argon2 اختیاری) =====
const CONV_SEND_FORMAT = 2;            // ۲ = فرمت جدید | ۱ = ارسال با فرمت قدیمی (فقط برای بازگشت اضطراری؛ خواندن هر دو فرمت همیشه ممکن است)
const CONV_ARGON2_ENABLED = (typeof window !== 'undefined' && window.NMG_CONV_ARGON2 === true);   // از «تنظیمات ادمین ← رمزنگاری گفتگو» می‌آید (chat.php)
const CONV_ARGON2_TIME = 3;            // پارامترهای Argon2 ثابت‌اند؛ تغییرشان یعنی پیشوند جدید (C3)
const CONV_ARGON2_MEM_KIB = 65536;     // ۶۴ مگابایت
const __CONV_PAD_BUCKETS = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768];

function __convB64(bytes) {
    let bin = ''; const CH = 0x8000;
    for (let i = 0; i < bytes.length; i += CH) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
    return btoa(bin);
}
function __convCanonId(x) { return String(x == null ? '' : x).normalize('NFC').trim().toLowerCase(); }

// زمینه‌ی پیام: «فرستنده → گیرنده». اگر فرستنده نامشخص باشد (مثلاً نقل‌قولِ بی‌اطلاعات) هر دو جهت امتحان می‌شود.
function __convCtxFor(senderId) {
    const me = String(currentUsername || ''), other = String(selectedUsername || '');
    const s = String(senderId || '');
    if (!s) return { senderId: me, receiverId: other, alt: { senderId: other, receiverId: me } };
    const isMe = s.trim().toLowerCase() === me.trim().toLowerCase();
    return { senderId: s, receiverId: isMe ? other : me };
}
function __convCtxFromEl(el) {
    const m = (el && el.closest) ? el.closest('.message') : null;
    return __convCtxFor(m ? m.getAttribute('data-sender') : '');
}
function __convAad(kind, ctx) {
    const s = __convCanonId(ctx && ctx.senderId), r = __convCanonId(ctx && ctx.receiverId);
    if (!s || !r) throw new Error('conv ctx');
    return new TextEncoder().encode('MYTAMIN-CONV-V2|' + kind + '|' + s + '\u0000' + r);
}
// فرمت v2:  [۰x۰۲][iv ۱۲ بایت][AES-GCM(ct+tag)]  با AAD = نوع + فرستنده + گیرنده
async function __convSealV2(cryptoKey, bytes, kind, ctx) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128, additionalData: __convAad(kind, ctx) }, cryptoKey, bytes));
    const out = new Uint8Array(1 + 12 + ct.length);
    out[0] = 2; out.set(iv, 1); out.set(ct, 13);
    return out;
}
async function __convOpenV2(cryptoKey, all, kind, ctx) {
    if (!ctx || all.length < 1 + 12 + 16) return null;
    const list = ctx.alt ? [ctx, ctx.alt] : [ctx];
    for (const c of list) {
        try {
            return new Uint8Array(await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: all.subarray(1, 13), tagLength: 128, additionalData: __convAad(kind, c) }, cryptoKey, all.subarray(13)));
        } catch (e) { /* زمینه‌ی بعدی */ }
    }
    return null;
}
// پد متن تا اندازه‌های ثابت: [طول ۴ بایت][متن][صفر]
function __convPadText(bytes) {
    const need = 4 + bytes.length;
    let size = __CONV_PAD_BUCKETS.find(b => b >= need);
    if (!size) { const top = __CONV_PAD_BUCKETS[__CONV_PAD_BUCKETS.length - 1]; size = Math.ceil(need / top) * top; }
    const out = new Uint8Array(size);
    new DataView(out.buffer).setUint32(0, bytes.length, false);
    out.set(bytes, 4);
    return out;
}
function __convUnpadText(p) {
    if (p.length < 4) return null;
    const n = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(0, false);
    if (n > p.length - 4) return null;
    return p.subarray(4, 4 + n);
}

async function encryptConvMessage(plainText, cryptoKey, ctx) {
    const encoded = new TextEncoder().encode(plainText);
    if (CONV_SEND_FORMAT >= 2) {
        if (!ctx) throw new Error('conv ctx');
        return __convB64(await __convSealV2(cryptoKey, __convPadText(encoded), 't', ctx));
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, encoded));
    const combined = new Uint8Array(12 + encrypted.length);
    combined.set(iv, 0); combined.set(encrypted, 12);
    return __convB64(combined);
}

// ctx برای پیام‌های v2 لازم است؛ بدون ctx فقط فرمت قدیمی (و تأیید رمز گفتگوهای قدیمی) باز می‌شود
async function decryptConvMessage(base64Data, cryptoKey, ctx) {
    try {
        const all = Uint8Array.from(atob(base64Data), c => c.charCodeAt(0));
        if (all.length > 29 && all[0] === 2 && ctx) {
            const p = await __convOpenV2(cryptoKey, all, 't', ctx);
            if (p) { const u = __convUnpadText(p); if (u) return new TextDecoder().decode(u); }
        }
        const iv = all.slice(0, 12);
        const data = all.slice(12);
        const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, cryptoKey, data);
        return new TextDecoder().decode(decrypted);
    } catch { return null; }
}

// ---------- رمز: سیاست، نرمال‌سازی، Argon2، تأیید ----------
function __convNormalizePassword(pw) {
    return (typeof normalizeDeniableSecret === 'function') ? normalizeDeniableSecret(pw) : String(pw).normalize('NFC').trim();
}
function __convPasswordIssue(pw) {
    if (typeof deniablePasswordIssue === 'function') return deniablePasswordIssue(pw, 'رمز گفتگو');
    return String(pw).length < 8 ? 'رمز گفتگو باید حداقل ۸ کاراکتر باشد' : null;
}

let __argon2Promise = null;
function __loadArgon2() {
    if (typeof window !== 'undefined' && window.argon2 && window.argon2.hash) return Promise.resolve(window.argon2);
    if (__argon2Promise) return __argon2Promise;
    __argon2Promise = new Promise((resolve, reject) => {
        const s = document.createElement('script');
        s.src = '/chat_secret/js/argon2-bundled.min.js';
        s.onload = () => (window.argon2 && window.argon2.hash) ? resolve(window.argon2) : reject(new Error('Argon2 بارگذاری نشد'));
        s.onerror = () => reject(new Error('Argon2 بارگذاری نشد'));
        document.head.appendChild(s);
    });
    __argon2Promise.catch(() => { __argon2Promise = null; });
    return __argon2Promise;
}
async function deriveConvKeyArgon2(password, saltHex) {
    if (!saltHex) throw new Error('salt گفتگو یافت نشد؛ لطفاً گفتگو را دوباره باز کنید');
    const a2 = await __loadArgon2();
    const r = await a2.hash({
        pass: __convNormalizePassword(password), salt: convKeyHexToBytes(saltHex),
        time: CONV_ARGON2_TIME, mem: CONV_ARGON2_MEM_KIB, hashLen: 32, parallelism: 1, type: a2.ArgonType.Argon2id
    });
    return crypto.subtle.importKey('raw', r.hash, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

// رمز تایپ‌شده را با commitment ذخیره‌شده روی سرور می‌سنجد؛ {key, legacy} یا null
// C2 = Argon2id | C1 / c1: = PBKDF2-600k | بقیه = قدیمی ۱۰۰ هزار تکرار
// برای سازگاری با گفتگوهای قبلی هم شکل «قدیمی» رمز و هم شکل نرمال‌شده امتحان می‌شود. بدون برگشت به روش ضعیف‌تر.
async function __convVerifyPassword(password, saltHex, stored) {
    if (!stored) return null;
    const raw = String(password);
    const base = raw.normalize('NFC').trim();
    const norm = __convNormalizePassword(raw);
    if (stored.startsWith('C2')) {
        const k = await deriveConvKeyArgon2(norm, saltHex);
        return (('C2' + await __buildConvKeyCommitment(k)) === stored) ? { key: k, legacy: false } : null;
    }
    if (stored.startsWith('C1') || stored.startsWith('c1:')) {
        const cands = (norm && norm !== base) ? [base, norm] : [base];
        for (const c of cands) {
            let k; try { k = await deriveConvKey(c, saltHex); } catch (e) { continue; }
            const h = await __buildConvKeyCommitment(k);
            if (('C1' + h) === stored || ('c1:' + h) === stored) return { key: k, legacy: false };
        }
        return null;
    }
    const seen = new Set(), cands = [];
    for (const c of [raw.trim(), base, norm]) if (c && !seen.has(c)) { seen.add(c); cands.push(c); }
    for (const c of cands) {
        try {
            const k = await deriveConvKeyLegacy100k(c, saltHex);
            if ((await decryptConvMessage(stored, k)) === 'MYTAMIN_KEY_OK_V1') return { key: k, legacy: true };
        } catch (e) { /* رمز بعدی */ }
    }
    return null;
}
// ===== CONV-L2 END =====

// ----- key commitment (used to check a typed password against the stored verifier) -----
async function __buildConvKeyCommitment(derivedKey) {
    // ⚠️ IV باید ثابت باشد تا commitment deterministic شود
    // وگرنه دو کاربر با رمز یکسان، commitment متفاوت می‌گیرند
    const testIv = new Uint8Array(12); // 12 بایت صفر
    const testCt = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: testIv }, derivedKey,
        new TextEncoder().encode('commit-v1')
    );
    const ctBytes = new Uint8Array(testCt);
    const marker = new TextEncoder().encode('MYTAMIN_KEY_COMMIT_V1');
    const hashInput = new Uint8Array(ctBytes.length + marker.length);
    hashInput.set(ctBytes, 0);
    hashInput.set(marker, ctBytes.length);
    const hashBuf = await crypto.subtle.digest('SHA-256', hashInput);
    return Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
}
