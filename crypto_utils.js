// ============================================
// crypto_utils.js — رمزنگاری قابل انکار (v5)
// - v5 (جدید، پیش‌فرض): نرمال‌سازی یکسان رمز، AAD وابسته به فرستنده/گیرنده،
//   همیشه دو slot (واقعی + جعلی یا نویز تصادفی)، بدون پرتاب سکه
// - v4 / v3 / v2 (قدیمی): هنوز خوانده می‌شوند، دیگر ساخته نمی‌شوند
// ============================================
(function () {
    'use strict';
    const root = (typeof window !== 'undefined') ? window : globalThis;

    const MAGIC0 = 0x44, MAGIC1 = 0x4E, VERSION_V3 = 0x03;
    const NONCE_LEN = 12, TAG_LEN = 16, SALT_LEN = 16;
    const BUCKETS = [256, 512, 1024, 2048, 4096, 8192, 16384];
    const MAX_PLAIN = BUCKETS[BUCKETS.length - 1] - 2;
    // تعداد دور PBKDF2 ثابت است (۶۰۰٬۰۰۰) و از بیرون قابل تغییر نیست
    const ITER_UNITS = 6;
    const MAX_ITER_UNITS = 20;           // فقط برای خواندن v3
    const V4_MARKER = new Uint8Array([0x76, 0x34, 0x00, 0x00]);
    const V5_MARKER = new Uint8Array([0x76, 0x35, 0x00, 0x00]);

    // ---------- ابزارهای پایه ----------
    function hexToBytes(hex) {
        if (typeof hex !== 'string' || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) throw new Error('داده‌ی رمزنگاری نامعتبر است');
        const out = new Uint8Array(hex.length / 2);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
        return out;
    }
    function bytesToBase64(bytes) {
        let bin = ''; const CH = 0x8000;
        for (let i = 0; i < bytes.length; i += CH) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
        return btoa(bin);
    }
    function base64ToBytes(b64) {
        const bin = atob(b64); const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }
    function concatBytes(...parts) {
        const total = parts.reduce((n, p) => n + p.length, 0);
        const out = new Uint8Array(total); let off = 0;
        for (const p of parts) { out.set(p, off); off += p.length; }
        return out;
    }
    async function aesKey(raw, usage) { return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [usage]); }

    // ---------- نرمال‌سازی یکسان رمز (v5) ----------
    // هدف: هر شکلی که کاربر رمز را تایپ کند (ی/ي، ک/ك، اعداد فارسی/عربی/انگلیسی،
    // نیم‌فاصله و کاراکترهای نامرئی، فاصله‌ی اضافه) یک کلید یکسان بسازد.
    const SPACE_RE = /[\t\n\r\f\v\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+/g;
    const INVISIBLE_RE = /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u0640\u061C\u064B-\u065F\u0670\u115F\u1160\u17B4\u17B5\u180B-\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g;
    function normalizeSecret(s) {
        let t = String(s == null ? '' : s).normalize('NFKC');
        t = t.replace(SPACE_RE, ' ').replace(INVISIBLE_RE, '');
        t = t.replace(/[\u064A\u0649]/g, '\u06CC')      // ي ى → ی
             .replace(/\u0643/g, '\u06A9')               // ك → ک
             .replace(/[\u06F0-\u06F9]/g, c => String(c.charCodeAt(0) - 0x06F0))   // ۰-۹ → 0-9
             .replace(/[\u0660-\u0669]/g, c => String(c.charCodeAt(0) - 0x0660));  // ٠-٩ → 0-9
        return t.replace(/ +/g, ' ').trim();
    }

    // ---------- سیاست رمز واقعی ----------
    const COMMON_PASSWORDS = new Set([
        '12345678', '123456789', '1234567890', '11111111', '00000000', '87654321', '12341234', '12121212',
        'password', 'password1', 'password12', 'password123', 'passw0rd', 'p@ssw0rd', 'pass1234', 'admin123', 'admin1234',
        'qwerty12', 'qwerty123', 'qwertyui', 'qwertyuiop', 'qwerty1234', '1q2w3e4r', '1qaz2wsx', 'q1w2e3r4', 'zaq12wsx',
        'abc12345', 'abcd1234', 'abcde123', 'abcdefg1', 'a1234567', 'aa123456', 'aaaa1111', 'asdf1234', 'asdfghjk', 'zxcvbnm1',
        'iloveyou', 'iloveyou1', 'welcome1', 'welcome123', 'letmein1', 'football1', 'monkey123', 'dragon123', 'sunshine1',
        'nemigam1', 'nemigam123', 'nemigam1234', 'salam123', 'salam1234', 'iran1234', 'iran12345', 'iloveiran1'
    ]);
    const COMMON_WORDS = new Set([
        'password', 'passwd', 'pass', 'admin', 'administrator', 'qwerty', 'asdf', 'abc', 'abcd', 'abcde', 'abcdef', 'test', 'user',
        'welcome', 'letmein', 'iloveyou', 'secret', 'master', 'hello', 'login', 'nemigam', 'messenger',
        'salam', 'khodafez', 'iran', 'tehran', 'shiraz', 'esfahan', 'mashhad', 'ali', 'reza', 'mohammad', 'hasan', 'hossein', 'mehdi',
        'sara', 'mina', 'zahra', 'fateme', 'maryam', 'amir', 'saeed', 'hamid', 'majid', 'omid', 'mahdi',
        'سلام', 'رمز', 'پسورد', 'پسوورد', 'ایران', 'علی', 'رضا', 'محمد', 'حسین', 'مهدی', 'امیر', 'سارا', 'زهرا', 'مریم'
    ]);
    function isSimpleSequence(digits) {
        if (digits.length < 3) return false;
        if (/^(\d)\1+$/.test(digits)) return true;
        let up = true, down = true;
        for (let i = 1; i < digits.length; i++) {
            const d = digits.charCodeAt(i) - digits.charCodeAt(i - 1);
            if (d !== 1) up = false;
            if (d !== -1) down = false;
        }
        return up || down;
    }
    // خروجی: متن خطا (فارسی) یا null اگر رمز قابل قبول است
    function passwordIssue(pw, label) {
        label = label || 'رمز واقعی';
        const p = normalizeSecret(pw);
        const chars = Array.from(p);
        if (chars.length < 8) return label + ' باید حداقل ۸ کاراکتر باشد';
        if (!/\p{L}/u.test(p) || !/[0-9]/.test(p)) return label + ' باید هم حرف و هم عدد داشته باشد';
        const low = p.toLowerCase();
        if (COMMON_PASSWORDS.has(low)) return 'این رمز خیلی رایج است؛ رمز دیگری انتخاب کنید';
        if (new Set(chars).size < 5) return 'رمز خیلی تکراری است؛ کاراکترهای متنوع‌تری بگذارید';
        const m = low.match(/^(\D*?)(\d+)$/);
        if (m && COMMON_WORDS.has(m[1]) && m[2].length <= 6) return 'رمز «کلمه‌ی رایج + عدد» است و راحت حدس زده می‌شود';
        const m2 = low.match(/^(\d+)(\D+)$/);
        if (m2 && COMMON_WORDS.has(m2[2]) && m2[1].length <= 6) return 'رمز «عدد + کلمه‌ی رایج» است و راحت حدس زده می‌شود';
        if (m && m[1].length <= 4 && isSimpleSequence(m[2])) return 'رمز الگوی ساده دارد (مثل ۱۲۳۴)';
        return null;
    }
    // خروجی: {score: 0..4, label, bits, issue}
    function passwordStrength(pw, label) {
        const p = normalizeSecret(pw);
        const chars = Array.from(p);
        if (!chars.length) return { score: 0, label: '—', bits: 0, issue: null };
        let pool = 0;
        if (/[a-z]/.test(p)) pool += 26;
        if (/[A-Z]/.test(p)) pool += 26;
        if (/[0-9]/.test(p)) pool += 10;
        if (/[\u0600-\u06FF]/.test(p)) pool += 32;
        if (/[^A-Za-z0-9\u0600-\u06FF]/.test(p)) pool += 33;
        let bits = chars.length * Math.log2(Math.max(pool, 2));
        const issue = passwordIssue(pw, label);
        if (issue) bits = Math.min(bits, 30);
        if (new Set(chars).size < chars.length / 2) bits *= 0.6;
        let score = bits < 30 ? 0 : bits < 42 ? 1 : bits < 58 ? 2 : bits < 75 ? 3 : 4;
        if (chars.length < 8) score = 0;
        const labels = ['خیلی ضعیف', 'ضعیف', 'متوسط', 'خوب', 'عالی'];
        return { score, label: labels[score], bits: Math.round(bits), issue };
    }

    // ---------- PBKDF2 ----------
    async function pbkdf2Bits(passwordStr, saltBuffer, iterations) {
        const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(passwordStr), { name: 'PBKDF2' }, false, ['deriveBits']);
        const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: saltBuffer, iterations, hash: 'SHA-256' }, baseKey, 256);
        return new Uint8Array(bits);
    }
    // برای پیام‌های v3/v4 قدیمی: همان رفتار قدیمی (فقط NFC) و سپس شکل نرمال‌شده
    function legacyPasswordCandidates(password) {
        const a = String(password).normalize('NFC');
        const b = normalizeSecret(password);
        return (b && b !== a) ? [a, b] : [a];
    }

    // ---------- padding / bucket ----------
    function pickBucket(len) { for (const b of BUCKETS) if (len + 2 <= b) return b; throw new Error('پیام خیلی طولانی است'); }
    function padPlain(textBytes, bucket) {
        const out = new Uint8Array(bucket);
        new DataView(out.buffer).setUint16(0, textBytes.length, false);
        out.set(textBytes, 2);
        return out;
    }
    function unpadPlain(plain) {
        if (plain.length < 2) throw new Error('رمز عبور اشتباه است');
        const n = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getUint16(0, false);
        if (n > plain.length - 2) throw new Error('رمز عبور اشتباه است');
        return plain.slice(2, 2 + n);
    }

    // ---------- v2 (فقط خواندن) ----------
    async function decryptLegacyV2(password, blob, saltHex, ivHex) {
        const salt = hexToBytes(saltHex);
        const ivBytes = hexToBytes(ivHex);
        if (ivBytes.length < 12) throw new Error('بسته رمزنگاری شده خراب است');
        const aesIv = ivBytes.slice(0, 12);
        if (blob.length < 4) throw new Error('بسته رمزنگاری شده خراب است');
        const realLen = new DataView(blob.buffer, blob.byteOffset, 4).getUint32(0, true);
        if (realLen <= 0 || realLen > blob.length - 4) throw new Error('ساختار بسته نامعتبر است');
        const realCipher = blob.slice(4, 4 + realLen);
        const fakeCipher = blob.slice(4 + realLen);
        const key = await aesKey(await pbkdf2Bits(password, salt, 100000), 'decrypt');
        let plain = null;
        for (const c of [realCipher, fakeCipher]) {
            try { plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: aesIv, tagLength: 128 }, key, c)); break; } catch (e) {}
        }
        if (!plain) throw new Error('رمز عبور اشتباه است');
        return new TextDecoder().decode(plain);
    }

    // ---------- v3 (فقط خواندن) ----------
    function buildAadV3(header, salt, slotIndex) { return concatBytes(header, salt, new Uint8Array([slotIndex])); }
    async function openSlotV3(key, header, salt, slotIndex, slotBytes) {
        if (slotBytes.length < NONCE_LEN + TAG_LEN + 2) return null;
        const nonce = slotBytes.slice(0, NONCE_LEN);
        const ct = slotBytes.slice(NONCE_LEN);
        try { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128, additionalData: buildAadV3(header, salt, slotIndex) }, key, ct)); } catch (e) { return null; }
    }
    async function tryDecryptV3(password, blob, saltHex) {
        const header = blob.slice(0, 4);
        const iterUnits = header[2];
        if (iterUnits < 1 || iterUnits > MAX_ITER_UNITS) return null;
        let salt;
        try { salt = hexToBytes(saltHex); } catch (e) { return null; }
        if (salt.length !== SALT_LEN) return null;
        const body = blob.slice(4);
        const slotLen = body.length / 2;
        if (!Number.isInteger(slotLen) || slotLen < NONCE_LEN + TAG_LEN + 2) return null;
        for (const cand of legacyPasswordCandidates(password)) {
            try {
                const key = await aesKey(await pbkdf2Bits(cand, salt, iterUnits * 100000), 'decrypt');
                const slots = [body.slice(0, slotLen), body.slice(slotLen)];
                const results = await Promise.all(slots.map((s, i) => openSlotV3(key, header, salt, i, s)));
                const plain = results[0] || results[1];
                if (plain) return new TextDecoder().decode(unpadPlain(plain));
            } catch (e) { /* candidate بعدی */ }
        }
        return null;
    }

    // ---------- v4 (فقط خواندن) ----------
    function buildAadV4(salt, slotIndex, bucket) {
        const aad = new Uint8Array(SALT_LEN + 1 + 2 + 4);
        aad.set(salt, 0);
        aad[SALT_LEN] = slotIndex;
        new DataView(aad.buffer).setUint16(SALT_LEN + 1, bucket, false);
        aad.set(V4_MARKER, SALT_LEN + 3);
        return aad;
    }
    async function openSlotV4(key, salt, slotIndex, bucket, slotBytes) {
        if (slotBytes.length < NONCE_LEN + TAG_LEN + 2) return null;
        const nonce = slotBytes.slice(0, NONCE_LEN);
        const ct = slotBytes.slice(NONCE_LEN);
        try {
            return new Uint8Array(await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: nonce, tagLength: 128, additionalData: buildAadV4(salt, slotIndex, bucket) }, key, ct));
        } catch (e) { return null; }
    }
    async function tryDecryptV4(password, blob) {
        if (blob.length < SALT_LEN + 2 * (NONCE_LEN + TAG_LEN + 2)) return null;
        const bodyLen = blob.length - SALT_LEN;
        if (bodyLen % 2 !== 0) return null;
        const slotLen = bodyLen / 2;
        const bucket = slotLen - NONCE_LEN - TAG_LEN;
        if (!BUCKETS.includes(bucket)) return null;
        const salt = blob.slice(0, SALT_LEN);
        const body = blob.slice(SALT_LEN);
        for (const cand of legacyPasswordCandidates(password)) {
            try {
                const key = await aesKey(await pbkdf2Bits(cand, salt, ITER_UNITS * 100000), 'decrypt');
                const slots = [body.slice(0, slotLen), body.slice(slotLen)];
                const results = await Promise.all(slots.map((s, i) => openSlotV4(key, salt, i, bucket, s)));
                const plain = results[0] || results[1];
                if (plain) return new TextDecoder().decode(unpadPlain(plain));
            } catch (e) { /* candidate بعدی */ }
        }
        return null;
    }

    // ---------- v5 ----------
    function canonId(x) { return String(x == null ? '' : x).normalize('NFC').trim().toLowerCase(); }
    // زمینه‌ی پیام: «فرستنده → گیرنده» (جهت‌دار). جابه‌جایی پیام بین گفتگوها یا عوض‌کردن فرستنده باعث شکست باز شدن می‌شود.
    async function contextHash(ctx) {
        const s = canonId(ctx && ctx.senderId), r = canonId(ctx && ctx.receiverId);
        if (!s || !r) throw new Error('اطلاعات فرستنده و گیرنده ناقص است');
        return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s + '\u0000' + r)));
    }
    function buildAadV5(salt, slotIndex, bucket, ctxHash) {
        const aad = new Uint8Array(SALT_LEN + 1 + 2 + 4 + 32);
        aad.set(salt, 0);
        aad[SALT_LEN] = slotIndex;
        new DataView(aad.buffer).setUint16(SALT_LEN + 1, bucket, false);
        aad.set(V5_MARKER, SALT_LEN + 3);
        aad.set(ctxHash, SALT_LEN + 7);
        return aad;
    }
    async function sealSlotV5(key, salt, slotIndex, bucket, paddedPlain, ctxHash) {
        const cryptoKey = (key instanceof Uint8Array) ? await aesKey(key, 'encrypt') : key;
        const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
        const ct = new Uint8Array(await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: nonce, tagLength: 128, additionalData: buildAadV5(salt, slotIndex, bucket, ctxHash) },
            cryptoKey, paddedPlain));
        return concatBytes(nonce, ct);
    }
    async function openSlotV5(key, salt, slotIndex, bucket, slotBytes, ctxHash) {
        if (slotBytes.length < NONCE_LEN + TAG_LEN + 2) return null;
        const nonce = slotBytes.slice(0, NONCE_LEN);
        const ct = slotBytes.slice(NONCE_LEN);
        try {
            return new Uint8Array(await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: nonce, tagLength: 128, additionalData: buildAadV5(salt, slotIndex, bucket, ctxHash) }, key, ct));
        } catch (e) { return null; }
    }
    async function tryDecryptV5(password, blob, ctx) {
        if (blob.length < SALT_LEN + 2 * (NONCE_LEN + TAG_LEN + 2)) return null;
        const bodyLen = blob.length - SALT_LEN;
        if (bodyLen % 2 !== 0) return null;
        const slotLen = bodyLen / 2;
        const bucket = slotLen - NONCE_LEN - TAG_LEN;
        if (!BUCKETS.includes(bucket)) return null;
        const ctxHash = await contextHash(ctx);
        const salt = blob.slice(0, SALT_LEN);
        const body = blob.slice(SALT_LEN);
        const pw = normalizeSecret(password);
        if (!pw) return null;
        try {
            const key = await aesKey(await pbkdf2Bits(pw, salt, ITER_UNITS * 100000), 'decrypt');
            const slots = [body.slice(0, slotLen), body.slice(slotLen)];
            const results = await Promise.all(slots.map((s, i) => openSlotV5(key, salt, i, bucket, s, ctxHash)));
            const plain = results[0] || results[1];
            if (!plain) return null;
            return new TextDecoder().decode(unpadPlain(plain));
        } catch (e) { return null; }
    }

    // ---------- API عمومی: رمزنگاری v5 ----------
    // opts: { noFakePassword?: bool, senderId: string, receiverId: string }
    // (گزینه‌های قدیمی randomize و forceNoFake نادیده گرفته می‌شوند؛ دیگر پرتاب سکه‌ای وجود ندارد)
    async function encryptDeniableMessage(realPassword, fakePassword, realMessage, fakeMessage, opts = {}) {
        const noFakePassword = !!opts.noFakePassword;
        if (typeof realPassword !== 'string' || !realPassword) throw new Error('رمز واقعی لازم است');
        const issue = passwordIssue(realPassword);
        if (issue) throw new Error(issue);
        const realN = normalizeSecret(realPassword);

        const realBytes = new TextEncoder().encode(String(realMessage));
        if (!realBytes.length) throw new Error('متن واقعی نباید خالی باشد');
        if (realBytes.length > MAX_PLAIN) throw new Error('پیام خیلی طولانی است');

        const ctxHash = await contextHash({ senderId: opts.senderId, receiverId: opts.receiverId });

        // اگر رمز جعلی داده شده و «بدون رمز جعلی» نزده‌اند، slot جعلی همیشه ساخته می‌شود
        let useFake = false, fakeBytes = null, fakeN = null;
        if (!noFakePassword && typeof fakePassword === 'string' && fakePassword) {
            fakeN = normalizeSecret(fakePassword);
            if (!fakeN) throw new Error('رمز جعلی نامعتبر است');
            if (fakeN === realN) throw new Error('رمز واقعی و رمز جعلی نباید یکسان باشند');
            fakeBytes = new TextEncoder().encode(String(fakeMessage));
            if (!fakeBytes.length) throw new Error('متن جعلی نباید خالی باشد');
            if (fakeBytes.length > MAX_PLAIN) throw new Error('پیام جعلی خیلی طولانی است');
            useFake = true;
        }

        const bucket = pickBucket(Math.max(realBytes.length, fakeBytes ? fakeBytes.length : realBytes.length));
        const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
        const iter = ITER_UNITS * 100000;
        const realPadded = padPlain(realBytes, bucket);
        const realKey = await pbkdf2Bits(realN, salt, iter);

        let fakeKey, fakePadded;
        if (useFake) {
            fakeKey = await pbkdf2Bits(fakeN, salt, iter);
            fakePadded = padPlain(fakeBytes, bucket);
        } else {
            // slot نویز: کلید تصادفی که دور ریخته می‌شود + متن تصادفی هم‌اندازه
            fakeKey = await crypto.subtle.importKey('raw', crypto.getRandomValues(new Uint8Array(32)), { name: 'AES-GCM' }, false, ['encrypt']);
            fakePadded = padPlain(crypto.getRandomValues(new Uint8Array(bucket - 2)), bucket);
        }

        const realFirst = (crypto.getRandomValues(new Uint8Array(1))[0] & 1) === 1;
        const [slot0, slot1] = await Promise.all(realFirst
            ? [sealSlotV5(realKey, salt, 0, bucket, realPadded, ctxHash), sealSlotV5(fakeKey, salt, 1, bucket, fakePadded, ctxHash)]
            : [sealSlotV5(fakeKey, salt, 0, bucket, fakePadded, ctxHash), sealSlotV5(realKey, salt, 1, bucket, realPadded, ctxHash)]
        );
        return { blob: bytesToBase64(concatBytes(salt, slot0, slot1)), salt: '', nonce: '', version: 'v5' };
    }

    // ---------- API عمومی: رمزگشایی (v5 → v4 → v3 → v2) ----------
    // ctx = { senderId, receiverId } برای v5 الزامی است
    async function decryptDeniableMessage(password, encryptedBlobBase64, saltHex, ivHex, typeHint, ctx) {
        let blob;
        try { blob = base64ToBytes(encryptedBlobBase64); } catch (e) { throw new Error('بسته رمزنگاری شده خراب است'); }
        const WRONG = 'رمز عبور اشتباه است';
        if (typeHint === 'v5') { const r = await tryDecryptV5(password, blob, ctx); if (r !== null) return r; throw new Error(WRONG); }
        if (typeHint === 'v4') { const r = await tryDecryptV4(password, blob); if (r !== null) return r; throw new Error(WRONG); }
        if (typeHint === 'v3') { const r = await tryDecryptV3(password, blob, saltHex); if (r !== null) return r; throw new Error(WRONG); }
        if (typeHint === 'v2') return decryptLegacyV2(password, blob, saltHex, ivHex);
        // بدون راهنما
        const isV3 = blob.length > 4 && blob[0] === MAGIC0 && blob[1] === MAGIC1 && blob[3] === VERSION_V3;
        if (isV3) { const r = await tryDecryptV3(password, blob, saltHex); if (r !== null) return r; throw new Error(WRONG); }
        if (ctx) { const r5 = await tryDecryptV5(password, blob, ctx); if (r5 !== null) return r5; }
        const r4 = await tryDecryptV4(password, blob);
        if (r4 !== null) return r4;
        try { return await decryptLegacyV2(password, blob, saltHex, ivHex); } catch (e) { throw new Error(WRONG); }
    }

    root.encryptDeniableMessage = encryptDeniableMessage;
    root.decryptDeniableMessage = decryptDeniableMessage;
    root.deniablePasswordIssue = passwordIssue;
    root.deniablePasswordStrength = passwordStrength;
    root.normalizeDeniableSecret = normalizeSecret;
})();
