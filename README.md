# Nemigam deniable-encryption module

This repository contains the client-side encryption code of [Nemigam](https://nemigam.com) (a Persian messenger): `conv_crypto.js` (**layer 2**, shared chat password) and `crypto_utils.js` (**layer 3**, deniable per-message encryption). It is published so that anyone can read it and check what it does.

## What it does

- Encrypts a message with **two slots**: a real one and a decoy one. If only one password is set, the second slot is filled with random data, so the ciphertext does not reveal whether a decoy password existed.
- Derives keys from the password with **PBKDF2-SHA256 (600,000 iterations)** using the browser’s Web Crypto API, and encrypts with **AES-GCM**.
- Pads messages into fixed size buckets (256 B … 16 KB) to hide the real message length.
- Binds each message to its sender and recipient with authenticated additional data (AAD), and normalizes Persian passwords (ی/ک, digits, half-space).
- Can still read older formats (v2–v4); new messages use v5.

## Nemigam’s encryption layers (overview)

Nemigam protects messages with three independent layers. **Layers 2 and 3 are in this repository; layer 1 is server-side and is not.**

| Layer | What it is | Who holds the key |
|---|---|---|
| 1 — Base | Messages are stored encrypted on the server (AES-256-CBC). | The server |
| 2 — Shared chat password (`conv_crypto.js`) | The two people in a chat agree on one shared password. The key is derived from it on their devices (PBKDF2-SHA256, 600,000 iterations; Argon2id optionally) and never sent to the server. AES-256-GCM, bound to sender and recipient. | Only the two users |
| 3 — Deniable message (`crypto_utils.js`) | For each message you can set its own password: a **real password** (opens the real text) and a **decoy password** (opens a different, harmless text). | Only the users |

In layer 3, the sender writes a real text and a decoy text. Entering the real password shows the real text; entering the decoy password shows the decoy text. Layers 2 and 3 are chosen per chat or per message, depending on how sensitive the message is.

## What it does NOT cover

- Layer 1 (server-side encryption) is not in this repository.
- `conv_crypto.js` is extracted from a larger script and expects a few globals from the app (see its header); it is published for review, not as a ready-to-use library.
- To check a typed chat password, the server stores a salt and a *commitment* derived from the key. Anyone holding that server data could try to guess **weak** passwords offline (each guess costs 600,000 PBKDF2 iterations). Use long, unique chat passwords.
- Older message formats (100,000-iteration PBKDF2, v1) are still readable for backward compatibility.
- Deniability applies to the **message content** only. The existence of a message, its time and its participants are not hidden.
- It does not protect against a compromised device, a screenshot, or someone who already knows your password.
- **It has not been independently audited.** Do not rely on it for high-risk situations without your own review.

## Usage

The module attaches its functions to `window` (see the end of the file). It needs a browser with Web Crypto (HTTPS).

## Reporting problems

Please open an issue, or write to the contact in `SECURITY.md`.

## License

MIT — see `LICENSE`.

---

## فارسی

این مخزن فقط شامل فایل `crypto_utils.js` است؛ ماژول سمت کاربر در پیام‌رسان [نمیگم](https://nemigam.com) برای **رمزنگاری قابل انکار** (لایه‌ی ۳). برای اینکه هر کسی بتواند بخواند و بررسی کند منتشر شده است.

- هر پیام همیشه **دو بخش** دارد: واقعی و جعلی. اگر فقط یک رمز تعیین شود، بخش دوم با داده‌ی تصادفی پر می‌شود.
- کلید با **PBKDF2-SHA256 (۶۰۰٬۰۰۰ تکرار)** ساخته و پیام با **AES-GCM** رمز می‌شود.
- طول پیام با اندازه‌های ثابت پنهان می‌شود و هر پیام به فرستنده و گیرنده‌اش بسته است.
- نمیگم سه لایه‌ی مستقل دارد: **لایه‌ی ۱** رمز پایه‌ی سرور (کلید پیش سرور)، **لایه‌ی ۲** یک رمز مشترک بین دو نفر گفتگو (کلید فقط دست کاربران)، و **لایه‌ی ۳** رمز اختصاصی هر پیام: یک رمز واقعی با متن واقعی و یک رمز جعلی با متن جعلی.
- در این مخزن **کد لایه‌ی ۲** (`conv_crypto.js`) و **کد لایه‌ی ۳** (`crypto_utils.js`) هست. لایه‌ی ۱ سمت سرور است و در مخزن نیست.
- برای کنترل رمز گفتگو، سرور یک salt و یک «تعهد» (commitment) ذخیره می‌کند. کسی که به داده‌ی سرور دسترسی داشته باشد می‌تواند رمزهای **ضعیف** را آفلاین حدس بزند (هر حدس ۶۰۰٬۰۰۰ تکرار PBKDF2 هزینه دارد)؛ پس رمز گفتگوی بلند و یکتا بگذارید.
- انکارپذیری فقط برای **محتوای پیام** است، نه وجود، زمان یا طرفین پیام.
- **هنوز بررسی امنیتی مستقل انجام نشده است.**
