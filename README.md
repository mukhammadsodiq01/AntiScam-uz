# AntiScam UZ

AntiScam UZ — O'zbekistondagi shubhali SMS, Telegram xabarlari, havolalar va skrinshotlarni firibgarlik belgilariga tekshiruvchi AI agent. Loyiha **FastAPI** backend xizmati va **aiogram 3** asosidagi **Telegram bot** dan iborat.

## Asosiy imkoniyatlar

- **Matn va rasm/skrinshot tahlili:** `google-genai` (Gemini) yordamida matn va skrinshotlarni (`image/jpeg`, `image/png`, `image/webp`, 5 MB gacha) tahlil qilib, `ScamAnalysisResult` tuzilmasida `risk_score` (0–100), `verdict` (`xavfsiz`, `shubhali`, `firibgarlik`), `scam_type`, `red_flags` (5 tagacha) va `advice` qaytaradi.
- **URL tekshiruvi va SSRF himoyasi:** havolalarning `http`/`https` sxemasini tekshiradi, DNS orqali yechilgan IP manzillarni (private, loopback, link-local, multicast, reserved, unspecified hamda IPv4-mapped IPv6) bloklaydi; shuningdek qisqartirilgan domenlar, shubhali TLD, IP-host, punycode, `.apk` yuklab olish va `rdap.org` orqali domen yoshini aniqlaydi.
- **Karta va maxfiy ma'lumotlarni maskalash:** matnni normalizatsiya qiladi (NFKC, yashirin belgilar va ortiqcha bo'shliqlarni tozalaydi), URL larni ajratadi, `.apk` eslatmalarini aniqlaydi hamda loglarga yozishdan oldin karta raqamlari, `+998` telefon raqamlari va SMS/OTP kodlarini maskalaydi.
- **SQLite pattern qidiruvi va `analysis_logs`:** `scam_patterns` jadvalida firibgarlik shablonlarini saqlaydi, embedding va cosine similarity orqali o'xshash shablonlarni qidiradi; barcha tahlil natijalarini `analysis_logs` jadvalida saqlaydi.
- **Rate limiting:** FastAPI da mijoz IP manzili, Telegram botda esa foydalanuvchi ID (`tg:<user_id>`) bo'yicha 60 soniya ichida 10 ta so'rov limiti (`RateLimiter`) ishlaydi.
- **Telegram feedback tugmalari:** har bir tahlil natijasi ostida **To'g'ri** va **Xato** inline tugmalari beriladi (`fb:<log_id>:correct`, `fb:<log_id>:wrong`); tanlangan baho `analysis_logs.feedback` ustuniga saqlanadi.

## Texnologiyalar

- **Python 3.13**
- **FastAPI** (va `uvicorn`, `python-multipart`)
- **aiogram 3**
- **google-genai**
- **SQLite**
- **pytest**
- Yordamchi kutubxonalar: `pydantic`, `pydantic-settings`, `httpx`, `python-dotenv`

## Loyiha tuzilishi

```text
Antiscam/
├── app/
│   ├── core/
│   │   ├── rate_limiter.py      # So'rovlar sonini cheklash (RateLimiter)
│   │   └── text_normalizer.py   # Normalizatsiya, URL ajratish, maskalash, .apk aniqlash
│   ├── db/
│   │   ├── database.py          # SQLite ulanish, init_db va feedback yangilash
│   │   └── seed_patterns.py     # Boshlang'ich firibgarlik shablonlari
│   ├── schemas/
│   │   └── analysis.py          # Pydantic ma'lumot modellari
│   ├── services/
│   │   ├── analyzer.py          # Gemini asosida matn va rasm tahlili
│   │   ├── pattern_search.py    # Embedding va cosine similarity qidiruvi
│   │   └── url_inspector.py     # URL tahlili va SSRF himoyasi
│   ├── bot.py                   # aiogram 3 Telegram bot
│   ├── config.py                # .env sozlamalari (Settings)
│   └── main.py                  # FastAPI ilovasi va endpointlar
├── evals/
│   ├── dataset.json             # 12 ta baholash namunasi
│   └── run_evals.py             # Avtomatik baholash skripti
├── tests/
│   └── test_core.py             # Asosiy modullar uchun unit testlar
├── .env.example                 # Muhit o'zgaruvchilari namunasi
├── .gitignore
├── requirements.txt
└── README.md
```

> Eslatma: `.env`, `data/` papkasi, haqiqiy `*.db` fayllar, `.venv/`, `__pycache__/`, `*.pyc` va `.pytest_cache/` `.gitignore` ga kiritilgan va repozitoriyga yuklanmaydi.

## O'rnatish va sozlash (Windows PowerShell)

1. Virtual muhit yaratish va faollashtirish:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

2. Bog'liqliklarni o'rnatish:

```powershell
pip install -r requirements.txt
```

3. `.env` faylini yaratish:

```powershell
Copy-Item .env.example .env
```

4. `.env` ichidagi o'zgaruvchilarni to'ldiring:

| O'zgaruvchi | Standart qiymat | Tavsifi |
| --- | --- | --- |
| `APP_NAME` | `AntiScam UZ` | Ilova nomi (`/health` va FastAPI sarlavhasi). |
| `DEBUG` | `true` | Debug rejimi (`bool`). |
| `GEMINI_API_KEY` | bo'sh | Gemini API kaliti (matn/rasm tahlili va embedding uchun). |
| `GEMINI_MODEL` | bo'sh | Gemini tahlil modeli nomi. |
| `GEMINI_EMBEDDING_MODEL` | bo'sh | O'xshash shablonlar qidiruvi uchun embedding modeli nomi. |
| `TELEGRAM_BOT_TOKEN` | bo'sh | Telegram bot tokeni (botni ishga tushirish uchun talab qilinadi). |

## Ishga tushirish

### FastAPI backend

`app/main.py` da `app` FastAPI obyekti e'lon qilingan:

```powershell
uvicorn app.main:app --reload
```

Mavjud endpointlar:

- `GET /health` — xizmat holati va ilova nomini qaytaradi (`{"status": "ok", "app": ...}`).
- `POST /api/v1/analyze` — matnli xabarni tahlil qiladi. JSON tana: `{"text": "..."}` (`3` dan `4000` belgigacha). Rate limit: `10` so'rov / `60` soniya.
- `POST /api/v1/analyze-image` — skrinshot yoki rasmni tahlil qiladi (`multipart/form-data`). Maydonlar: `file` (`image/jpeg`, `image/png` yoki `image/webp`, 5 MB gacha, majburiy) va `caption` (ixtiyoriy). Rate limit: `10` so'rov / `60` soniya.

Javob formati (`ScamAnalysisResult`):

- `risk_score`: `0`–`100`
- `verdict`: `xavfsiz` | `shubhali` | `firibgarlik`
- `scam_type`: `soxta_yordam_puli` | `bank_phishing` | `zararli_apk` | `soxta_ish_taklifi` | `kripto_piramida` | `boshqa` | `aniqlanmadi`
- `red_flags`: `list[str]` (ko'pi bilan 5 ta band)
- `advice`: `str` (`10`–`400` belgi)

### Telegram bot

`TELEGRAM_BOT_TOKEN` `.env` faylida sozlangandan so'ng:

```powershell
python -m app.bot
```

Bot `/start` va `/help` buyruqlarini, matnli xabarlarni, rasmlarni (5 MB gacha) hamda **To'g'ri** / **Xato** inline feedback tugmalarini qo'llab-quvvatlaydi.

## Sinov va baholash (Test va Evals)

### Unit testlar

```powershell
python -m pytest -v
```

`tests/test_core.py` fayli `text_normalizer`, `rate_limiter` va vaqtinchalik SQLite bazasida (`tmp_path` + `monkeypatch`) `database` funksiyalarini tekshiradi.

Oxirgi natija: **`19 passed in 0.25s`**

### Evals

`evals/dataset.json` dagi 12 ta namuna asosida model sifatini baholash:

```powershell
python -m evals.run_evals
```

Oxirgi natija:

- Jami namunalar: `12` (`10` ta muvaffaqiyatli, `2` tasida `ClientError`)
- Ikkilik (scam/xavfsiz) aniqlik: **`100.0%` (`10/10`)**
- Exact verdict aniqligi: **`90.0%` (`9/10`)**
- Exact `scam_type` aniqligi: **`100.0%` (`10/10`)**
- O'rtacha kechikish: **`66.63s`**

## Xavfsizlik eslatmasi

- `.env` faylini hech qachon GitHub yoki boshqa ommaviy repozitoriyga yuklamang.
- `GEMINI_API_KEY` va `TELEGRAM_BOT_TOKEN` kabi maxfiy kalit va tokenlarni sir saqlang, kod yoki hujjatlarga yozmang.
- Tahlil loglarini `analysis_logs` jadvaliga saqlashdan oldin karta raqamlari, telefon raqamlari va SMS/OTP kodlari `mask_sensitive_data()` funksiyasi bilan maskalanadi; izohsiz (caption'siz) rasmlar `[image]` sifatida qayd etiladi.
- URL tekshiruvi `is_safe_url()` orqali ichki/lokal va maxsus IP manzillarga murojaatni cheklash (SSRF himoyasi) bilan ishlaydi.
