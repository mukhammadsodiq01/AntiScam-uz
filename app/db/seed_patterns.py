from datetime import datetime, timezone
import json
from pathlib import Path

from app.db.database import DEFAULT_DB_PATH, get_connection, init_db

SCAM_PATTERNS: list[dict] = [
    {
        "code": "fake_apk_invitation",
        "title": "Soxta APK fayl (to'y taklifnomasi, rasm yoki video)",
        "category": "zararli_apk",
        "example_text": (
            "Assalomu alaykum! Sizni to'yimizga taklif qilamiz, batafsil manzil va rasm "
            "fayl ichida: Toy_taklifnomasi_2026.apk. Ochib ko'rib qo'ying."
        ),
        "indicators": [
            ".apk kengaytmali noma'lum fayl yuborilgan",
            "Rasm, video yoki taklifnoma niqobi ostida ilova o'rnatishga undash",
            "Telegram orqali tanish yoki notanish raqamdan shoshilinch ochishni so'rash",
            "Ilovani o'rnatgach SMS va bank ilovalariga ruxsat so'rashi",
        ],
        "risk_level": "critical",
    },
    {
        "code": "bank_card_otp_request",
        "title": "Bank karta SMS yoki OTP kodini so'rash",
        "category": "bank_phishing",
        "example_text": (
            "Hurmatli mijoz, kartangizda shubhali urinish aniqlandi va 10 daqiqada "
            "bloklanadi. Bekor qilish uchun telefoningizga kelgan 6 xonali SMS kodni "
            "zudlik bilan yuboring."
        ),
        "indicators": [
            "SMS yoki OTP tasdiqlash kodini so'rash",
            "Karta bloklanishi bilan qo'rqitib shoshilinch harakat talab qilish",
            "Karta raqami yoki amal qilish muddatini yozib yuborishni so'rash",
            "Rasmiy bank ilovasi o'rniga chat orqali tasdiqlashni taklif qilish",
        ],
        "risk_level": "critical",
    },
    {
        "code": "fake_cashback_bonus_phishing",
        "title": "Soxta keshbek, bonus yoki aksiya yutug'i",
        "category": "bank_phishing",
        "example_text": (
            "Tabriklaymiz! Click va Payme hamkorlik aksiyasida 750 000 so'm keshbek "
            "yutdingiz. Pulni kartaga o'tkazish uchun hoziroq havolaga kiring: "
            "http://uz-bonus-cashback.xyz/claim"
        ),
        "indicators": [
            "Mashhur to'lov tizimlari (Click, Payme, Uzum) nomidan kutilmagan yutuq",
            "Shubhali yoki qisqa muddatli notanish domen havolasi",
            "Yutuqni olish uchun karta ma'lumotlari va SMS kod kiritishni talab qilish",
            "Aksiya bugun tugashi haqida sun'iy shoshiltirish",
        ],
        "risk_level": "high",
    },
    {
        "code": "fake_government_subsidy",
        "title": "Soxta davlat yordam puli yoki subsidiya",
        "category": "soxta_yordam_puli",
        "example_text": (
            "Diqqat! Har bir oilaga davlat tomonidan 1 500 000 so'm bir martalik "
            "moddiy yordam ajratildi. Ro'yxatdan o'tish va kartaga tushirish uchun "
            "quyidagi botga kiring: http://yordam-subsidiya2026.top"
        ),
        "indicators": [
            "Davlat tomonidan hamma uchun kafolatlangan katta yordam puli va'dasi",
            "gov.uz yoki my.gov.uz bo'lmagan norasmiy sayt havolasi",
            "Yordam olish uchun karta raqami va SMS kod so'ralishi",
            "Xabarni tanishlarga va guruhlarga tarqatishni so'rash",
        ],
        "risk_level": "high",
    },
    {
        "code": "telegram_vote_takeover",
        "title": "Telegram orqali ovoz berish bahonasida akkauntni egallash",
        "category": "boshqa",
        "example_text": (
            "Salom, iltimos jiyanimning rasmi uchun tanlovda ovoz berib yuboring, "
            "atigi 5 soniya vaqt ketadi: http://telegram-ovoz-ber.site/vote"
        ),
        "indicators": [
            "Yaqin tanish yoki qarindosh nomidan shoshilinch ovoz berish iltimosi",
            "Ovoz berish uchun telefon raqam va Telegram tasdiqlash kodini kiritish",
            "Norasmiy Telegram kirish sahifasiga o'xshash fishing havola",
            "Yuboruvchi akkaunti allaqachon buzilgan bo'lishi ehtimoli",
        ],
        "risk_level": "high",
    },
    {
        "code": "fake_security_official_call",
        "title": "Soxta bank xavfsizlik xizmati, Markaziy bank yoki IIB xabari",
        "category": "bank_phishing",
        "example_text": (
            "Bu Markaziy bank xavfsizlik bo'limidan. Nomingizga firibgarlar kredit "
            "rasmiylashtirmoqda. Mablag'ingizni himoya qilish uchun uni zudlik bilan "
            "xavfsiz hisobraqamga o'tkazing va hech kimga aytmang."
        ),
        "indicators": [
            "Bank xavfsizlik xizmati, Markaziy bank yoki IIB xodimi sifatida o'zini tanishtirish",
            "Pulni xavfsiz hisobga o'tkazishni yoki naqd pul yechishni talab qilish",
            "Suhbatni sir saqlash va qarindoshlarga aytmaslikka bosim o'tkazish",
            "Soxta guvohnoma rasmi yoki videoqo'ng'iroq orqali qo'rqitish",
        ],
        "risk_level": "critical",
    },
    {
        "code": "free_telegram_premium_stars",
        "title": "Bepul Telegram Premium yoki Stars tarqatish fishingi",
        "category": "boshqa",
        "example_text": (
            "Sizga 1 yillik bepul Telegram Premium va 500 ta Stars sovg'a qilindi! "
            "Faollashtirish uchun havolani oching va akkauntingizga kiring: "
            "http://tg-stars-gift.xyz"
        ),
        "indicators": [
            "Bepul Telegram Premium yoki Stars sovg'a qilingani haqidagi va'da",
            "Rasmiy fragment.com yoki telegram.org bo'lmagan havola",
            "Sovg'ani olish uchun Telegram paroli yoki SMS kod so'ralishi",
            "Sovg'a faqat qisqa vaqt amal qilishi bilan shoshiltirish",
        ],
        "risk_level": "high",
    },
    {
        "code": "crypto_pyramid_high_profit",
        "title": "Kuniga yuqori foiz va'da qiluvchi moliyaviy piramida va soxta treyding",
        "category": "kripto_piramida",
        "example_text": (
            "Bugun 500 000 so'm sarmoya kiriting, AI treyding botimiz kuniga 20 foiz "
            "kafolatlangan foyda beradi. Do'stingizni taklif qilsangiz qo'shimcha "
            "bonus olasiz!"
        ),
        "indicators": [
            "Qisqa muddatda kafolatlangan juda yuqori kunlik daromad va'dasi",
            "Yangi ishtirokchilarni jalb qilganlik uchun referal bonuslar",
            "Pulni shaxsiy kartaga yoki noma'lum kripto hamyonga o'tkazishni so'rash",
            "Litsenziya, yuridik manzil va rasmiy shartnomaning mavjud emasligi",
        ],
        "risk_level": "high",
    },
    {
        "code": "fake_online_job_prepayment",
        "title": "Oson onlayn ish uchun oldindan to'lov talab qilish",
        "category": "soxta_ish_taklifi",
        "example_text": (
            "Kuniga 2 soat mahsulotlarga layk bosib 400 000 so'm ishlang. Ishni "
            "boshlash va shaxsiy kabinetni faollashtirish uchun avval 150 000 so'm "
            "kafolat to'lovi o'tkazing."
        ),
        "indicators": [
            "Oddiy vazifalar (layk, sharh, klik) uchun haddan tashqari katta maosh",
            "Ish boshlashdan oldin depozit, kafolat yoki ro'yxatdan o'tish to'lovi talabi",
            "Bosqichma-bosqich ko'proq pul kiritish orqali daromadni yechib olish sharti",
            "Rasmiy mehnat shartnomasi va kompaniya rekvizitlarining yo'qligi",
        ],
        "risk_level": "high",
    },
    {
        "code": "fake_delivery_olx_safe_pay",
        "title": "Soxta yetkazib berish yoki OLX xavfsiz to'lov havolasi",
        "category": "bank_phishing",
        "example_text": (
            "Mahsulotingizni OLX yetkazib berish orqali to'lab qo'ydim. Pulni "
            "qabul qilish uchun quyidagi havolaga kirib karta raqamingiz va SMS "
            "kodni tasdiqlang: http://olx-safe-delivery.click/pay"
        ),
        "indicators": [
            "Xaridor WhatsApp yoki Telegram orqali tashqi havola yuborishi",
            "Pulni qabul qilish uchun karta raqami, CVV yoki SMS kod so'rash",
            "Rasmiy OLX yoki kuryer xizmati domeniga o'xshash soxta manzil",
            "Ilova ichidagi chatdan tashqariga chiqib tezda tasdiqlashga undash",
        ],
        "risk_level": "high",
    },
    {
        "code": "fake_fine_mib_debt_link",
        "title": "Soxta jarima yoki MIB qarzi havolasi",
        "category": "boshqa",
        "example_text": (
            "Hurmatli fuqaro, nomingizda 840 000 so'm jarima va MIB qarzdorligi "
            "mavjud. Ertaga cheklov qo'yilmasligi uchun batafsil ma'lumot va "
            "to'lovni ko'ring: http://mib-jarima-check.site"
        ),
        "indicators": [
            "Kutilmagan jarima, qarz yoki cheklov qo'yilishi haqida qo'rqitish",
            "mib.uz yoki my.gov.uz bo'lmagan norasmiy to'lov havolasi",
            "Soxta hujjat ko'rinishidagi havola yoki zararli fayl biriktirilishi",
            "Aniq bayonnoma raqami yoki rasmiy sms xabarnomasiz to'lov talabi",
        ],
        "risk_level": "high",
    },
    {
        "code": "low_interest_loan_prepayment",
        "title": "Past foizli kredit yoki qarz uchun oldindan komissiya so'rash",
        "category": "bank_phishing",
        "example_text": (
            "Kredit tarixisiz, pasportning o'ziga yillik 8 foizli 50 mln so'mgacha "
            "kredit ajratamiz. Mablag' kartaga tushishi uchun avval 350 000 so'm "
            "sug'urta va komissiya to'lovini o'tkazing."
        ),
        "indicators": [
            "Bozor stavkasidan ancha past foiz va kredit tarixisiz kafolatlangan qarz",
            "Kredit ajratilishidan oldin komissiya, sug'urta yoki soliq to'lash talabi",
            "To'lovni jismoniy shaxs kartasiga o'tkazishni so'rash",
            "Bank filialisiz faqat Telegram orqali rasmiylashtirish va'dasi",
        ],
        "risk_level": "high",
    },
]


def seed_scam_patterns(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        before = conn.total_changes
        now_iso = datetime.now(timezone.utc).isoformat()
        for item in SCAM_PATTERNS:
            conn.execute(
                """
                INSERT OR IGNORE INTO scam_patterns (
                    code,
                    title,
                    category,
                    example_text,
                    indicators_json,
                    risk_level,
                    embedding_json,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["code"],
                    item["title"],
                    item["category"],
                    item["example_text"],
                    json.dumps(item["indicators"], ensure_ascii=False),
                    item["risk_level"],
                    None,
                    now_iso,
                ),
            )
        conn.commit()
        return conn.total_changes - before
    finally:
        conn.close()


if __name__ == "__main__":
    inserted = seed_scam_patterns()
    conn = get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) FROM scam_patterns").fetchone()[0]
    finally:
        conn.close()
    print(f"Yangi qo'shilgan shablonlar: {inserted}")
    print(f"Jadvaldagi jami shablonlar: {total}")
