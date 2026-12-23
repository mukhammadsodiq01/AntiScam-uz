import asyncio
from datetime import datetime, timezone
import io
import json
import logging

from aiogram import Bot, Dispatcher, F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from app.config import settings
from app.core.rate_limiter import RateLimiter
from app.core.text_normalizer import mask_sensitive_data, normalize_text
from app.db.database import get_connection, init_db, update_analysis_feedback
from app.schemas.analysis import ScamAnalysisResult
from app.services.analyzer import analyze_image, analyze_message

logger = logging.getLogger(__name__)

router = Router()
rate_limiter = RateLimiter(max_requests=10, window_seconds=60)

_WELCOME_TEXT = (
    "Assalomu alaykum! Bu AntiScam UZ boti.\n\n"
    "Shubhali SMS, Telegram xabari, havola yoki skrinshot/rasmni menga yuboring — "
    "men uni firibgarlik belgilariga tekshirib, xavf darajasi va "
    "amaliy tavsiyalarni taqdim etaman."
)

_VERDICT_LABELS = {
    "xavfsiz": "Xavfsiz",
    "shubhali": "Shubhali",
    "firibgarlik": "Firibgarlik",
}

_SCAM_TYPE_LABELS = {
    "soxta_yordam_puli": "Soxta yordam puli",
    "bank_phishing": "Bank phishing",
    "zararli_apk": "Zararli APK",
    "soxta_ish_taklifi": "Soxta ish taklifi",
    "kripto_piramida": "Kripto piramida",
    "boshqa": "Boshqa",
    "aniqlanmadi": "Aniqlanmadi",
}

_TELEGRAM_MESSAGE_LIMIT = 4096
_MAX_IMAGE_BYTES = 5 * 1024 * 1024


def _save_analysis_log(
    masked_text: str,
    result: ScamAnalysisResult,
    source_type: str = "text",
) -> int:
    conn = get_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO analysis_logs (
                source_type,
                masked_text,
                risk_score,
                risk_level,
                scam_type,
                result_json,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_type,
                masked_text,
                result.risk_score,
                result.verdict,
                result.scam_type,
                json.dumps(result.model_dump(), ensure_ascii=False),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
        if cursor.lastrowid is None:
            raise RuntimeError("analysis_logs yozuvi uchun ID olinmadi")
        return int(cursor.lastrowid)
    finally:
        conn.close()


def build_feedback_keyboard(log_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="To'g'ri",
                    callback_data=f"fb:{log_id}:correct",
                ),
                InlineKeyboardButton(
                    text="Xato",
                    callback_data=f"fb:{log_id}:wrong",
                ),
            ]
        ]
    )


def _format_analysis_result(result: ScamAnalysisResult) -> str:
    verdict_label = _VERDICT_LABELS.get(result.verdict, result.verdict)
    scam_type_label = _SCAM_TYPE_LABELS.get(result.scam_type, result.scam_type)

    lines = [
        "AntiScam UZ tahlil natijasi",
        "",
        f"Xavf darajasi: {result.risk_score}/100",
        f"Xulosa: {verdict_label}",
        f"Firibgarlik turi: {scam_type_label}",
        "",
    ]

    if result.red_flags:
        lines.append("Asosiy xavf belgilari:")
        for flag in result.red_flags:
            lines.append(f"- {flag}")
    else:
        lines.append("Asosiy xavf belgilari: Aniqlanmadi")

    lines.append("")
    lines.append(f"Tavsiya: {result.advice}")

    formatted = "\n".join(lines)
    if len(formatted) > _TELEGRAM_MESSAGE_LIMIT:
        return f"{formatted[:_TELEGRAM_MESSAGE_LIMIT - 3]}..."
    return formatted


async def _replace_status_message(
    status_message: Message,
    original_message: Message,
    text: str,
    reply_markup: InlineKeyboardMarkup | None = None,
) -> None:
    try:
        await status_message.edit_text(
            text,
            parse_mode=None,
            reply_markup=reply_markup,
        )
    except Exception:
        await original_message.answer(
            text,
            parse_mode=None,
            reply_markup=reply_markup,
        )


def _detect_image_mime_type(file_path: str) -> str:
    lowered = file_path.lower()
    if lowered.endswith(".png"):
        return "image/png"
    if lowered.endswith(".webp"):
        return "image/webp"
    return "image/jpeg"


@router.message(Command("start", "help"))
async def cmd_start_or_help(message: Message) -> None:
    await message.answer(_WELCOME_TEXT, parse_mode=None)


@router.message(F.text, ~F.text.startswith("/"))
async def handle_text_message(message: Message) -> None:
    cleaned_text = (message.text or "").strip()
    if not cleaned_text:
        await message.answer(
            "Iltimos, tekshirish uchun bo'sh bo'lmagan xabar matni yoki havola yuboring.",
            parse_mode=None,
        )
        return

    user_key = f"tg:{message.from_user.id}" if message.from_user else "tg:unknown"
    allowed, retry_after = rate_limiter.check(user_key)
    if not allowed:
        await message.answer(
            f"Juda ko'p so'rov yuborildi. {retry_after} soniyadan keyin qayta urinib ko'ring.",
            parse_mode=None,
        )
        return

    status_message = await message.answer("Tekshirilmoqda...", parse_mode=None)

    try:
        result = await analyze_message(cleaned_text)
    except ValueError as exc:
        logger.warning("Tahlil konfiguratsiya xatosi: %s", exc.__class__.__name__)
        await _replace_status_message(
            status_message,
            message,
            "Tahlil xizmati sozlamalarida xatolik bor. Keyinroq qayta urinib ko'ring.",
        )
        return
    except Exception as exc:
        logger.warning("Tashqi tahlil xizmati xatosi: %s", exc.__class__.__name__)
        await _replace_status_message(
            status_message,
            message,
            "Xabarni tekshirishda xatolik yuz berdi. Birozdan keyin qayta urinib ko'ring.",
        )
        return

    masked_text = mask_sensitive_data(normalize_text(cleaned_text))
    log_id: int | None = None
    try:
        log_id = await asyncio.to_thread(
            _save_analysis_log, masked_text, result, "text"
        )
    except Exception as exc:
        logger.warning("Tahlil logini saqlashda xato: %s", exc.__class__.__name__)

    reply_markup = build_feedback_keyboard(log_id) if log_id is not None else None
    reply_text = _format_analysis_result(result)
    await _replace_status_message(
        status_message,
        message,
        reply_text,
        reply_markup=reply_markup,
    )


@router.message(F.photo)
async def handle_photo_message(message: Message, bot: Bot) -> None:
    user_key = f"tg:{message.from_user.id}" if message.from_user else "tg:unknown"
    allowed, retry_after = rate_limiter.check(user_key)
    if not allowed:
        await message.answer(
            f"Juda ko'p so'rov yuborildi. {retry_after} soniyadan keyin qayta urinib ko'ring.",
            parse_mode=None,
        )
        return

    photo = message.photo[-1]
    if photo.file_size is not None and photo.file_size > _MAX_IMAGE_BYTES:
        await message.answer(
            "Rasm hajmi 5 MB dan oshmasligi kerak.",
            parse_mode=None,
        )
        return

    status_message = await message.answer("Skrinshot tekshirilmoqda...", parse_mode=None)

    try:
        tg_file = await bot.get_file(photo.file_id)
        if not tg_file.file_path:
            await _replace_status_message(
                status_message,
                message,
                "Rasmni yuklab olib bo'lmadi. Iltimos, qayta yuboring.",
            )
            return
        with io.BytesIO() as buffer:
            await bot.download_file(tg_file.file_path, destination=buffer)
            image_bytes = buffer.getvalue()
    except Exception as exc:
        logger.warning("Rasm yuklab olishda xato: %s", exc.__class__.__name__)
        await _replace_status_message(
            status_message,
            message,
            "Rasmni yuklab olishda xatolik yuz berdi. Birozdan keyin qayta urinib ko'ring.",
        )
        return

    if not image_bytes:
        await _replace_status_message(
            status_message,
            message,
            "Yuklangan rasm fayli bo'sh bo'lib chiqdi. Iltimos, boshqa rasm yuboring.",
        )
        return
    if len(image_bytes) > _MAX_IMAGE_BYTES:
        await _replace_status_message(
            status_message,
            message,
            "Rasm hajmi 5 MB dan oshmasligi kerak.",
        )
        return

    mime_type = _detect_image_mime_type(tg_file.file_path)
    caption = (message.caption or "").strip()

    try:
        result = await analyze_image(
            image_bytes=image_bytes,
            mime_type=mime_type,
            caption=caption,
        )
    except ValueError as exc:
        logger.warning("Tahlil konfiguratsiya xatosi: %s", exc.__class__.__name__)
        await _replace_status_message(
            status_message,
            message,
            "Tahlil xizmati sozlamalarida xatolik bor. Keyinroq qayta urinib ko'ring.",
        )
        return
    except Exception as exc:
        logger.warning("Tashqi tahlil xizmati xatosi: %s", exc.__class__.__name__)
        await _replace_status_message(
            status_message,
            message,
            "Skrinshotni tekshirishda xatolik yuz berdi. Birozdan keyin qayta urinib ko'ring.",
        )
        return

    normalized_caption = normalize_text(caption) if caption else ""
    masked_text = (
        mask_sensitive_data(normalized_caption) if normalized_caption else "[image]"
    )
    log_id: int | None = None
    try:
        log_id = await asyncio.to_thread(
            _save_analysis_log, masked_text, result, "image"
        )
    except Exception as exc:
        logger.warning("Tahlil logini saqlashda xato: %s", exc.__class__.__name__)

    reply_markup = build_feedback_keyboard(log_id) if log_id is not None else None
    reply_text = _format_analysis_result(result)
    await _replace_status_message(
        status_message,
        message,
        reply_text,
        reply_markup=reply_markup,
    )


@router.callback_query(F.data.startswith("fb:"))
async def handle_feedback_callback(callback: CallbackQuery) -> None:
    parts = (callback.data or "").split(":")
    if (
        len(parts) != 3
        or not (parts[1].isascii() and parts[1].isdigit())
        or parts[2] not in ("correct", "wrong")
    ):
        await callback.answer("Noto'g'ri so'rov.", show_alert=True)
        return

    log_id = int(parts[1])
    feedback = parts[2]

    try:
        updated = await asyncio.to_thread(update_analysis_feedback, log_id, feedback)
    except Exception as exc:
        logger.warning("Bahoni saqlashda xato: %s", exc.__class__.__name__)
        await callback.answer("Bahoni saqlashda xatolik yuz berdi.", show_alert=True)
        return

    if not updated:
        await callback.answer("Bu tahlil yozuvi topilmadi.", show_alert=True)
        return

    label = "To'g'ri" if feedback == "correct" else "Xato"
    await callback.answer(f"Rahmat! Baho saqlandi: {label}")
    if callback.message is not None:
        try:
            await callback.message.edit_reply_markup(reply_markup=None)
        except TelegramBadRequest:
            pass


async def main() -> None:
    token = settings.telegram_bot_token.strip()
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN sozlanmagan")

    init_db()

    bot = Bot(token=token)
    dp = Dispatcher()
    dp.include_router(router)
    try:
        await dp.start_polling(bot)
    finally:
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
