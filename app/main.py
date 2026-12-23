import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import logging

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile

from app.config import settings
from app.core.rate_limiter import RateLimiter
from app.core.text_normalizer import mask_sensitive_data, normalize_text
from app.db.database import get_connection, init_db
from app.schemas.analysis import AnalyzeRequest, ScamAnalysisResult
from app.services.analyzer import analyze_image, analyze_message

logger = logging.getLogger(__name__)

_MAX_IMAGE_BYTES = 5 * 1024 * 1024
_ALLOWED_IMAGE_MIME_TYPES = frozenset({"image/jpeg", "image/png", "image/webp"})
rate_limiter = RateLimiter(max_requests=10, window_seconds=60)


def enforce_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = rate_limiter.check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Juda ko'p so'rov yuborildi. {retry_after} soniyadan keyin qayta urinib ko'ring.",
            headers={"Retry-After": str(retry_after)},
        )


def _save_analysis_log(
    masked_text: str,
    result: ScamAnalysisResult,
    source_type: str = "text",
) -> None:
    conn = get_connection()
    try:
        conn.execute(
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
    finally:
        conn.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)


@app.get("/health")
def health():
    return {"status": "ok", "app": settings.app_name}


@app.post(
    "/api/v1/analyze",
    response_model=ScamAnalysisResult,
    dependencies=[Depends(enforce_rate_limit)],
)
async def analyze(request: AnalyzeRequest) -> ScamAnalysisResult:
    cleaned_text = request.text.strip()
    if not cleaned_text:
        raise HTTPException(
            status_code=422,
            detail="Xabar matni bo'sh bo'lishi mumkin emas.",
        )

    try:
        result = await analyze_message(cleaned_text)
    except ValueError as exc:
        logger.warning("Tahlil konfiguratsiya xatosi: %s", exc.__class__.__name__)
        raise HTTPException(
            status_code=500,
            detail="Tahlil xizmati sozlamalari to'liq emas yoki noto'g'ri.",
        ) from None
    except Exception as exc:
        logger.warning("Tashqi tahlil xizmati xatosi: %s", exc.__class__.__name__)
        raise HTTPException(
            status_code=502,
            detail="Tahlil xizmatiga ulanishda xatolik yuz berdi.",
        ) from None

    masked_text = mask_sensitive_data(normalize_text(cleaned_text))
    await asyncio.to_thread(_save_analysis_log, masked_text, result)
    return result


@app.post(
    "/api/v1/analyze-image",
    response_model=ScamAnalysisResult,
    dependencies=[Depends(enforce_rate_limit)],
)
async def analyze_image_endpoint(
    file: UploadFile = File(...),
    caption: str = Form(default=""),
) -> ScamAnalysisResult:
    try:
        mime_type = (file.content_type or "").split(";", 1)[0].strip().lower()
        if mime_type not in _ALLOWED_IMAGE_MIME_TYPES:
            raise HTTPException(
                status_code=400,
                detail="Faqat image/jpeg, image/png va image/webp formatidagi rasmlar qabul qilinadi.",
            )

        image_bytes = await file.read(_MAX_IMAGE_BYTES + 1)
    finally:
        await file.close()

    if not image_bytes:
        raise HTTPException(
            status_code=400,
            detail="Yuklangan rasm fayli bo'sh bo'lishi mumkin emas.",
        )
    if len(image_bytes) > _MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Rasm hajmi 5 MB dan oshmasligi kerak.",
        )

    cleaned_caption = caption.strip()

    try:
        result = await analyze_image(
            image_bytes=image_bytes,
            mime_type=mime_type,
            caption=cleaned_caption,
        )
    except ValueError as exc:
        logger.warning("Tahlil konfiguratsiya xatosi: %s", exc.__class__.__name__)
        raise HTTPException(
            status_code=500,
            detail="Tahlil xizmati sozlamalari to'liq emas yoki noto'g'ri.",
        ) from None
    except Exception as exc:
        logger.warning("Tashqi tahlil xizmati xatosi: %s", exc.__class__.__name__)
        raise HTTPException(
            status_code=502,
            detail="Tahlil xizmatiga ulanishda xatolik yuz berdi.",
        ) from None

    normalized_caption = normalize_text(cleaned_caption) if cleaned_caption else ""
    masked_text = (
        mask_sensitive_data(normalized_caption) if normalized_caption else "[image]"
    )
    await asyncio.to_thread(_save_analysis_log, masked_text, result, "image")
    return result
