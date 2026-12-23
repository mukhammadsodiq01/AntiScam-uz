from typing import Literal

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=3, max_length=4000)


class TechnicalSignal(BaseModel):
    url: str
    final_url: str
    domain_age_days: int | None = None
    is_flagged: bool = False
    has_apk_download: bool = False


class MatchedPattern(BaseModel):
    pattern_id: int
    title: str
    category: str
    similarity: float = Field(ge=0.0, le=1.0)


class ScamAnalysisResult(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["xavfsiz", "shubhali", "firibgarlik"]
    scam_type: Literal[
        "soxta_yordam_puli",
        "bank_phishing",
        "zararli_apk",
        "soxta_ish_taklifi",
        "kripto_piramida",
        "boshqa",
        "aniqlanmadi",
    ]
    red_flags: list[str] = Field(default_factory=list, max_length=5)
    advice: str = Field(min_length=10, max_length=400)
