import re
import unicodedata

_HIDDEN_CHARS_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")

_TRAILING_PUNCTUATION = ".,;:!?)'\"]"

_TLDS = (
    "uz|com|ru|net|org|xyz|top|info|click|site|online|shop|"
    "link|live|cc|su|tk|me|io|app"
)

_URL_RE = re.compile(
    rf"(?:"
    rf"https?://[^\s]+"
    rf"|(?<![A-Za-z0-9_@.-])www\.[^\s]+"
    rf"|(?<![A-Za-z0-9_@.-])t\.me(?:/[^\s]+)?"
    rf"|(?<![A-Za-z0-9_@.-])(?:[A-Za-z0-9-]+\.)+(?:{_TLDS})(?::\d{{1,5}})?(?:[/?#][^\s]*)?"
    rf")",
    re.IGNORECASE,
)

_CARD_RE = re.compile(r"(?<!\d)(\d{4})(?:[ -]*\d{4}){2}[ -]*(\d{4})(?!\d)")

_PHONE_RE = re.compile(
    r"(?<!\d)\+?998(?:[ -]*(?:\(\d{2}\)|\d{2})[ -]*)\d{3}[ -]*\d{2}[ -]*(\d{2})(?!\d)"
)

_OTP_RE = re.compile(
    r"(\b(?:kod|code|parol|otp|sms|tasdiqlash|код|пароль)(?:i|ni|ingiz|im|a|ya)?[\s:=\-–—\"'(\[]*)(\d{4,8})(?!\d)(?! \*{4} \*{4} \d{4})",
    re.IGNORECASE,
)

_APK_RE = re.compile(r"\.apk\b", re.IGNORECASE)


def normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    cleaned = _HIDDEN_CHARS_RE.sub("", normalized)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()

    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(_TRAILING_PUNCTUATION)
        lowered = url.lower()

        if lowered.startswith(("http://", "https://")):
            if not url.split("://", 1)[1]:
                continue
        elif lowered.startswith("www."):
            if "." not in url[4:]:
                continue
            url = f"https://{url}"
        else:
            if not url or "." not in url:
                continue
            url = f"https://{url}"

        if url not in seen:
            seen.add(url)
            urls.append(url)

    return urls


def _mask_segment(segment: str) -> str:
    masked = _CARD_RE.sub(r"\1 **** **** \2", segment)
    masked = _PHONE_RE.sub(r"+998 ** *** ** \1", masked)
    return _OTP_RE.sub(lambda m: f"{m.group(1)}{'*' * len(m.group(2))}", masked)


def mask_sensitive_data(text: str) -> str:
    parts: list[str] = []
    last_end = 0

    for match in _URL_RE.finditer(text):
        if match.start() > last_end:
            parts.append(_mask_segment(text[last_end:match.start()]))
        parts.append(match.group(0))
        last_end = match.end()

    if last_end < len(text):
        parts.append(_mask_segment(text[last_end:]))

    return "".join(parts)


def has_apk_mention(text: str) -> bool:
    return bool(_APK_RE.search(text))
