import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import httpx

_SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "cutt.ly",
        "is.gd",
        "clck.ru",
        "vk.cc",
        "rb.gy",
        "shorturl.at",
        "goo.su",
    }
)

_SUSPICIOUS_TLDS = (
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".buzz",
    ".icu",
    ".vip",
    ".sbs",
)

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

_SECOND_LEVEL_TLDS = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "net.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.uz",
        "com.uz",
        "org.uz",
        "gov.uz",
        "net.uz",
        "edu.uz",
        "ac.uz",
        "com.ru",
        "org.ru",
        "net.ru",
        "com.br",
        "co.jp",
        "com.tr",
        "co.in",
        "co.za",
        "com.ua",
        "com.kz",
    }
)

_DEFAULT_HEADERS = {"User-Agent": "AntiScamUZ/1.0"}


@dataclass
class UrlInspectionResult:
    original_url: str
    final_url: str
    domain: str
    redirect_chain: list[str]
    status_code: int | None
    is_blocked_ssrf: bool
    is_shortener: bool
    is_apk_download: bool
    is_ip_host: bool
    is_punycode: bool
    has_suspicious_tld: bool
    domain_age_days: int | None
    error: str | None


def _extract_domain(url: str) -> str:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except ValueError:
        return ""
    if not hostname:
        return ""
    return hostname.lower().rstrip(".")


def _is_ip_address(domain: str) -> bool:
    if not domain:
        return False
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def _is_unsafe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped = ip.ipv4_mapped
        if (
            mapped.is_private
            or mapped.is_loopback
            or mapped.is_link_local
            or mapped.is_multicast
            or mapped.is_reserved
            or mapped.is_unspecified
        ):
            return True
    return False


def _is_shortener_domain(domain: str) -> bool:
    if not domain:
        return False
    return any(
        domain == shortener or domain.endswith(f".{shortener}")
        for shortener in _SHORTENER_DOMAINS
    )


def _has_suspicious_tld(domain: str, is_ip_host: bool) -> bool:
    if not domain or is_ip_host:
        return False
    return domain.endswith(_SUSPICIOUS_TLDS)


def _is_apk_path(url: str) -> bool:
    try:
        path = urlparse(url).path
    except ValueError:
        return False
    return path.lower().endswith(".apk")


def _is_apk_download(
    original_url: str,
    final_url: str,
    content_type: str,
    content_disposition: str,
) -> bool:
    if _is_apk_path(original_url) or _is_apk_path(final_url):
        return True
    if "application/vnd.android.package-archive" in content_type.lower():
        return True
    if ".apk" in content_disposition.lower():
        return True
    return False


def _get_registrable_domain(domain: str) -> str:
    parts = [part for part in domain.split(".") if part]
    if len(parts) <= 2:
        return ".".join(parts)
    two_part_suffix = ".".join(parts[-2:])
    if two_part_suffix in _SECOND_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return two_part_suffix


async def is_safe_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False

    if parsed.scheme.lower() not in {"http", "https"}:
        return False

    if parsed.username is not None or parsed.password is not None:
        return False

    hostname = parsed.hostname
    if not hostname:
        return False

    clean_host = hostname.strip().rstrip(".")
    if not clean_host:
        return False

    try:
        port = parsed.port
    except ValueError:
        return False
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80

    try:
        addr_info = await asyncio.to_thread(
            socket.getaddrinfo,
            clean_host,
            port,
            0,
            socket.SOCK_STREAM,
        )
    except (socket.gaierror, OSError, UnicodeError):
        return False

    if not addr_info:
        return False

    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            return False
        ip_str = sockaddr[0]
        if _is_unsafe_ip(ip_str):
            return False

    return True


async def _fetch_domain_age_days(domain: str) -> int | None:
    registrable = _get_registrable_domain(domain)
    if not registrable or "." not in registrable:
        return None
    rdap_url = f"https://rdap.org/domain/{registrable}"
    try:
        async with httpx.AsyncClient(
            timeout=3.0,
            follow_redirects=True,
            headers=_DEFAULT_HEADERS,
        ) as client:
            response = await client.get(rdap_url)
        if response.status_code != 200:
            return None
        payload = response.json()
        events = payload.get("events")
        if not isinstance(events, list):
            return None
        for event in events:
            if not isinstance(event, dict):
                continue
            if event.get("eventAction") != "registration":
                continue
            raw_date = event.get("eventDate")
            if not isinstance(raw_date, str) or not raw_date:
                continue
            normalized = raw_date.replace("Z", "+00:00")
            created_at = datetime.fromisoformat(normalized)
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - created_at).days
            return max(0, age_days)
    except Exception:
        return None
    return None


async def inspect_url(
    url: str,
    timeout: float = 5.0,
    max_redirects: int = 5,
) -> UrlInspectionResult:
    original_url = url.strip()
    original_domain = _extract_domain(original_url)
    final_url = original_url
    final_domain = original_domain
    redirect_chain: list[str] = []
    status_code: int | None = None
    content_type = ""
    content_disposition = ""
    is_blocked_ssrf = False
    error: str | None = None

    if not await is_safe_url(original_url):
        is_blocked_ssrf = True
        error = "Blocked unsafe or private URL"
    else:
        current_url = original_url
        try:
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=timeout,
                headers=_DEFAULT_HEADERS,
            ) as client:
                while True:
                    async with client.stream("GET", current_url) as response:
                        status_code = response.status_code
                        content_type = response.headers.get("content-type", "")
                        content_disposition = response.headers.get(
                            "content-disposition", ""
                        )
                        location = response.headers.get("location")

                    final_url = current_url
                    if status_code not in _REDIRECT_STATUS_CODES or not location:
                        break

                    if len(redirect_chain) >= max_redirects:
                        error = "Too many redirects"
                        break

                    next_url = urljoin(current_url, location)
                    redirect_chain.append(next_url)

                    if not await is_safe_url(next_url):
                        final_url = next_url
                        is_blocked_ssrf = True
                        error = "Blocked unsafe or private URL"
                        break

                    current_url = next_url
        except httpx.TimeoutException:
            error = "Request timed out"
        except httpx.InvalidURL:
            error = "Invalid URL"
        except httpx.RequestError as exc:
            error = f"Network error: {exc.__class__.__name__}"
        except httpx.HTTPError as exc:
            error = f"HTTP error: {exc.__class__.__name__}"
        except ValueError:
            error = "Invalid URL"

        final_domain = _extract_domain(final_url)

    is_ip_host = _is_ip_address(final_domain)
    is_punycode = "xn--" in final_domain
    is_shortener = _is_shortener_domain(original_domain) or _is_shortener_domain(
        final_domain
    )
    has_suspicious_tld = _has_suspicious_tld(final_domain, is_ip_host)
    is_apk_download = _is_apk_download(
        original_url,
        final_url,
        content_type,
        content_disposition,
    )

    domain_age_days: int | None = None
    if not is_blocked_ssrf and not is_ip_host:
        domain_age_days = await _fetch_domain_age_days(final_domain)

    return UrlInspectionResult(
        original_url=original_url,
        final_url=final_url,
        domain=final_domain,
        redirect_chain=redirect_chain,
        status_code=status_code,
        is_blocked_ssrf=is_blocked_ssrf,
        is_shortener=is_shortener,
        is_apk_download=is_apk_download,
        is_ip_host=is_ip_host,
        is_punycode=is_punycode,
        has_suspicious_tld=has_suspicious_tld,
        domain_age_days=domain_age_days,
        error=error,
    )
