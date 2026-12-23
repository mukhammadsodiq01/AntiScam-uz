import asyncio
import json
import time
from pathlib import Path

from app.schemas.analysis import ScamAnalysisResult
from app.services.analyzer import analyze_message

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = PROJECT_ROOT / "evals" / "dataset.json"
SAFE_VERDICT = "xavfsiz"
REQUEST_DELAY_SECONDS = 1.0
RETRY_DELAY_SECONDS = 2.0
TRANSIENT_ERROR_NAMES = frozenset(
    {
        "ServerError",
        "ServiceUnavailable",
        "InternalServerError",
        "APIConnectionError",
        "TimeoutError",
        "ConnectionError",
        "TooManyRequests",
    }
)
TRANSIENT_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


def _safe_div(numerator: float, denominator: float) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator


def _is_transient_error(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True
    if type(exc).__name__ in TRANSIENT_ERROR_NAMES:
        return True
    code = getattr(exc, "code", None)
    if code in TRANSIENT_STATUS_CODES:
        return True
    status_code = getattr(exc, "status_code", None)
    if status_code in TRANSIENT_STATUS_CODES:
        return True
    return False


def _load_dataset(path: Path) -> list[dict[str, object]]:
    content = path.read_text(encoding="utf-8")
    data = json.loads(content)
    if not isinstance(data, list):
        raise ValueError("dataset.json ro'yxat (list) ko'rinishida bo'lishi kerak")
    return data


async def _evaluate_sample(
    text: str,
) -> tuple[ScamAnalysisResult | None, float, str | None]:
    start = time.perf_counter()
    try:
        result = await analyze_message(text)
        return result, time.perf_counter() - start, None
    except Exception as exc:
        if not _is_transient_error(exc):
            return None, time.perf_counter() - start, type(exc).__name__

    await asyncio.sleep(RETRY_DELAY_SECONDS)

    retry_start = time.perf_counter()
    try:
        result = await analyze_message(text)
        return result, time.perf_counter() - retry_start, None
    except Exception as retry_exc:
        return None, time.perf_counter() - retry_start, type(retry_exc).__name__


async def main() -> None:
    samples = _load_dataset(DATASET_PATH)
    total = len(samples)
    succeeded = 0
    failed = 0
    tp = 0
    tn = 0
    fp = 0
    fn = 0
    exact_verdict_matches = 0
    exact_scam_type_matches = 0
    latencies: list[float] = []

    print(f"Dataset yuklandi: {total} ta namuna ({DATASET_PATH.name})")
    print("-" * 96)

    for index, sample in enumerate(samples):
        sample_id = sample["id"]
        text = str(sample["text"])
        expected_verdict = str(sample["expected_verdict"])
        expected_scam = bool(sample["expected_scam"])
        expected_scam_type = str(sample["expected_scam_type"])

        result, elapsed, error_name = await _evaluate_sample(text)

        if result is None:
            failed += 1
            print(
                f"[{sample_id}] XATO | "
                f"verdict: {expected_verdict} -> XATO ({error_name}) | "
                f"risk_score: - | "
                f"scam_type: {expected_scam_type} -> - | "
                f"vaqt: {elapsed:.2f}s"
            )
        else:
            succeeded += 1
            latencies.append(elapsed)
            predicted_verdict = result.verdict
            predicted_scam = predicted_verdict != SAFE_VERDICT
            predicted_scam_type = result.scam_type

            if expected_scam and predicted_scam:
                tp += 1
            elif not expected_scam and not predicted_scam:
                tn += 1
            elif not expected_scam and predicted_scam:
                fp += 1
            else:
                fn += 1

            if predicted_verdict == expected_verdict:
                exact_verdict_matches += 1
            if predicted_scam_type == expected_scam_type:
                exact_scam_type_matches += 1

            print(
                f"[{sample_id}] OK | "
                f"verdict: {expected_verdict} -> {predicted_verdict} | "
                f"risk_score: {result.risk_score} | "
                f"scam_type: {expected_scam_type} -> {predicted_scam_type} | "
                f"vaqt: {elapsed:.2f}s"
            )

        if index < total - 1:
            await asyncio.sleep(REQUEST_DELAY_SECONDS)

    binary_accuracy = _safe_div(tp + tn, succeeded) * 100.0
    precision = _safe_div(tp, tp + fp) * 100.0
    recall = _safe_div(tp, tp + fn) * 100.0
    exact_verdict_accuracy = _safe_div(exact_verdict_matches, succeeded) * 100.0
    exact_scam_type_accuracy = _safe_div(exact_scam_type_matches, succeeded) * 100.0
    avg_latency = _safe_div(sum(latencies), len(latencies))

    print("-" * 96)
    print("UMUMIY HISOBOT:")
    print(f"Jami namunalar: {total}")
    print(f"Muvaffaqiyatli: {succeeded} | Xato: {failed}")
    print(f"Ikkilik (scam/xavfsiz) aniqlik: {binary_accuracy:.1f}% ({tp + tn}/{succeeded})")
    print(f"TP: {tp} | TN: {tn} | FP: {fp} | FN: {fn}")
    print(f"Precision: {precision:.1f}% | Recall: {recall:.1f}%")
    print(
        f"Exact verdict aniqligi: {exact_verdict_accuracy:.1f}% "
        f"({exact_verdict_matches}/{succeeded})"
    )
    print(
        f"Exact scam_type aniqligi: {exact_scam_type_accuracy:.1f}% "
        f"({exact_scam_type_matches}/{succeeded})"
    )
    print(f"O'rtacha kechikish: {avg_latency:.2f}s")


if __name__ == "__main__":
    asyncio.run(main())
