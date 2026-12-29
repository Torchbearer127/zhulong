"""Shared, read-only CVSS base-vector/declared-score validation."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import importlib


BASE_METRICS = {
    "3.1": frozenset("AV AC PR UI S C I A".split()),
    "4.0": frozenset("AV AC AT PR UI VC VI VA SC SI SA".split()),
}


class CVSSValidationError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def validate_cvss_base(declaration: object, *, require_version: bool = False) -> float:
    """Check a declared base score without changing the human review decision."""
    if not isinstance(declaration, dict):
        raise CVSSValidationError("CVSS_INVALID", "CVSS must be an object with a vector and base score.")
    vector = declaration.get("vector")
    if not isinstance(vector, str):
        raise CVSSValidationError("CVSS_INVALID", "CVSS vector must be a string.")
    prefix, _, _ = vector.partition("/")
    inferred_version = prefix.removeprefix("CVSS:")
    version = declaration.get("version", None if require_version else inferred_version)
    if not isinstance(version, str) or version not in BASE_METRICS or prefix != f"CVSS:{version}":
        raise CVSSValidationError("CVSS_INVALID", "Use a matching CVSS 3.1 or 4.0 version and vector prefix.")
    metrics = [field.partition(":")[0] for field in vector.split("/")[1:]]
    if any(metric not in BASE_METRICS[version] for metric in metrics):
        raise CVSSValidationError("CVSS_INVALID", "Only CVSS 3.1/4.0 base metrics are supported; remove non-base metrics.")
    score_value = declaration.get("score")
    try:
        if isinstance(score_value, bool) or not isinstance(score_value, (str, int, float)):
            raise InvalidOperation
        score = Decimal(str(score_value))
        if not score.is_finite() or not Decimal(0) <= score <= Decimal(10):
            raise InvalidOperation
    except InvalidOperation as exc:
        raise CVSSValidationError("CVSS_INVALID", "CVSS base score must be a finite number from 0 to 10.") from exc
    try:
        library = importlib.import_module("cvss")
        calculator = getattr(library, "CVSS3" if version == "3.1" else "CVSS4")
        score_error = library.exceptions.CVSSError
        if not callable(calculator) or not isinstance(score_error, type) or not issubclass(score_error, Exception):
            raise ImportError("invalid cvss API")
    except (ImportError, AttributeError) as exc:
        raise CVSSValidationError("CVSS_DEPENDENCY_MISSING", "CVSS validation requires the cvss==3.6 Python package.") from exc
    try:
        computed = calculator(vector).scores()[0]
    except score_error as exc:
        raise CVSSValidationError("CVSS_INVALID", f"Malformed CVSS base vector: {exc}") from exc
    if score != Decimal(str(computed)):
        raise CVSSValidationError("CVSS_SCORE_MISMATCH", f"Declared CVSS base score {score} differs from computed score {computed}.")
    return float(computed)
