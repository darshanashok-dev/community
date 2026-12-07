"""Dataset-trained SMS ML classifier service with safe loading and hybrid decision policy.

Loads the pre-trained TF-IDF + Logistic Regression artifact from `app/models/` after
SHA-256 verification. Processes SMS text strictly in memory without logging or
persisting user messages. Presents ML predictions separately from the contextual rule
engine and applies a transparent disagreement policy.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib

from app.services.sms_preprocessor import normalize_sms_text

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent.parent / "models"
DEFAULT_MODEL_PATH = DEFAULT_MODEL_DIR / "sms_scam_model.joblib"
DEFAULT_METADATA_PATH = DEFAULT_MODEL_DIR / "sms_scam_model_metadata.json"

_READABLE_FEATURE_LABELS = {
    "urltoken": "Embedded web link (URL)",
    "phonetoken": "Embedded phone number",
    "numbertoken": "Long reference / account / ID number",
    "emailtoken": "Embedded email address",
    "iptoken": "Raw IP address host",
}


class SmsClassifierValidationError(ValueError):
    """Raised when submitted SMS input fails validation."""


def _format_feature_label(token: str) -> str:
    if token in _READABLE_FEATURE_LABELS:
        return _READABLE_FEATURE_LABELS[token]
    parts = [ _READABLE_FEATURE_LABELS.get(p, p) for p in token.split() ]
    return " ".join(parts)


@lru_cache(maxsize=4)
def _load_verified_bundle(
    model_path_str: str,
    metadata_path_str: str,
    model_mtime_ns: int,
    meta_mtime_ns: int,
) -> tuple[Any, dict[str, Any]] | None:
    """Verify SHA-256 integrity and load the trained scikit-learn pipeline."""
    del model_mtime_ns, meta_mtime_ns  # Used strictly to invalidate cache on file change
    model_path = Path(model_path_str)
    metadata_path = Path(metadata_path_str)

    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        expected_sha = str(metadata.get("artifact_sha256") or "").strip().lower()
        if len(expected_sha) != 64:
            return None
        actual_sha = hashlib.sha256(model_path.read_bytes()).hexdigest().lower()
        if actual_sha != expected_sha:
            return None
        pipeline = joblib.load(model_path)
        if not hasattr(pipeline, "predict_proba"):
            return None
        return pipeline, metadata
    except Exception:
        return None


def get_model_bundle(
    model_path: Path = DEFAULT_MODEL_PATH,
    metadata_path: Path = DEFAULT_METADATA_PATH,
) -> tuple[Any, dict[str, Any]] | None:
    """Safely load the trained SMS model bundle, returning None if missing or invalid."""
    if not model_path.is_file() or not metadata_path.is_file():
        return None
    try:
        model_stat = model_path.stat()
        meta_stat = metadata_path.stat()
    except OSError:
        return None
    return _load_verified_bundle(
        str(model_path.resolve()),
        str(metadata_path.resolve()),
        model_stat.st_mtime_ns,
        meta_stat.st_mtime_ns,
    )


def _explain_active_word_features(
    pipeline: Any,
    normalized_text: str,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Extract top active word features from the linear classifier for transparency."""
    try:
        features = pipeline.named_steps["features"]
        clf = pipeline.named_steps["clf"]
        word_vec = features.named_transformers["word_tfidf"]
        word_matrix = word_vec.transform([normalized_text])
        word_names = word_vec.get_feature_names_out()
        coefs = clf.coef_[0][: len(word_names)]
    except Exception:
        return []

    contributions: list[tuple[float, str]] = []
    row_indices = word_matrix.indices
    row_data = word_matrix.data
    for idx, tfidf_val in zip(row_indices, row_data):
        contrib = float(tfidf_val * coefs[idx])
        if abs(contrib) >= 0.05:
            contributions.append((contrib, str(word_names[idx])))

    # Sort strongest scam-leaning signals first, then strongest benign signals
    pos = sorted([c for c in contributions if c[0] > 0], reverse=True)[:limit]
    neg = sorted([c for c in contributions if c[0] < 0])[: max(0, limit - len(pos))]
    selected = pos + neg

    return [
        {
            "token": tok,
            "label": _format_feature_label(tok),
            "direction": "scam_leaning" if val > 0 else "benign_leaning",
            "contribution": round(val, 4),
        }
        for val, tok in selected
    ]


def classify_sms(
    raw_text: str | None,
    max_length: int = 5000,
    model_path: Path = DEFAULT_MODEL_PATH,
    metadata_path: Path = DEFAULT_METADATA_PATH,
) -> dict[str, Any]:
    """Classify SMS text using the pre-trained dataset classifier in memory."""
    if raw_text is None or not isinstance(raw_text, str):
        raise SmsClassifierValidationError("Please paste an SMS message to analyse.")

    if len(raw_text) > max_length:
        raise SmsClassifierValidationError(
            f"Message exceeds the maximum allowed length of {max_length} characters."
        )

    normalized = normalize_sms_text(raw_text)
    if not normalized:
        raise SmsClassifierValidationError("Message text cannot be empty.")

    bundle = get_model_bundle(model_path=model_path, metadata_path=metadata_path)
    if bundle is None:
        return {
            "status": "unavailable",
            "predicted_label": None,
            "predicted_display": "Model unavailable",
            "confidence": None,
            "confidence_percent": None,
            "scam_probability": None,
            "scam_probability_percent": None,
            "top_indicators": [],
            "model_name": None,
            "model_version": None,
            "evaluation_scope": None,
            "notice": (
                "The ML SMS classifier artifact is currently unavailable or failed integrity "
                "verification. Contextual rule-based analysis remains active."
            ),
        }

    pipeline, metadata = bundle
    try:
        probs = pipeline.predict_proba([normalized])[0]
        benign_prob = float(probs[0])
        scam_prob = float(probs[1])
    except Exception:
        return {
            "status": "unavailable",
            "predicted_label": None,
            "predicted_display": "Model unavailable",
            "confidence": None,
            "confidence_percent": None,
            "scam_probability": None,
            "scam_probability_percent": None,
            "top_indicators": [],
            "model_name": metadata.get("model_name"),
            "model_version": metadata.get("model_version"),
            "evaluation_scope": metadata.get("evaluation_scope"),
            "notice": (
                "The ML SMS classifier could not process this input cleanly. "
                "Contextual rule-based analysis remains active."
            ),
        }

    predicted_label = "scam" if scam_prob >= 0.5 else "benign"
    confidence = max(scam_prob, benign_prob)
    top_indicators = _explain_active_word_features(pipeline, normalized, limit=5)

    return {
        "status": "ok",
        "predicted_label": predicted_label,
        "predicted_display": "Scam-like SMS pattern" if predicted_label == "scam" else "Benign-like SMS pattern",
        "confidence": round(confidence, 4),
        "confidence_percent": round(confidence * 100.0, 1),
        "scam_probability": round(scam_prob, 4),
        "scam_probability_percent": round(scam_prob * 100.0, 1),
        "top_indicators": top_indicators,
        "model_name": metadata.get("model_name"),
        "model_version": metadata.get("model_version"),
        "evaluation_scope": metadata.get("evaluation_scope"),
        "notice": (
            "Dataset-trained statistical indicator (IMC25 Indian-English smishing vs. UCI ham). "
            "Not calibrated real-world probability and not independently human-verified."
        ),
    }


def combine_sms_assessments(
    rule_result: dict[str, Any],
    ml_result: dict[str, Any],
) -> dict[str, Any]:
    """Combine rule-based and ML results transparently without averaging scores."""
    rule_cat_id = rule_result["category"]["id"]
    rule_score = int(rule_result["score"])
    ml_status = ml_result.get("status")
    ml_label = ml_result.get("predicted_label")

    actions = list(rule_result.get("recommended_actions", []))

    if rule_cat_id == "strong_scam_signs":
        agreement = "both_flagged" if ml_label == "scam" else (
            "rule_high_ml_disagrees" if ml_status == "ok" else "rule_only_ml_unavailable"
        )
        explanation = (
            "The contextual rule engine detected strong scam or coercion patterns "
            f"(score {rule_score}/100)."
        )
        if ml_label == "scam":
            explanation += (
                f" The dataset-trained ML classifier also flagged this SMS ({ml_result['scam_probability_percent']}% scam likelihood)."
            )
        elif ml_status == "ok":
            explanation += (
                " Although the statistical ML classifier leaned benign, high-risk rule matches remain visible and require caution."
            )
        return {
            "category_id": "high_risk",
            "label": "High risk",
            "badge_kind": "urgent",
            "agreement_status": agreement,
            "explanation": explanation,
            "recommended_actions": actions,
        }

    if rule_cat_id == "some_warning_signs":
        if ml_label == "scam":
            explanation = (
                f"The contextual rule engine found warning signs ({rule_score}/100) and the ML "
                f"classifier also flagged this SMS ({ml_result['scam_probability_percent']}% scam likelihood)."
            )
            return {
                "category_id": "high_risk",
                "label": "High risk",
                "badge_kind": "urgent",
                "agreement_status": "both_flagged",
                "explanation": explanation,
                "recommended_actions": list(
                    dict.fromkeys(
                        actions
                        + [
                            "Do not click embedded links, call numbers inside the SMS, or share OTPs/PINs until verified via your official bank or service app."
                        ]
                    )
                ),
            }
        explanation = (
            f"The contextual rule engine detected moderate warning signs ({rule_score}/100)"
            + (
                ", while the ML classifier did not flag strong statistical similarity."
                if ml_status == "ok"
                else " (ML classifier unavailable)."
            )
        )
        return {
            "category_id": "suspicious",
            "label": "Suspicious",
            "badge_kind": "caution",
            "agreement_status": "rule_caution_only" if ml_status == "ok" else "rule_only_ml_unavailable",
            "explanation": explanation,
            "recommended_actions": actions,
        }

    # Rule engine found no known red flags (score 0-30)
    if ml_label == "scam":
        explanation = (
            "Disagreement between engines: the contextual rule engine found no known red flags "
            f"({rule_score}/100), but the dataset-trained ML classifier flagged statistical "
            f"similarity to smishing messages ({ml_result['scam_probability_percent']}% scam likelihood). "
            "Treat this as a cautionary warning—verify the sender independently, noting also that "
            "legitimate transactional alerts can occasionally resemble dataset phrasing."
        )
        caution_actions = list(
            dict.fromkeys(
                [
                    "Verify the message independently through your bank's official app or printed helpline before clicking any link or calling back.",
                    "Never share OTPs, UPI PINs, or personal details based solely on an unsolicited SMS.",
                ]
                + actions
            )
        )
        return {
            "category_id": "suspicious",
            "label": "Suspicious",
            "badge_kind": "caution",
            "agreement_status": "ml_positive_rule_negative_disagreement",
            "explanation": explanation,
            "recommended_actions": caution_actions,
        }

    if ml_status == "ok":
        explanation = (
            f"Both the contextual rule engine ({rule_score}/100) and the dataset-trained ML "
            f"classifier ({ml_result['confidence_percent']}% benign confidence) found no high-risk "
            "indicators. This is advisory only and never guarantees that a message is safe."
        )
        agreement = "both_no_high_risk"
    else:
        explanation = (
            f"The contextual rule engine found no known red flags ({rule_score}/100), and the "
            "ML classifier was unavailable. This is advisory only and never guarantees safety."
        )
        agreement = "rule_only_ml_unavailable"

    return {
        "category_id": "no_high_risk_indicators",
        "label": "No high-risk indicators detected",
        "badge_kind": "calm",
        "agreement_status": agreement,
        "explanation": explanation,
        "recommended_actions": actions,
    }
