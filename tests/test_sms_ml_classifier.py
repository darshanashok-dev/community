"""Tests for the dataset-trained SMS ML classifier, hybrid decision policy, and /api/analyze/sms."""

import json
import logging
from pathlib import Path

import pytest

from app import create_app
from app.services.message_analyser import analyze_message
from app.services.sms_ml_classifier import (
    DEFAULT_METADATA_PATH,
    DEFAULT_MODEL_PATH,
    SmsClassifierValidationError,
    classify_sms,
    combine_sms_assessments,
)
from app.services.sms_preprocessor import normalize_sms_text, screen_and_redact_pii
from config import TestingConfig


@pytest.fixture()
def client():
    app = create_app(TestingConfig)
    return app.test_client()


def test_model_loads_and_metadata_checksum_matches():
    assert DEFAULT_MODEL_PATH.is_file()
    assert DEFAULT_METADATA_PATH.is_file()
    meta = json.loads(DEFAULT_METADATA_PATH.read_text(encoding="utf-8"))
    assert meta["evaluation_scope"] == "internal_source_dataset_development_only"
    assert meta["internal_test_metrics"]["f1_score"] > 0.90
    res = classify_sms("URGENT: Your bank KYC is suspended. Click http://fake.invalid/kyc")
    assert res["status"] == "ok"
    assert res["predicted_label"] == "scam"
    assert 0.5 <= res["confidence"] <= 1.0
    assert len(res["top_indicators"]) > 0


def test_model_unavailable_and_checksum_tamper_handled_safely(tmp_path):
    missing = classify_sms(
        "Verify your account now",
        model_path=tmp_path / "missing.joblib",
        metadata_path=tmp_path / "missing.json",
    )
    assert missing["status"] == "unavailable"
    assert missing["predicted_label"] is None
    assert "unavailable" in missing["notice"].lower()

    bad_model = tmp_path / "bad.joblib"
    bad_meta = tmp_path / "bad.json"
    bad_model.write_bytes(b"tampered-bytes")
    bad_meta.write_text(json.dumps({"artifact_sha256": "0" * 64}), encoding="utf-8")
    tampered = classify_sms("Hello", model_path=bad_model, metadata_path=bad_meta)
    assert tampered["status"] == "unavailable"


def test_sms_categories_banking_upi_delivery_government_and_benign():
    banking = classify_sms(
        "Dear customer, your SBI account KYC is suspended. Update at http://sbi-kyc.invalid/verify"
    )
    upi = classify_sms(
        "Dear user, your UPI account is blocked. Verify Rs 1 via http://upi-verify.invalid or call 9876543210"
    )
    delivery = classify_sms(
        "Your IndiaPost parcel cannot be delivered due to incomplete address. Update at http://post.invalid/fee"
    )
    govt = classify_sms(
        "TRAI official notice: your SIM card will be disconnected in 2 hours. Call cyber crime officer 9876543210"
    )
    benign = classify_sms("Hey, are we still meeting for lunch at 1:30 PM near the library?")

    assert banking["predicted_label"] == "scam"
    assert upi["predicted_label"] == "scam"
    assert delivery["predicted_label"] == "scam"
    assert govt["predicted_label"] == "scam"
    assert benign["predicted_label"] == "benign"
    assert benign["confidence"] >= 0.7


def test_unicode_obfuscation_and_suspicious_urls():
    # Zero-width obfuscation + suspicious URL
    obf = classify_sms(
        "Dear customer, your b\u200bank K\u200bYC is s\u200buspended. Click http://192.0.2.5/verify.apk now!"
    )
    assert obf["status"] == "ok"
    assert obf["predicted_label"] == "scam"

    # Mixed Unicode SMS
    uni = classify_sms("Namaste 😊 Are we meeting today at 5pm for coffee?")
    assert uni["status"] == "ok"
    assert uni["predicted_label"] == "benign"

    # Normalization strips Presidio tags & normalizes URLs/phones consistently
    norm = normalize_sms_text("<DATE_TIME> Call <PHONE_NUMBER> or visit https://x.invalid/a")
    assert "date_time" not in norm
    assert "phonetoken" in norm
    assert "urltoken" in norm

    redacted, counts = screen_and_redact_pii("Call 9876543210 or email a@example.com")
    assert counts["phone"] == 1 and counts["email"] == 1
    assert "9876543210" not in redacted and "a@example.com" not in redacted


def test_empty_and_invalid_inputs():
    with pytest.raises(SmsClassifierValidationError):
        classify_sms(None)
    with pytest.raises(SmsClassifierValidationError):
        classify_sms("   \n\t  ")
    with pytest.raises(SmsClassifierValidationError):
        classify_sms("a" * 5001, max_length=5000)


def test_hybrid_disagreement_and_fallback_policy():
    rule_neg = analyze_message("Hello, see you at 5pm.", channel="sms")
    ml_pos = {
        "status": "ok",
        "predicted_label": "scam",
        "confidence": 0.88,
        "confidence_percent": 88.0,
        "scam_probability": 0.88,
        "scam_probability_percent": 88.0,
    }
    disagree = combine_sms_assessments(rule_neg, ml_pos)
    assert disagree["category_id"] == "suspicious"
    assert disagree["label"] == "Suspicious"
    assert disagree["agreement_status"] == "ml_positive_rule_negative_disagreement"

    rule_high = analyze_message(
        "CBI officer says digital arrest warrant issued. Do not tell anyone and transfer to RBI safe account.",
        channel="sms",
    )
    ml_neg = {
        "status": "ok",
        "predicted_label": "benign",
        "confidence": 0.75,
        "confidence_percent": 75.0,
        "scam_probability": 0.25,
        "scam_probability_percent": 25.0,
    }
    high_wins = combine_sms_assessments(rule_high, ml_neg)
    assert high_wins["category_id"] == "high_risk"
    assert high_wins["label"] == "High risk"
    assert high_wins["agreement_status"] == "rule_high_ml_disagrees"

    ml_unavail = {"status": "unavailable", "predicted_label": None}
    fallback_low = combine_sms_assessments(rule_neg, ml_unavail)
    assert fallback_low["category_id"] == "no_high_risk_indicators"
    assert fallback_low["label"] == "No high-risk indicators detected"


def test_api_analyze_sms_and_web_integration_and_privacy(client, caplog):
    # API valid scam SMS
    res = client.post(
        "/api/analyze/sms",
        json={"message": "URGENT: Your SBI KYC is suspended. Click http://sbi-kyc.invalid/login and enter OTP."},
    )
    assert res.status_code == 200
    data = res.get_json()
    assert data["final_assessment"]["label"] in {"High risk", "Suspicious"}
    assert data["model_prediction"]["status"] == "ok"
    assert data["rule_analysis"]["score"] >= 66
    assert len(data["recommended_actions"]) > 0

    # API malformed / validation / channel guard
    assert client.post("/api/analyze/sms", data="not-json", content_type="application/json").status_code == 400
    assert client.post("/api/analyze/sms", json={"message": "   "}).status_code == 400
    assert client.post("/api/analyze/sms", json={"message": "Hi", "channel": "whatsapp"}).status_code == 400

    # HTML integration & no-log + XSS escaping
    marker = "SENSITIVE_SMS_MARKER_445566"
    with caplog.at_level(logging.INFO):
        page_res = client.post(
            "/message-analyser",
            data={
                "channel": "sms",
                "message": f"Your parcel is delayed. Visit http://post.invalid/fee <script>alert(1)</script> {marker}",
            },
        )
    assert page_res.status_code == 200
    html = page_res.get_data(as_text=True)
    assert "Combined SMS Advisory Assessment" in html
    assert "ML Classifier (SMS Dataset)" in html
    assert "Contextual Rule Engine" in html
    assert "<script>alert(1)</script>" not in html
    assert marker not in html
    assert marker not in caplog.text
