"""Train and evaluate a lightweight TF-IDF + Logistic Regression SMS scam classifier.

Uses template-group-aware stratified splitting (`StratifiedGroupKFold`) to prevent
duplicate or near-duplicate leakage between the 80% development set and the untouched
20% internal test set. Hyperparameter selection runs exclusively inside the 80% dev
split. Saves the reloadable model artifact, SHA-256 digest, metadata, provenance, and
internal source-dataset development metrics under `app/models/`.
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_CORPUS_PATH = Path("/home/d/community-eval-private/prepared/sms_training_corpus.csv")
DEFAULT_PREP_REPORT_PATH = Path("/home/d/community-eval-private/prepared/preparation_report.json")
DEFAULT_MODEL_DIR = PROJECT_ROOT / "app" / "models"
RANDOM_SEED = 42


class TrainingError(ValueError):
    """Raised when prepared corpus fails validation or leakage checks."""


def build_pipeline(c_value: float = 1.0, random_state: int = RANDOM_SEED) -> Pipeline:
    """Create the TF-IDF (word + char_wb) + balanced Logistic Regression pipeline."""
    features = FeatureUnion(
        transformer_list=[
            (
                "word_tfidf",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    min_df=2,
                    max_features=12000,
                    sublinear_tf=True,
                    token_pattern=r"(?u)\b[a-z0-9_]{2,}\b",
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=3,
                    max_features=20000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    clf = LogisticRegression(
        C=c_value,
        class_weight="balanced",
        max_iter=1000,
        random_state=random_state,
    )
    return Pipeline([("features", features), ("clf", clf)])


def _load_corpus(corpus_path: Path) -> list[dict[str, Any]]:
    if not corpus_path.exists():
        raise TrainingError(f"Prepared corpus not found: {corpus_path}")

    with corpus_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    if not rows:
        raise TrainingError("Prepared corpus is empty.")

    seen_by_label: dict[str, set[int]] = collections.defaultdict(set)
    parsed: list[dict[str, Any]] = []
    for row in rows:
        text = (row.get("normalized_text") or "").strip()
        if not text:
            continue
        label = int(row["label"])
        if label not in (0, 1):
            raise TrainingError(f"Invalid binary label {label} in corpus.")
        seen_by_label[text].add(label)
        parsed.append(
            {
                "sample_id": row["sample_id"],
                "label": label,
                "dataset_source": row["dataset_source"],
                "source_category": row["source_category"],
                "template_group_id": row["template_group_id"],
                "normalized_text": text,
            }
        )

    conflicts = [t for t, labels in seen_by_label.items() if len(labels) > 1]
    if conflicts:
        raise TrainingError(f"Found {len(conflicts)} cross-label duplicate texts in corpus.")

    return parsed


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    report_dict = classification_report(
        y_true,
        y_pred,
        labels=[0, 1],
        target_names=["benign", "scam"],
        output_dict=True,
        zero_division=0,
    )
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": {
            "TN": int(tn),
            "FP": int(fp),
            "FN": int(fn),
            "TP": int(tp),
        },
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "classification_report": report_dict,
    }


def _extract_top_features(pipeline: Pipeline, limit: int = 12) -> dict[str, list[dict[str, Any]]]:
    features: FeatureUnion = pipeline.named_steps["features"]
    clf: LogisticRegression = pipeline.named_steps["clf"]
    word_vec: TfidfVectorizer = features.named_transformers["word_tfidf"]
    word_names = word_vec.get_feature_names_out()
    coefs = clf.coef_[0][: len(word_names)]

    top_pos_idx = np.argsort(coefs)[-limit:][::-1]
    top_neg_idx = np.argsort(coefs)[:limit]
    return {
        "top_scam_word_features": [
            {"feature": str(word_names[i]), "weight": round(float(coefs[i]), 4)}
            for i in top_pos_idx
        ],
        "top_benign_word_features": [
            {"feature": str(word_names[i]), "weight": round(float(coefs[i]), 4)}
            for i in top_neg_idx
        ],
    }


def train_and_evaluate(
    corpus_path: Path = DEFAULT_CORPUS_PATH,
    prep_report_path: Path = DEFAULT_PREP_REPORT_PATH,
    model_dir: Path = DEFAULT_MODEL_DIR,
    random_state: int = RANDOM_SEED,
) -> dict[str, Any]:
    """Split by template group, select C on dev CV, evaluate once on untouched test split."""
    records = _load_corpus(corpus_path)

    texts = np.array([r["normalized_text"] for r in records])
    labels = np.array([r["label"] for r in records], dtype=int)
    groups = np.array([r["template_group_id"] for r in records])

    # 80/20 group-aware stratified split via 5-fold StratifiedGroupKFold
    outer_cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=random_state)
    dev_idx, test_idx = next(outer_cv.split(texts, labels, groups))

    # Leakage verification
    dev_groups = set(groups[dev_idx])
    test_groups = set(groups[test_idx])
    if not dev_groups.isdisjoint(test_groups):
        raise TrainingError("Template-group leakage detected between dev and test splits.")

    dev_texts_set = set(texts[dev_idx])
    test_texts_set = set(texts[test_idx])
    if not dev_texts_set.isdisjoint(test_texts_set):
        raise TrainingError("Normalized text leakage detected between dev and test splits.")

    x_dev, y_dev, g_dev = texts[dev_idx], labels[dev_idx], groups[dev_idx]
    x_test, y_test = texts[test_idx], labels[test_idx]

    # Model selection exclusively on dev split via 4-fold StratifiedGroupKFold
    inner_cv = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=random_state)
    candidate_cs = [0.5, 1.0, 2.0, 4.0]
    cv_results: list[dict[str, Any]] = []
    best_c = 1.0
    best_cv_f1 = -1.0

    for c_val in candidate_cs:
        fold_f1s: list[float] = []
        fold_fprs: list[float] = []
        for tr_i, va_i in inner_cv.split(x_dev, y_dev, g_dev):
            pipe = build_pipeline(c_value=c_val, random_state=random_state)
            pipe.fit(x_dev[tr_i], y_dev[tr_i])
            preds = pipe.predict(x_dev[va_i])
            fold_f1s.append(float(f1_score(y_dev[va_i], preds, zero_division=0)))
            tn, fp, _, _ = confusion_matrix(y_dev[va_i], preds, labels=[0, 1]).ravel()
            fold_fprs.append(float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0)

        mean_f1 = round(float(np.mean(fold_f1s)), 4)
        mean_fpr = round(float(np.mean(fold_fprs)), 4)
        cv_results.append({"C": c_val, "mean_dev_cv_f1": mean_f1, "mean_dev_cv_fpr": mean_fpr})
        if mean_f1 > best_cv_f1:
            best_cv_f1 = mean_f1
            best_c = c_val

    # Fit final pipeline on full dev split and evaluate ONCE on untouched test split
    final_pipeline = build_pipeline(c_value=best_c, random_state=random_state)
    final_pipeline.fit(x_dev, y_dev)
    test_preds = final_pipeline.predict(x_test)
    test_metrics = _compute_metrics(y_test, test_preds)

    dev_sources = collections.Counter(records[i]["dataset_source"] for i in dev_idx)
    test_sources = collections.Counter(records[i]["dataset_source"] for i in test_idx)
    dev_cats = collections.Counter(records[i]["source_category"] for i in dev_idx)
    test_cats = collections.Counter(records[i]["source_category"] for i in test_idx)

    prep_summary: dict[str, Any] = {}
    if prep_report_path.exists():
        prep_summary = json.loads(prep_report_path.read_text(encoding="utf-8"))

    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "sms_scam_model.joblib"
    meta_path = model_dir / "sms_scam_model_metadata.json"

    joblib.dump(final_pipeline, model_path, compress=3)
    artifact_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()

    metadata: dict[str, Any] = {
        "model_name": "sms_tfidf_logreg_v1",
        "model_version": "1.0.0",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "artifact_filename": model_path.name,
        "artifact_sha256": artifact_sha256,
        "training_config": {
            "pipeline": "FeatureUnion(word_tfidf(1-2, min_df=2, max_features=12000), char_wb_tfidf(3-5, min_df=3, max_features=20000)) -> LogisticRegression(class_weight='balanced')",
            "selected_C": best_c,
            "random_state": random_state,
            "splitting_strategy": "StratifiedGroupKFold (5-fold outer 80/20 on template_group_id; 4-fold inner dev CV)",
            "preprocessing": "app.services.sms_preprocessor.normalize_sms_text",
        },
        "dataset_provenance": {
            "positive_class": {
                "source": "IMC 2025 Smishing Dataset (Indian-origin English candidates)",
                "citation": "Agarwal et al., IMC 2025 (CC BY 4.0)",
                "included_categories": ["banking", "telecom", "government", "delivery", "others"],
                "excluded_categories": ["spam", "wrong number", "conflicting multi-categories"],
            },
            "negative_class": {
                "source": "UCI SMS Spam Collection v.1 (ham messages only)",
                "citation": "Almeida & Hidalgo, 2011",
                "excluded_labels": ["spam"],
            },
        },
        "class_distribution": {
            "total_corpus": int(len(records)),
            "dev_split": {
                "total": int(len(dev_idx)),
                "scam_positive": int(np.sum(y_dev == 1)),
                "benign_negative": int(np.sum(y_dev == 0)),
                "by_source": dict(dev_sources),
                "by_category": dict(dev_cats),
            },
            "internal_test_split": {
                "total": int(len(test_idx)),
                "scam_positive": int(np.sum(y_test == 1)),
                "benign_negative": int(np.sum(y_test == 0)),
                "by_source": dict(test_sources),
                "by_category": dict(test_cats),
            },
        },
        "preparation_summary": prep_summary,
        "dev_cv_selection": cv_results,
        "internal_test_metrics": test_metrics,
        "feature_diagnostics": _extract_top_features(final_pipeline, limit=12),
        "evaluation_scope": "internal_source_dataset_development_only",
        "evaluation_disclaimer": (
            "These metrics measure performance on an internal template-grouped split of the "
            "IMC25 (Indian-English smishing) and UCI (SMS ham) source corpora. Because positive and "
            "negative classes originate from separate source datasets and have not yet undergone "
            "independent two-annotator held-out Indian evaluation (300+ messages), these scores do "
            "not claim real-world generalization across all Indian SMS traffic."
        ),
    }

    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate the SMS scam ML classifier.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_PATH)
    parser.add_argument("--prep-report", type=Path, default=DEFAULT_PREP_REPORT_PATH)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    args = parser.parse_args()

    try:
        meta = train_and_evaluate(
            corpus_path=args.corpus,
            prep_report_path=args.prep_report,
            model_dir=args.model_dir,
        )
    except TrainingError as exc:
        print(f"TRAINING FAILED: {exc}", file=sys.stderr)
        sys.exit(2)

    summary = {
        "model_name": meta["model_name"],
        "selected_C": meta["training_config"]["selected_C"],
        "artifact_sha256": meta["artifact_sha256"],
        "class_distribution": meta["class_distribution"],
        "dev_cv_selection": meta["dev_cv_selection"],
        "internal_test_metrics": meta["internal_test_metrics"],
        "feature_diagnostics": meta["feature_diagnostics"],
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
