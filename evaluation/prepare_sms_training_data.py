"""Reproducible SMS training data preparation pipeline.

Combines screened positive examples from the deduplicated IMC 2025 Indian-English
smishing candidates and screened negative examples (`ham` only) from the UCI SMS
Spam Collection, excluding uncertain/ambiguous/conflicting records and preventing
cross-dataset or duplicate leakage.

Raw and prepared SMS texts stay outside the Git repository under
`/home/d/community-eval-private/prepared` by default; logs never print SMS text.
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.sms_preprocessor import normalize_sms_text, screen_and_redact_pii  # noqa: E402

DEFAULT_IMC_PATH = Path("/home/d/community-eval-private/sources/IMC25_india_english_candidates.csv")
DEFAULT_UCI_PATH = Path("/home/d/community-eval-private/sources/uci_extracted/SMSSpamCollection")
DEFAULT_OUT_DIR = Path("/home/d/community-eval-private/prepared")

SUPPORTED_IMC_CATEGORIES = frozenset({"banking", "telecom", "government", "delivery", "others"})
EXCLUDED_AMBIGUOUS_CATEGORIES = frozenset({"spam", "wrong number"})
IMC_REQUIRED_COLUMNS = (
    "candidate_id",
    "template_group_id",
    "original_network_country",
    "language",
    "source_scam_type",
    "all_source_categories",
    "redacted_text",
)

IMC_ATTRIBUTION = "IMC25 Smishing Dataset (Agarwal et al., 2025, CC BY 4.0)"
UCI_ATTRIBUTION = "UCI SMS Spam Collection v.1 (Almeida & Hidalgo, 2011)"


class PreparationError(ValueError):
    """Raised when source dataset files or schemas fail validation."""


def _text_hash(normalized_text: str) -> str:
    return hashlib.sha256(normalized_text.encode("utf-8")).hexdigest()[:16]


def _token_set(normalized_text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", normalized_text))


def _assign_near_duplicate_groups(
    records: list[dict[str, Any]],
    jaccard_threshold: float = 0.88,
) -> int:
    """Cluster near-duplicate records across the prepared pool using inverted token index."""
    token_sets = [_token_set(rec["normalized_text"]) for rec in records]
    inv_index: dict[str, list[int]] = collections.defaultdict(list)
    for idx, tokens in enumerate(token_sets):
        for tok in tokens:
            if len(tok) >= 4:
                inv_index[tok].append(idx)

    parent = list(range(len(records)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    # Only compare candidate pairs sharing >= 3 informative tokens and similar length
    for idx, tokens_a in enumerate(token_sets):
        if len(tokens_a) < 4:
            continue
        overlap_counts: dict[int, int] = collections.Counter()
        for tok in tokens_a:
            if len(tok) >= 4:
                for other_idx in inv_index[tok]:
                    if other_idx > idx:
                        overlap_counts[other_idx] += 1
        for other_idx, shared in overlap_counts.items():
            if shared < 3:
                continue
            tokens_b = token_sets[other_idx]
            union_size = len(tokens_a | tokens_b)
            if union_size > 0 and (len(tokens_a & tokens_b) / union_size) >= jaccard_threshold:
                union(idx, other_idx)

    # Also unify records sharing an explicit source template_group_id
    src_group_first: dict[str, int] = {}
    for idx, rec in enumerate(records):
        stg = rec.get("source_template_group")
        if stg:
            if stg in src_group_first:
                union(src_group_first[stg], idx)
            else:
                src_group_first[stg] = idx

    root_to_gid: dict[int, str] = {}
    cluster_sizes: dict[int, int] = collections.Counter()
    for idx in range(len(records)):
        root = find(idx)
        cluster_sizes[root] += 1
        if root not in root_to_gid:
            root_to_gid[root] = f"GRP_{len(root_to_gid) + 1:05d}"
        records[idx]["template_group_id"] = root_to_gid[root]

    return sum(1 for cnt in cluster_sizes.values() if cnt > 1)


def prepare_sms_training_data(
    imc_path: Path = DEFAULT_IMC_PATH,
    uci_path: Path = DEFAULT_UCI_PATH,
    out_dir: Path = DEFAULT_OUT_DIR,
) -> dict[str, Any]:
    """Validate, screen, deduplicate, and export the SMS training dataset and report."""
    if not imc_path.exists():
        raise PreparationError(f"IMC25 candidate file not found: {imc_path}")
    if not uci_path.exists():
        raise PreparationError(f"UCI SMSSpamCollection file not found: {uci_path}")

    stats: dict[str, Any] = {
        "sources": {
            "imc25_candidates": str(imc_path),
            "uci_smsspamcollection": str(uci_path),
        },
        "imc25": {
            "total_rows": 0,
            "accepted": 0,
            "excluded_reasons": collections.Counter(),
            "accepted_by_category": collections.Counter(),
            "pii_redactions": collections.Counter(),
        },
        "uci": {
            "total_rows": 0,
            "accepted": 0,
            "excluded_reasons": collections.Counter(),
            "pii_redactions": collections.Counter(),
        },
        "deduplication": {
            "within_imc_duplicates": 0,
            "within_uci_duplicates": 0,
            "cross_dataset_overlaps_removed": 0,
            "near_duplicate_clusters": 0,
        },
    }

    seen_norms: dict[str, tuple[int, str]] = {}
    accepted_records: list[dict[str, Any]] = []

    # 1. Process IMC 2025 Indian-English candidates (positive class)
    with imc_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = list(reader.fieldnames or [])
        missing = [c for c in IMC_REQUIRED_COLUMNS if c not in fieldnames]
        if missing:
            raise PreparationError(f"IMC25 CSV missing required columns: {', '.join(missing)}")

        for row in reader:
            stats["imc25"]["total_rows"] += 1
            country = (row.get("original_network_country") or "").strip().upper()
            lang = (row.get("language") or "").strip()
            all_cats = (row.get("all_source_categories") or "").strip().lower()
            scam_type = (row.get("source_scam_type") or "").strip().lower()

            if country != "IND" or lang.lower() != "english":
                stats["imc25"]["excluded_reasons"]["non_india_or_non_english"] += 1
                continue

            if ";" in all_cats or all_cats != scam_type:
                stats["imc25"]["excluded_reasons"]["conflicting_source_categories"] += 1
                continue

            if all_cats in EXCLUDED_AMBIGUOUS_CATEGORIES:
                stats["imc25"]["excluded_reasons"][f"ambiguous_category_{all_cats.replace(' ', '_')}"] += 1
                continue

            if all_cats not in SUPPORTED_IMC_CATEGORIES:
                stats["imc25"]["excluded_reasons"]["unsupported_category"] += 1
                continue

            raw_text = (row.get("redacted_text") or "").strip()
            screened_text, pii_counts = screen_and_redact_pii(raw_text)
            for k, v in pii_counts.items():
                if v:
                    stats["imc25"]["pii_redactions"][k] += v

            norm = normalize_sms_text(screened_text)
            if len(norm) < 10:
                stats["imc25"]["excluded_reasons"]["empty_or_too_short"] += 1
                continue

            if norm in seen_norms:
                stats["deduplication"]["within_imc_duplicates"] += 1
                stats["imc25"]["excluded_reasons"]["duplicate_normalized_text"] += 1
                continue

            seen_norms[norm] = (1, "imc25_india_english")
            stats["imc25"]["accepted"] += 1
            stats["imc25"]["accepted_by_category"][all_cats] += 1
            accepted_records.append(
                {
                    "sample_id": f"IMC_{(row.get('candidate_id') or stats['imc25']['total_rows'])}",
                    "label": 1,
                    "label_name": "scam",
                    "dataset_source": "imc25_india_english",
                    "source_category": all_cats,
                    "source_template_group": f"IMC_{row.get('template_group_id')}",
                    "attribution": IMC_ATTRIBUTION,
                    "text_hash": _text_hash(norm),
                    "normalized_text": norm,
                }
            )

    # 2. Process UCI SMS Spam Collection (ham only -> negative class)
    with uci_path.open("r", encoding="utf-8", errors="replace") as handle:
        for idx, raw_line in enumerate(handle, start=1):
            stats["uci"]["total_rows"] += 1
            line = raw_line.rstrip("\r\n")
            parts = line.split("\t", 1)
            if len(parts) != 2:
                stats["uci"]["excluded_reasons"]["malformed_line"] += 1
                continue

            raw_label, raw_msg = parts[0].strip().lower(), parts[1].strip()
            if raw_label == "spam":
                stats["uci"]["excluded_reasons"]["excluded_uci_spam"] += 1
                continue
            if raw_label != "ham":
                stats["uci"]["excluded_reasons"]["unknown_label"] += 1
                continue

            screened_text, pii_counts = screen_and_redact_pii(raw_msg)
            for k, v in pii_counts.items():
                if v:
                    stats["uci"]["pii_redactions"][k] += v

            norm = normalize_sms_text(screened_text)
            if len(norm) < 3:
                stats["uci"]["excluded_reasons"]["empty_or_too_short"] += 1
                continue

            if norm in seen_norms:
                prev_label, _ = seen_norms[norm]
                if prev_label == 1:
                    stats["deduplication"]["cross_dataset_overlaps_removed"] += 1
                    stats["uci"]["excluded_reasons"]["cross_dataset_overlap"] += 1
                else:
                    stats["deduplication"]["within_uci_duplicates"] += 1
                    stats["uci"]["excluded_reasons"]["duplicate_normalized_text"] += 1
                continue

            seen_norms[norm] = (0, "uci_sms_ham")
            stats["uci"]["accepted"] += 1
            accepted_records.append(
                {
                    "sample_id": f"UCI_HAM_{idx:05d}",
                    "label": 0,
                    "label_name": "benign",
                    "dataset_source": "uci_sms_ham",
                    "source_category": "ham",
                    "source_template_group": "",
                    "attribution": UCI_ATTRIBUTION,
                    "text_hash": _text_hash(norm),
                    "normalized_text": norm,
                }
            )

    if not accepted_records:
        raise PreparationError("No records remained after screening.")

    # 3. Assign near-duplicate clusters so train/test splitting avoids leakage
    stats["deduplication"]["near_duplicate_clusters"] = _assign_near_duplicate_groups(accepted_records)

    pos_count = sum(1 for r in accepted_records if r["label"] == 1)
    neg_count = sum(1 for r in accepted_records if r["label"] == 0)

    report = {
        "sources": stats["sources"],
        "imc25": {
            "total_rows": stats["imc25"]["total_rows"],
            "accepted": stats["imc25"]["accepted"],
            "excluded_total": stats["imc25"]["total_rows"] - stats["imc25"]["accepted"],
            "excluded_reasons": dict(stats["imc25"]["excluded_reasons"]),
            "accepted_by_category": dict(stats["imc25"]["accepted_by_category"]),
            "pii_redactions": dict(stats["imc25"]["pii_redactions"]),
        },
        "uci": {
            "total_rows": stats["uci"]["total_rows"],
            "accepted": stats["uci"]["accepted"],
            "excluded_total": stats["uci"]["total_rows"] - stats["uci"]["accepted"],
            "excluded_reasons": dict(stats["uci"]["excluded_reasons"]),
            "pii_redactions": dict(stats["uci"]["pii_redactions"]),
        },
        "deduplication": stats["deduplication"],
        "final_corpus": {
            "total_records": len(accepted_records),
            "positive_scam_count": pos_count,
            "negative_benign_count": neg_count,
            "unique_template_groups": len({r["template_group_id"] for r in accepted_records}),
        },
        "privacy_note": "No raw SMS contents are logged or committed to Git; prepared files remain outside the repository.",
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    corpus_path = out_dir / "sms_training_corpus.csv"
    report_path = out_dir / "preparation_report.json"

    field_order = [
        "sample_id",
        "label",
        "label_name",
        "dataset_source",
        "source_category",
        "template_group_id",
        "attribution",
        "text_hash",
        "normalized_text",
    ]
    with corpus_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=field_order)
        writer.writeheader()
        for rec in accepted_records:
            writer.writerow({k: rec[k] for k in field_order})

    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare screened SMS training data from IMC25 and UCI.")
    parser.add_argument("--imc-path", type=Path, default=DEFAULT_IMC_PATH)
    parser.add_argument("--uci-path", type=Path, default=DEFAULT_UCI_PATH)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    try:
        report = prepare_sms_training_data(
            imc_path=args.imc_path,
            uci_path=args.uci_path,
            out_dir=args.out_dir,
        )
    except PreparationError as exc:
        print(f"PREPARATION FAILED: {exc}", file=sys.stderr)
        sys.exit(2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
