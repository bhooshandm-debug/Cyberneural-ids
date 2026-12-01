"""Evaluation metrics, reconstruction error curves, and inference scoring for CNN-LSTM Autoencoder."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

from ml.preprocessing.pipeline import BENIGN_TOKENS, to_sequences


def evaluate_autoencoder(
    test_errors: np.ndarray,
    threshold: float,
    y_test: np.ndarray | None,
    history: dict[str, list[float]],
    X_test_scaled: np.ndarray | None = None,
    cat_test: np.ndarray | None = None,
    category_clf: Any = None,
) -> dict[str, Any]:
    """Compute real evaluation metrics, ROC curve, confusion matrix, and error histogram."""
    clipped_errors = np.clip(test_errors, 0.0, float(np.quantile(test_errors, 0.995)) * 1.2 + 1e-6)
    bins = np.linspace(0.0, float(clipped_errors.max()) + 1e-6, 21)

    metrics: dict[str, Any] = {
        "threshold": float(threshold),
        "test_samples": int(len(test_errors)),
        "mean_reconstruction_error": float(np.mean(test_errors)),
        "std_reconstruction_error": float(np.std(test_errors)),
        "median_reconstruction_error": float(np.median(test_errors)),
        "p95_reconstruction_error": float(np.percentile(test_errors, 95)),
        "training_history": {
            "loss": [float(v) for v in history.get("loss", [])],
            "val_loss": [float(v) for v in history.get("val_loss", [])],
        },
    }

    error_hist = []
    for i in range(len(bins) - 1):
        lo, hi = float(bins[i]), float(bins[i + 1])
        mask = (clipped_errors >= lo) & (clipped_errors <= hi if i == len(bins) - 2 else clipped_errors < hi)
        if y_test is not None:
            norm_cnt = int((mask & (y_test == 0)).sum())
            anom_cnt = int((mask & (y_test == 1)).sum())
        else:
            norm_cnt = int((mask & (test_errors < threshold)).sum())
            anom_cnt = int((mask & (test_errors >= threshold)).sum())
        error_hist.append({
            "bin_label": f"{lo:.3f}",
            "bin_start": round(lo, 6),
            "bin_end": round(hi, 6),
            "normal_count": norm_cnt,
            "anomalous_count": anom_cnt,
        })
    metrics["reconstruction_error_histogram"] = error_hist

    if y_test is not None and len(np.unique(y_test)) == 2:
        preds = (test_errors >= threshold).astype(int)
        cm = confusion_matrix(y_test, preds, labels=[0, 1])
        fpr, tpr, _ = roc_curve(y_test, test_errors)
        step = max(1, len(fpr) // 50)
        roc_points = [
            {"fpr": round(float(fpr[idx]), 4), "tpr": round(float(tpr[idx]), 4)}
            for idx in range(0, len(fpr), step)
        ]
        if roc_points[-1]["fpr"] != 1.0 or roc_points[-1]["tpr"] != 1.0:
            roc_points.append({"fpr": 1.0, "tpr": 1.0})

        metrics.update({
            "labeled_evaluation": True,
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, test_errors)), 4),
            "confusion_matrix": cm.tolist(),
            "roc_curve": roc_points,
        })
    else:
        metrics["labeled_evaluation"] = False
        flagged = int((test_errors >= threshold).sum())
        metrics["flagged_anomalies"] = flagged
        metrics["normal_count"] = int(len(test_errors) - flagged)

    if category_clf is not None and X_test_scaled is not None and cat_test is not None:
        cat_preds = category_clf.predict(X_test_scaled)
        metrics["category_classifier_accuracy"] = round(float(accuracy_score(cat_test, cat_preds)), 4)
        metrics["category_classifier_f1_macro"] = round(
            float(f1_score(cat_test, cat_preds, average="macro", zero_division=0)), 4
        )

    return metrics


_MODEL_CACHE: dict[str, tuple[tf.keras.Model, Any, Any, dict[str, Any]]] = {}


def load_saved_artifacts(artifact_dir: str | Path) -> tuple[tf.keras.Model, Any, Any, dict[str, Any]]:
    key = str(Path(artifact_dir).resolve())
    if key in _MODEL_CACHE:
        return _MODEL_CACHE[key]
    adir = Path(artifact_dir)
    meta = json.loads((adir / "metadata.json").read_text(encoding="utf-8"))
    prep = joblib.load(adir / "preprocessor.joblib")
    model = tf.keras.models.load_model(adir / "cnn_lstm_ae.keras")
    cat_path = adir / "category_clf.joblib"
    cat_clf = joblib.load(cat_path) if cat_path.exists() else None
    _MODEL_CACHE[key] = (model, prep, cat_clf, meta)
    return _MODEL_CACHE[key]


def clear_model_cache() -> None:
    _MODEL_CACHE.clear()


def _extract_col_value(row: pd.Series, candidates: tuple[str, ...], fallback: str) -> str:
    lower_map = {str(k).strip().lower(): k for k in row.index}
    for cand in candidates:
        if cand in lower_map:
            val = row[lower_map[cand]]
            if pd.notna(val) and str(val).strip() != "":
                return str(val).strip()
    return fallback


def score_flow_dataframe(
    raw_df: pd.DataFrame,
    artifact_dir: str | Path,
    threshold_override: float | None = None,
) -> dict[str, Any]:
    """Run real CNN-LSTM Autoencoder inference + optional attack category classification."""
    model, prep, cat_clf, meta = load_saved_artifacts(artifact_dir)
    required_cols = meta["input_columns"]
    missing = [c for c in required_cols if c not in raw_df.columns]
    if missing:
        raise ValueError(
            f"Uploaded dataset is missing {len(missing)} required feature columns: {missing[:10]}"
        )

    x_in = raw_df[required_cols].copy()
    for col in x_in.columns:
        if not pd.api.types.is_numeric_dtype(x_in[col]):
            conv = pd.to_numeric(x_in[col], errors="coerce")
            if conv.notna().sum() >= max(1, int(0.9 * x_in[col].notna().sum())):
                x_in[col] = conv
    x_in = x_in.replace([np.inf, -np.inf], np.nan)

    X_scaled = np.clip(prep.transform(x_in).astype(np.float32), -10.0, 10.0)
    X_seq, _ = to_sequences(X_scaled, seq_len=int(meta["seq_len"]))
    reconstructed = model.predict(X_seq, batch_size=2048, verbose=0)
    errors = np.mean(np.square(X_seq - reconstructed), axis=(1, 2)).astype(np.float64)

    threshold = float(threshold_override if threshold_override is not None else meta["anomaly_threshold"])

    cat_preds = None
    cat_confs = None
    if cat_clf is not None:
        probs = cat_clf.predict_proba(X_scaled)
        best_idx = probs.argmax(axis=1)
        cat_preds = cat_clf.classes_[best_idx]
        cat_confs = probs.max(axis=1)

    label_col = None
    for cand in ("Label", "label", "class", "attack", "target"):
        if cand in raw_df.columns:
            label_col = cand
            break

    records: list[dict[str, Any]] = []
    for idx in range(len(raw_df)):
        row = raw_df.iloc[idx]
        score = float(errors[idx])
        ratio = score / max(1e-9, threshold)

        pred_cat = str(cat_preds[idx]) if cat_preds is not None else "Unclassified"
        pred_conf = float(cat_confs[idx]) if cat_confs is not None else None
        is_confirmed_attack = (
            cat_preds is not None
            and pred_cat.strip().lower() not in BENIGN_TOKENS
            and (pred_conf or 0.0) >= 0.65
        )

        # Clearly separate Anomaly Detection (AE MSE vs threshold) from Confirmed Attack Category
        if is_confirmed_attack and ratio >= 1.0:
            traffic_class = "Potential Malicious"
            detection_status = "Confirmed Attack Category"
            severity = "Critical" if ratio >= 1.8 or (pred_conf or 0.0) >= 0.90 else "High"
        elif ratio >= 1.8:
            traffic_class = "Anomalous"
            detection_status = "Anomaly Detected"
            severity = "Critical"
        elif ratio >= 1.0:
            traffic_class = "Anomalous"
            detection_status = "Anomaly Detected"
            severity = "High"
        elif is_confirmed_attack:
            traffic_class = "Potential Malicious"
            detection_status = "Confirmed Attack Category"
            severity = "Medium"
        elif ratio >= 0.75:
            traffic_class = "Suspicious"
            detection_status = "Suspicious Behavior"
            severity = "Low" if ratio < 0.88 else "Medium"
        else:
            traffic_class = "Normal"
            detection_status = "Normal"
            severity = "Normal"

        src_ip = _extract_col_value(row, ("src ip", "source ip", "src_ip", "source_ip", "srcip"), "N/A (Flow Feature CSV)")
        dst_ip = _extract_col_value(row, ("dst ip", "destination ip", "dst_ip", "destination_ip", "dstip"), "N/A (Flow Feature CSV)")
        proto = _extract_col_value(row, ("protocol_type", "protocol"), "unknown")
        service = _extract_col_value(row, ("service",), "other")
        gt_label = str(row[label_col]).strip() if label_col and pd.notna(row[label_col]) else None

        records.append({
            "row_index": idx,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "protocol": proto,
            "service": service,
            "attack_category": pred_cat if is_confirmed_attack else ("Anomalous Behavior" if ratio >= 1.0 else "Normal"),
            "anomaly_score": score,
            "threshold_used": threshold,
            "classifier_confidence": pred_conf,
            "severity": severity,
            "traffic_class": traffic_class,
            "detection_status": detection_status,
            "ground_truth_label": gt_label,
            "summary": {
                "src_bytes": float(row["src_bytes"]) if "src_bytes" in raw_df.columns and pd.notna(row["src_bytes"]) else None,
                "dst_bytes": float(row["dst_bytes"]) if "dst_bytes" in raw_df.columns and pd.notna(row["dst_bytes"]) else None,
                "flag": str(row["flag"]) if "flag" in raw_df.columns and pd.notna(row["flag"]) else None,
                "ratio_to_threshold": round(ratio, 3),
            },
        })

    return {
        "records": records,
        "threshold_used": threshold,
        "total_flows": len(records),
        "avg_anomaly_score": float(np.mean(errors)),
        "max_anomaly_score": float(np.max(errors)),
        "model_version": meta["version_tag"],
    }
