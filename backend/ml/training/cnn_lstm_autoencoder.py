"""CNN-LSTM Autoencoder training and anomaly threshold calibration."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from ml.evaluation.evaluator import evaluate_autoencoder
from ml.preprocessing.pipeline import (
    binary_targets,
    build_preprocessor,
    clean_flow_dataframe,
    load_flow_file,
    map_attack_category,
    to_sequences,
)

SEQ_LEN = 8


def build_cnn_lstm_autoencoder(seq_len: int, step_dim: int) -> tf.keras.Model:
    """Build a 1D-CNN + LSTM Autoencoder for sequential flow reconstruction."""
    inputs = tf.keras.layers.Input(shape=(seq_len, step_dim), name="flow_sequence")
    x = tf.keras.layers.Conv1D(32, kernel_size=3, padding="same", activation="relu")(inputs)
    x = tf.keras.layers.MaxPooling1D(pool_size=2)(x)
    x = tf.keras.layers.Conv1D(16, kernel_size=3, padding="same", activation="relu")(x)
    encoded = tf.keras.layers.LSTM(32, return_sequences=False, name="latent_bottleneck")(x)

    decoded = tf.keras.layers.RepeatVector(seq_len)(encoded)
    decoded = tf.keras.layers.LSTM(32, return_sequences=True)(decoded)
    decoded = tf.keras.layers.Conv1D(16, kernel_size=3, padding="same", activation="relu")(decoded)
    outputs = tf.keras.layers.TimeDistributed(tf.keras.layers.Dense(step_dim))(decoded)

    model = tf.keras.Model(inputs=inputs, outputs=outputs, name="cnn_lstm_autoencoder")
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=1e-3),
        loss="mse",
    )
    return model


def compute_reconstruction_error(model: tf.keras.Model, X_seq: np.ndarray, batch_size: int = 1024) -> np.ndarray:
    reconstructed = model.predict(X_seq, batch_size=batch_size, verbose=0)
    return np.mean(np.square(X_seq - reconstructed), axis=(1, 2)).astype(np.float64)


def train_cnn_lstm_pipeline(
    dataset_path: str | Path,
    output_dir: str | Path,
    version_tag: str | None = None,
    epochs: int = 15,
    batch_size: int = 256,
    max_rows: int | None = 120_000,
    label_column: str | None = None,
) -> dict[str, Any]:
    """Run full preprocessing, CNN-LSTM Autoencoder training, threshold calibration, and evaluation."""
    tf.keras.utils.set_random_seed(42)
    raw_df = load_flow_file(dataset_path, max_rows=max_rows)
    X_df, raw_labels, cleaning_stats = clean_flow_dataframe(raw_df, label_column=label_column)

    has_labels = raw_labels is not None
    if has_labels:
        y_bin = binary_targets(raw_labels)
        categories = raw_labels.map(map_attack_category)
        strat = y_bin if np.bincount(y_bin).min() >= 7 else None
        X_train, X_rest, y_train, y_rest, cat_train, cat_rest = train_test_split(
            X_df, y_bin, categories, test_size=0.30, random_state=42, stratify=strat
        )
        strat_rest = y_rest if np.bincount(y_rest).min() >= 3 else None
        X_val, X_test, y_val, y_test, cat_val, cat_test = train_test_split(
            X_rest, y_rest, cat_rest, test_size=0.50, random_state=42, stratify=strat_rest
        )
    else:
        X_train, X_rest = train_test_split(X_df, test_size=0.30, random_state=42)
        X_val, X_test = train_test_split(X_rest, test_size=0.50, random_state=42)
        y_train = np.zeros(len(X_train), dtype=np.int32)
        y_val = np.zeros(len(X_val), dtype=np.int32)
        y_test = np.zeros(len(X_test), dtype=np.int32)
        cat_train = pd.Series(["Normal"] * len(X_train))
        cat_test = pd.Series(["Normal"] * len(X_test))

    prep = build_preprocessor(X_train)
    X_train_scaled = np.clip(prep.fit_transform(X_train).astype(np.float32), -10.0, 10.0)
    X_val_scaled = np.clip(prep.transform(X_val).astype(np.float32), -10.0, 10.0)
    X_test_scaled = np.clip(prep.transform(X_test).astype(np.float32), -10.0, 10.0)

    X_train_seq, step_dim = to_sequences(X_train_scaled, seq_len=SEQ_LEN)
    X_val_seq, _ = to_sequences(X_val_scaled, seq_len=SEQ_LEN)
    X_test_seq, _ = to_sequences(X_test_scaled, seq_len=SEQ_LEN)

    # Train Autoencoder exclusively on normal traffic so anomalies produce higher reconstruction error
    normal_train_mask = y_train == 0
    normal_val_mask = y_val == 0
    X_train_ae = X_train_seq[normal_train_mask] if normal_train_mask.sum() >= 20 else X_train_seq
    X_val_ae = X_val_seq[normal_val_mask] if normal_val_mask.sum() >= 10 else X_val_seq

    model = build_cnn_lstm_autoencoder(SEQ_LEN, step_dim)
    callbacks = [
        tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=4, restore_best_weights=True),
    ]
    history = model.fit(
        X_train_ae,
        X_train_ae,
        validation_data=(X_val_ae, X_val_ae),
        epochs=epochs,
        batch_size=batch_size,
        callbacks=callbacks,
        verbose=2,
    )

    # Determine anomaly threshold from validation data
    val_normal_errors = compute_reconstruction_error(model, X_val_ae)
    val_mean = float(np.mean(val_normal_errors))
    val_std = float(np.std(val_normal_errors))
    # Default unsupervised threshold: 95th percentile of benign validation reconstruction error
    threshold = float(np.percentile(val_normal_errors, 95))

    # Calibrate threshold against labeled validation split when both classes are present
    if has_labels and len(np.unique(y_val)) == 2:
        val_all_errors = compute_reconstruction_error(model, X_val_seq)
        candidates = np.quantile(val_all_errors, np.linspace(0.20, 0.96, 40))
        best_f1 = -1.0
        best_thr = threshold
        for cand in candidates:
            preds = (val_all_errors >= cand).astype(int)
            tp = int(((preds == 1) & (y_val == 1)).sum())
            fp = int(((preds == 1) & (y_val == 0)).sum())
            fn = int(((preds == 0) & (y_val == 1)).sum())
            prec = tp / max(1, tp + fp)
            rec = tp / max(1, tp + fn)
            f1 = (2 * prec * rec) / max(1e-9, prec + rec)
            if f1 > best_f1:
                best_f1 = f1
                best_thr = float(cand)
        threshold = best_thr

    # Auxiliary supervised category classifier for confirmed attack-type identification
    category_clf = None
    category_classes: list[str] = []
    if has_labels and len(cat_train.unique()) >= 2:
        category_clf = RandomForestClassifier(
            n_estimators=80,
            max_depth=18,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        category_clf.fit(X_train_scaled, cat_train.to_numpy())
        category_classes = [str(c) for c in category_clf.classes_]

    # Evaluate on held-out test set
    test_errors = compute_reconstruction_error(model, X_test_seq)
    eval_metrics = evaluate_autoencoder(
        test_errors=test_errors,
        threshold=threshold,
        y_test=y_test if has_labels and len(np.unique(y_test)) == 2 else None,
        history=history.history,
        X_test_scaled=X_test_scaled,
        cat_test=cat_test.to_numpy() if category_clf is not None else None,
        category_clf=category_clf,
    )

    tag = version_tag or f"v-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    artifact_dir = Path(output_dir) / tag
    artifact_dir.mkdir(parents=True, exist_ok=True)

    model.save(artifact_dir / "cnn_lstm_ae.keras")
    joblib.dump(prep, artifact_dir / "preprocessor.joblib")
    if category_clf is not None:
        joblib.dump(category_clf, artifact_dir / "category_clf.joblib")

    metadata = {
        "version_tag": tag,
        "architecture": "CNN-LSTM Autoencoder",
        "seq_len": SEQ_LEN,
        "step_dim": int(step_dim),
        "input_columns": list(X_df.columns),
        "encoded_features": int(X_train_scaled.shape[1]),
        "anomaly_threshold": float(threshold),
        "val_mean_error": val_mean,
        "val_std_error": val_std,
        "has_category_classifier": category_clf is not None,
        "category_classes": category_classes,
        "cleaning": cleaning_stats,
        "training_rows": int(len(X_train)),
        "normal_ae_training_rows": int(len(X_train_ae)),
        "validation_rows": int(len(X_val)),
        "test_rows": int(len(X_test)),
        "metrics": eval_metrics,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    (artifact_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (artifact_dir / "metrics.json").write_text(json.dumps(eval_metrics, indent=2), encoding="utf-8")
    return {"artifact_dir": str(artifact_dir), "metadata": metadata}
