"""Train, evaluate, persist, and use a small tabular ANN for flow classification."""
from __future__ import annotations

import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler, LabelEncoder
from sklearn.utils.class_weight import compute_class_weight

from src.preprocessing import binary_labels, clean_frame, find_label_column, read_dataset


def build_model(input_dim: int, output_dim: int) -> tf.keras.Model:
    """A compact dense ANN is a sensible baseline for fixed-width flow features."""
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(input_dim,)),
        tf.keras.layers.Dense(128, activation="relu"),
        tf.keras.layers.Dropout(0.30),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dropout(0.20),
        tf.keras.layers.Dense(output_dim, activation="sigmoid" if output_dim == 1 else "softmax"),
    ])
    model.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=1e-3),
                  loss="binary_crossentropy" if output_dim == 1 else "sparse_categorical_crossentropy",
                  metrics=["accuracy"])
    return model


def _make_preprocessor(x: pd.DataFrame) -> ColumnTransformer:
    numeric = x.select_dtypes(include=[np.number]).columns.tolist()
    categorical = [c for c in x.columns if c not in numeric]
    num_pipe = Pipeline([("imputer", SimpleImputer(strategy="median")), ("scale", StandardScaler())])
    cat_pipe = Pipeline([("imputer", SimpleImputer(strategy="most_frequent")),
                         ("encode", OneHotEncoder(handle_unknown="ignore", sparse_output=False))])
    return ColumnTransformer([( "numeric", num_pipe, numeric), ("categorical", cat_pipe, categorical)],
                             remainder="drop", verbose_feature_names_out=False)


def train(dataset: str | Path, output_dir: str | Path = "models", label_column: str | None = None,
          mode: str = "binary", epochs: int = 20, batch_size: int = 512, max_rows: int | None = None) -> dict:
    tf.keras.utils.set_random_seed(42)
    raw = read_dataset(dataset, max_rows=max_rows)
    label_column = find_label_column(raw, label_column)
    x, raw_y, cleaning = clean_frame(raw, label_column)
    if mode not in {"binary", "multiclass"}:
        raise ValueError("mode must be 'binary' or 'multiclass'")
    if mode == "binary":
        y = binary_labels(raw_y).to_numpy()
        class_names = ["Benign", "Malicious"]
        if len(np.unique(y)) != 2:
            raise ValueError("Binary training needs at least one benign/normal and one attack label.")
    else:
        encoder = LabelEncoder()
        y = encoder.fit_transform(raw_y)
        class_names = encoder.classes_.tolist()
        if len(class_names) < 2:
            raise ValueError("Training requires at least two distinct classes.")
    counts = np.bincount(y)
    if counts.min() < 7:
        raise ValueError("Each target class needs at least 7 rows for stratified 70/15/15 train/validation/test splits. Use more data or combine very rare labels.")

    # Split raw rows first. The preprocessor is fitted only on train rows.
    x_train, x_rest, y_train, y_rest = train_test_split(x, y, test_size=0.30, random_state=42, stratify=y)
    x_valid, x_test, y_valid, y_test = train_test_split(x_rest, y_rest, test_size=0.50, random_state=42, stratify=y_rest)
    prep = _make_preprocessor(x_train)
    X_train = prep.fit_transform(x_train).astype("float32")
    X_valid = prep.transform(x_valid).astype("float32")
    X_test = prep.transform(x_test).astype("float32")
    out_dim = 1 if mode == "binary" else len(class_names)
    model = build_model(X_train.shape[1], out_dim)
    y_train_fit = y_train.reshape(-1, 1) if mode == "binary" else y_train
    y_valid_fit = y_valid.reshape(-1, 1) if mode == "binary" else y_valid
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    callbacks = [tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=4, restore_best_weights=True),
                 tf.keras.callbacks.CSVLogger(str(out / "training_history.csv"))]
    # Compute weights from training labels only so held-out data cannot affect fitting.
    train_classes = np.unique(y_train)
    weights = compute_class_weight(class_weight="balanced", classes=train_classes, y=y_train)
    class_weight = {int(label): float(weight) for label, weight in zip(train_classes, weights)}
    history = model.fit(X_train, y_train_fit, validation_data=(X_valid, y_valid_fit), epochs=epochs,
                        batch_size=batch_size, callbacks=callbacks, class_weight=class_weight, verbose=2)

    probs = model.predict(X_test, verbose=0)
    if mode == "binary":
        probs_1d = probs.reshape(-1)
        pred = (probs_1d >= 0.5).astype(int)
        auc = float(roc_auc_score(y_test, probs_1d))
    else:
        pred = probs.argmax(axis=1)
        auc = float(roc_auc_score(y_test, probs, multi_class="ovr", average="macro"))
    report = classification_report(y_test, pred, labels=list(range(len(class_names))),
                                   target_names=class_names, output_dict=True, zero_division=0)
    metrics = {"accuracy": float(accuracy_score(y_test, pred)),
               "precision_macro": float(precision_score(y_test, pred, average="macro", zero_division=0)),
               "recall_macro": float(recall_score(y_test, pred, average="macro", zero_division=0)),
               "f1_macro": float(f1_score(y_test, pred, average="macro", zero_division=0)),
               "roc_auc": auc,
               "confusion_matrix": confusion_matrix(y_test, pred, labels=list(range(len(class_names)))).tolist(),
               "class_names": class_names, "classification_report": report,
               "test_rows": int(len(y_test)), "training_rows": int(len(y_train)), "validation_rows": int(len(y_valid))}

    model.save(out / "ids_model.keras")
    joblib.dump(prep, out / "preprocessor.joblib")
    metadata = {"mode": mode, "label_column": label_column, "class_names": class_names,
                "input_columns": list(x.columns), "feature_count_after_encoding": int(X_train.shape[1]),
                "threshold": 0.5, "seed": 42, "class_weight": class_weight,
                "metrics": metrics, "cleaning": cleaning}
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    _save_plots(history.history, metrics, out)
    print(json.dumps({k: metrics[k] for k in ("accuracy", "precision_macro", "recall_macro", "f1_macro", "roc_auc", "test_rows")}, indent=2))
    print(f"Saved model and preprocessing to {out.resolve()}")
    return metadata


def _save_plots(history: dict, metrics: dict, out: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns
    fig, axes = plt.subplots(1, 2, figsize=(11, 4))
    for key in ("accuracy", "val_accuracy"):
        if key in history: axes[0].plot(history[key], label=key)
    axes[0].set(title="Training and validation accuracy", xlabel="Epoch", ylabel="Accuracy"); axes[0].legend()
    for key in ("loss", "val_loss"):
        if key in history: axes[1].plot(history[key], label=key)
    axes[1].set(title="Training and validation loss", xlabel="Epoch", ylabel="Loss"); axes[1].legend()
    fig.tight_layout(); fig.savefig(out / "training_curves.png", dpi=150); plt.close(fig)
    cm = np.asarray(metrics["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(6, 5)); sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=metrics["class_names"], yticklabels=metrics["class_names"], ax=ax)
    ax.set(xlabel="Predicted", ylabel="Actual", title="Test confusion matrix")
    fig.tight_layout(); fig.savefig(out / "confusion_matrix.png", dpi=150); plt.close(fig)
    report = metrics["classification_report"]
    classes = metrics["class_names"]
    score_names = ("precision", "recall", "f1-score")
    scores = [[report[name][score] for score in score_names] for name in classes]
    fig, ax = plt.subplots(figsize=(max(7, len(classes) * 1.1), 4.5))
    locations = np.arange(len(classes)); width = 0.24
    for offset, score in enumerate(score_names):
        ax.bar(locations + (offset - 1) * width, [row[offset] for row in scores], width, label=score)
    ax.set_xticks(locations, classes, rotation=35, ha="right"); ax.set_ylim(0, 1)
    ax.set_ylabel("Score"); ax.set_title("Per-class test scores"); ax.legend()
    fig.tight_layout(); fig.savefig(out / "class_metrics.png", dpi=150); plt.close(fig)


def load_artifacts(model_dir: str | Path = "models") -> tuple[tf.keras.Model, ColumnTransformer, dict]:
    """Load the saved Keras model, fitted preprocessor, and metadata."""
    model_dir = Path(model_dir)
    required = ["ids_model.keras", "preprocessor.joblib", "metadata.json"]
    missing = [f for f in required if not (model_dir / f).is_file()]
    if missing:
        raise FileNotFoundError(f"Trained artifacts missing: {', '.join(missing)}. Run training first.")
    meta = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))
    prep = joblib.load(model_dir / "preprocessor.joblib")
    model = tf.keras.models.load_model(model_dir / "ids_model.keras")
    return model, prep, meta


def predict_frame(
    frame: pd.DataFrame,
    model_dir: str | Path = "models",
    threshold: float | None = None,
    artifacts: tuple[tf.keras.Model, ColumnTransformer, dict] | None = None,
) -> pd.DataFrame:
    model, prep, meta = artifacts if artifacts is not None else load_artifacts(model_dir)
    absent = [c for c in meta["input_columns"] if c not in frame.columns]
    if absent:
        raise ValueError(f"CSV is missing model input columns: {absent}")
    x = frame[meta["input_columns"]].replace([np.inf, -np.inf], np.nan)
    X = prep.transform(x).astype("float32")
    probs = model.predict(X, batch_size=2048, verbose=0)
    names = meta["class_names"]
    active_threshold = meta.get("threshold", 0.5) if threshold is None else float(threshold)
    if meta["mode"] == "binary":
        malicious_prob = probs.reshape(-1)
        pred = (malicious_prob >= active_threshold).astype(int)
        labels = np.where(pred == 0, names[0], names[1])
        confidence = np.where(pred == 1, malicious_prob, 1.0 - malicious_prob)
    else:
        pred = probs.argmax(axis=1); labels = np.asarray(names)[pred]; confidence = probs.max(axis=1)
        malicious_prob = 1.0 - probs[:, 0] if str(names[0]).strip().lower() in {"benign", "normal", "normal."} else probs.max(axis=1)
    result = frame.copy()
    result["prediction"] = labels
    result["confidence"] = confidence.astype(float)
    result["malicious_score"] = malicious_prob.astype(float)
    result["is_malicious"] = ~result["prediction"].astype(str).str.strip().str.lower().isin({"benign", "normal", "normal."})
    result["alert"] = np.where(result["is_malicious"], "REVIEW: predicted malicious", "No attack label predicted")
    return result
