"""Dataset loading, cleaning, encoding, scaling, and sequence preparation for CNN-LSTM Autoencoder."""
from __future__ import annotations

import io
import math
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

NSL_KDD_41_FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

LABEL_CANDIDATES = ("label", "class", "attack", "target", "attack_cat")
BENIGN_TOKENS = {"benign", "normal", "normal.", "0", "benign traffic"}

NSL_ATTACK_CATEGORIES = {
    "normal": "Normal",
    "normal.": "Normal",
    "benign": "Normal",
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS", "smurf": "DoS",
    "teardrop": "DoS", "apache2": "DoS", "udpstorm": "DoS", "processtable": "DoS",
    "mailbomb": "DoS",
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe", "satan": "Probe",
    "mscan": "Probe", "saint": "Probe",
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L", "multihop": "R2L",
    "phf": "R2L", "spy": "R2L", "warezclient": "R2L", "warezmaster": "R2L",
    "sendmail": "R2L", "named": "R2L", "snmpgetattack": "R2L", "snmpguess": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "worm": "R2L", "httptunnel": "R2L",
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R", "rootkit": "U2R",
    "ps": "U2R", "sqlattack": "U2R", "xterm": "U2R",
}

IDENTIFIER_NORMALIZED = {
    "flowid", "sourceip", "destinationip", "srcip", "dstip",
    "timestamp", "flowstart", "flowstarttime", "capturetime", "id",
}


def map_attack_category(raw_label: str) -> str:
    clean = str(raw_label).strip().lower().rstrip(".")
    if clean in BENIGN_TOKENS:
        return "Normal"
    if clean in NSL_ATTACK_CATEGORIES:
        return NSL_ATTACK_CATEGORIES[clean]
    if "dos" in clean or "flood" in clean:
        return "DoS"
    if "scan" in clean or "probe" in clean:
        return "Probe"
    if "bot" in clean:
        return "Botnet"
    if "brute" in clean or "patator" in clean or "ssh" in clean or "ftp" in clean:
        return "Brute Force"
    if "web" in clean or "sql" in clean or "xss" in clean:
        return "Web Attack"
    return str(raw_label).strip()


def _parse_arff_bytes(raw_bytes: bytes) -> pd.DataFrame:
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    attrs: list[str] = []
    data_start = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("@attribute"):
            rest = stripped[len("@attribute"):].strip()
            if rest.startswith(("'", '"')):
                q = rest[0]
                end = rest.find(q, 1)
                name = rest[1:end] if end > 0 else rest.strip(q)
            else:
                name = rest.split()[0]
            attrs.append(name.strip())
        elif lower.startswith("@data"):
            data_start = idx + 1
            break
    if data_start is None or not attrs:
        raise ValueError("Invalid ARFF file: missing @attribute or @data section.")
    body = "\n".join(
        line for line in lines[data_start:]
        if line.strip() and not line.lstrip().startswith("%")
    )
    return pd.read_csv(io.StringIO(body), header=None, names=attrs, low_memory=False)


def _maybe_apply_nsl_headers(df: pd.DataFrame) -> pd.DataFrame:
    cols = [str(c).strip() for c in df.columns]
    if (
        "protocol_type" not in cols
        and len(cols) in (41, 42, 43)
        and cols[1].lower() in {"tcp", "udp", "icmp"}
    ):
        first_row = list(df.columns)
        # Reconstruct headerless table with the first row preserved as data
        names = list(NSL_KDD_41_FEATURES)
        if len(cols) >= 42:
            names.append("Label")
        if len(cols) == 43:
            names.append("difficulty")
        df_fixed = df.copy()
        df_fixed.columns = names
        top = pd.DataFrame([first_row], columns=names)
        for col in names:
            try:
                top[col] = pd.to_numeric(top[col])
            except (TypeError, ValueError):
                pass
        df_fixed = pd.concat([top, df_fixed], ignore_index=True)
        if "difficulty" in df_fixed.columns:
            df_fixed = df_fixed.drop(columns=["difficulty"])
        return df_fixed
    df.columns = cols
    return df


def load_flow_file(path: str | Path, max_rows: int | None = None) -> pd.DataFrame:
    """Load CSV, ARFF, Parquet (including PAR1-encoded .csv), or headerless NSL-KDD TXT."""
    path = Path(path)
    if path.is_dir():
        files = sorted([
            *path.glob("*.csv"),
            *path.glob("*.parquet"),
            *path.glob("*.arff"),
        ])
        if not files:
            raise FileNotFoundError(f"No CSV, ARFF, or Parquet files found in {path}")
        frames = [load_flow_file(f, max_rows=max_rows) for f in files]
        combined = pd.concat(frames, ignore_index=True)
        if max_rows and len(combined) > max_rows:
            combined = combined.sample(n=max_rows, random_state=42).reset_index(drop=True)
        return combined

    if not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    with open(path, "rb") as fh:
        head = fh.read(256)

    suffix = path.suffix.lower()
    if head[:4] == b"PAR1" or suffix == ".parquet":
        df = pd.read_parquet(path)
    else:
        head_text = head.decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n").lower()
        if suffix == ".arff" or head_text.startswith("@relation"):
            df = _parse_arff_bytes(path.read_bytes())
        else:
            df = None
            for kwargs in (
                {"low_memory": False},
                {"low_memory": False, "encoding": "latin-1"},
                {"encoding": "latin-1", "engine": "python", "on_bad_lines": "skip"},
            ):
                try:
                    df = pd.read_csv(path, **kwargs)
                    break
                except (UnicodeDecodeError, pd.errors.ParserError):
                    continue
            if df is None:
                raise ValueError(f"Could not parse file as CSV: {path.name}")
            df = _maybe_apply_nsl_headers(df)

    df.columns = [str(c).strip() for c in df.columns]
    df = df.loc[:, ~df.columns.duplicated()]
    if df.empty:
        raise ValueError("The dataset contains no rows.")
    if max_rows and len(df) > max_rows:
        df = df.sample(n=max_rows, random_state=42).reset_index(drop=True)
    return df


def find_label_column(df: pd.DataFrame, requested: str | None = None) -> str | None:
    if requested:
        if requested in df.columns:
            return requested
        raise ValueError(f"Requested label column {requested!r} not found.")
    lower_map = {str(c).strip().lower(): c for c in df.columns}
    for candidate in LABEL_CANDIDATES:
        if candidate in lower_map:
            return lower_map[candidate]
    return None


def clean_flow_dataframe(
    df: pd.DataFrame,
    label_column: str | None = None,
    drop_duplicates: bool = True,
) -> tuple[pd.DataFrame, pd.Series | None, dict[str, Any]]:
    """Clean raw flow data without fitting scalers or encoders."""
    original_rows = len(df)
    data = df.copy()
    data.columns = [str(c).strip() for c in data.columns]
    if drop_duplicates:
        data = data.drop_duplicates().reset_index(drop=True)
    duplicates_removed = original_rows - len(data)

    detected_label = find_label_column(data, label_column)
    labels: pd.Series | None = None
    if detected_label is not None:
        labels = data.pop(detected_label).astype("string").str.strip()
        valid = labels.notna() & labels.ne("")
        data = data.loc[valid].reset_index(drop=True)
        labels = labels.loc[valid].reset_index(drop=True).astype(str)

    if data.empty:
        raise ValueError("No valid data rows remain after cleaning.")

    for col in data.columns:
        if not pd.api.types.is_numeric_dtype(data[col]):
            converted = pd.to_numeric(data[col], errors="coerce")
            if converted.notna().sum() >= max(1, int(0.9 * data[col].notna().sum())):
                data[col] = converted

    data = data.replace([np.inf, -np.inf], np.nan)
    identifiers = [
        c for c in data.columns
        if "".join(ch for ch in c.lower() if ch.isalnum()) in IDENTIFIER_NORMALIZED
    ]
    if identifiers:
        data = data.drop(columns=identifiers)

    all_empty = [c for c in data.columns if data[c].isna().all()]
    if all_empty:
        data = data.drop(columns=all_empty)

    if data.shape[1] == 0:
        raise ValueError("No usable feature columns remain after cleanup.")

    stats = {
        "original_rows": int(original_rows),
        "rows_after_cleaning": int(len(data)),
        "duplicates_removed": int(duplicates_removed),
        "label_column": detected_label,
        "identifier_columns_dropped": identifiers,
        "all_missing_columns_dropped": all_empty,
    }
    return data, labels, stats


def binary_targets(labels: pd.Series) -> np.ndarray:
    clean = labels.astype(str).str.strip().str.lower()
    is_benign = clean.isin(BENIGN_TOKENS)
    return (~is_benign).astype("int32").to_numpy()


def build_preprocessor(x_train: pd.DataFrame) -> ColumnTransformer:
    numeric_cols = x_train.select_dtypes(include=[np.number]).columns.tolist()
    categorical_cols = [c for c in x_train.columns if c not in numeric_cols]
    num_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])
    cat_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
    ])
    return ColumnTransformer(
        [("numeric", num_pipe, numeric_cols), ("categorical", cat_pipe, categorical_cols)],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def to_sequences(X: np.ndarray, seq_len: int = 8) -> tuple[np.ndarray, int]:
    """Pad 2D feature matrix and reshape into (samples, seq_len, step_dim) sequences."""
    n_samples, n_features = X.shape
    step_dim = int(math.ceil(n_features / seq_len))
    padded_width = seq_len * step_dim
    if padded_width > n_features:
        pad = np.zeros((n_samples, padded_width - n_features), dtype=np.float32)
        X_padded = np.hstack([X.astype(np.float32), pad])
    else:
        X_padded = X.astype(np.float32)
    return X_padded.reshape(n_samples, seq_len, step_dim), step_dim
