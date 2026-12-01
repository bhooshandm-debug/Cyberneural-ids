"""Load and clean CICIDS-style flow CSV files without fitting on held-out rows."""
from __future__ import annotations

from pathlib import Path
import numpy as np
import pandas as pd

LABEL_CANDIDATES = ("label", " Label", "attack", "target", "class")


def _is_parquet_file(file: Path) -> bool:
    """Detect Parquet files by extension or PAR1 magic header."""
    if file.suffix.lower() == ".parquet":
        return True
    with open(file, "rb") as fh:
        return fh.read(4) == b"PAR1"


def _is_arff_file(file: Path) -> bool:
    """Detect ARFF files by extension or @relation header."""
    if file.suffix.lower() == ".arff":
        return True
    with open(file, "rb") as fh:
        head = fh.read(128).decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n").lower()
        return head.startswith("@relation")


def _read_arff_file(file: Path) -> pd.DataFrame:
    """Parse an ARFF file into a DataFrame."""
    import io
    lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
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
        raise ValueError(f"Invalid ARFF file: {file}")
    body = "\n".join(line for line in lines[data_start:] if line.strip() and not line.lstrip().startswith("%"))
    return pd.read_csv(io.StringIO(body), header=None, names=attrs, low_memory=False)


def _read_csv_flexible(file: Path, **kwargs) -> pd.DataFrame:
    """Read a CSV, ARFF, or Parquet file (including PAR1-encoded .csv exports)."""
    if _is_parquet_file(file):
        return pd.read_parquet(file)
    if _is_arff_file(file):
        return _read_arff_file(file)
    try:
        return pd.read_csv(file, low_memory=False, **kwargs)
    except UnicodeDecodeError:
        return pd.read_csv(file, low_memory=False, encoding="latin-1", **kwargs)


def read_dataset(path: str | Path, max_rows: int | None = None) -> pd.DataFrame:
    """Read a CSV/Parquet file or all CSV/Parquet files in a directory and normalize column names."""
    path = Path(path)
    if path.is_dir():
        files = sorted([*path.glob("*.csv"), *path.glob("*.parquet")])
        if not files:
            raise FileNotFoundError(f"No CSV or Parquet files found in {path}")
    elif path.is_file() and path.suffix.lower() in {".csv", ".parquet"}:
        files = [path]
    else:
        raise FileNotFoundError(f"Expected a CSV/Parquet file or folder: {path}")

    if max_rows is None:
        frame = pd.concat([_read_csv_flexible(f) for f in files], ignore_index=True)
    else:
        if max_rows < 1:
            raise ValueError("max_rows must be a positive integer")
        # Uniform reservoir sampling bounds memory while still reading each chunk.
        # Train/validation/test splitting happens after this input sample.
        rng = np.random.default_rng(42)
        reservoir = pd.DataFrame()
        seen = 0
        chunk_size = max(50_000, min(250_000, max_rows * 2))
        for file in files:
            if _is_parquet_file(file):
                df_p = pd.read_parquet(file)
                chunks = [df_p.iloc[i:i + chunk_size] for i in range(0, len(df_p), chunk_size)]
            else:
                try:
                    chunks = pd.read_csv(file, low_memory=False, chunksize=chunk_size)
                except UnicodeDecodeError:
                    chunks = pd.read_csv(file, low_memory=False, chunksize=chunk_size, encoding="latin-1")
            for chunk in chunks:
                old_count, new_count = seen, len(chunk)
                take = min(max_rows, old_count + new_count)
                old_take = int(rng.hypergeometric(old_count, new_count, take)) if old_count else 0
                new_take = take - old_take
                old_part = (reservoir.iloc[rng.choice(len(reservoir), old_take, replace=False)]
                            if old_take else reservoir.iloc[:0])
                new_part = (chunk.iloc[rng.choice(new_count, new_take, replace=False)]
                            if new_take else chunk.iloc[:0])
                reservoir = pd.concat([old_part, new_part], ignore_index=True)
                seen += new_count
        frame = reservoir

    frame.columns = [str(c).strip() for c in frame.columns]
    frame = frame.loc[:, ~frame.columns.duplicated()]
    if frame.empty:
        raise ValueError("The dataset has no data rows.")
    return frame


def find_label_column(frame: pd.DataFrame, requested: str | None = None) -> str:
    if requested:
        if requested not in frame.columns:
            raise ValueError(f"Label column {requested!r} was not found. Available: {list(frame.columns)}")
        return requested
    lower_map = {str(c).strip().lower(): c for c in frame.columns}
    for candidate in LABEL_CANDIDATES:
        key = candidate.strip().lower()
        if key in lower_map:
            return lower_map[key]
    raise ValueError("Could not find a label column. Expected a column named Label, attack, target, or class.")


def clean_frame(frame: pd.DataFrame, label_column: str) -> tuple[pd.DataFrame, pd.Series, dict]:
    """Remove invalid labels/duplicates and replace infinities before splitting."""
    original_rows = len(frame)
    data = frame.copy()
    data.columns = [str(c).strip() for c in data.columns]
    if label_column not in data.columns:
        label_column = find_label_column(data, label_column)
    data = data.drop_duplicates().reset_index(drop=True)
    duplicate_rows = original_rows - len(data)
    labels = data.pop(label_column).astype("string").str.strip()
    valid = labels.notna() & labels.ne("")
    data, labels = data.loc[valid].reset_index(drop=True), labels.loc[valid].reset_index(drop=True)
    if data.empty:
        raise ValueError("No rows remain after removing missing labels.")
    # Numeric-like values (including numeric values read as text) become numbers;
    # other text remains categorical and is encoded by the fitted pipeline.
    for column in data.columns:
        if not pd.api.types.is_numeric_dtype(data[column]):
            converted = pd.to_numeric(data[column], errors="coerce")
            if converted.notna().sum() >= max(1, int(0.9 * data[column].notna().sum())):
                data[column] = converted
    data = data.replace([np.inf, -np.inf], np.nan)
    # These columns are identifiers/collection metadata rather than generalizable
    # flow behavior and can let a model memorize a particular capture environment.
    identifier_names = {"flowid", "sourceip", "destinationip", "srcip", "dstip",
                        "timestamp", "flowstart", "flowstarttime", "capturetime"}
    identifiers = [c for c in data.columns if "".join(ch for ch in c.lower() if ch.isalnum()) in identifier_names]
    data = data.drop(columns=identifiers)
    # Drop columns that contain no usable values. The train-only imputer handles
    # remaining missing values after the split.
    empty = [c for c in data.columns if data[c].isna().all()]
    data = data.drop(columns=empty)
    if data.shape[1] == 0:
        raise ValueError("No usable feature columns remain.")
    stats = {"rows_after_cleaning": int(len(data)), "duplicates_removed": int(duplicate_rows),
             "rows_with_missing_labels_removed": int(original_rows - duplicate_rows - len(data)),
             "identifier_columns_dropped": identifiers, "all_missing_columns_dropped": empty}
    return data, labels.astype(str), stats


def binary_labels(labels: pd.Series) -> pd.Series:
    """Map benign/normal labels to 0 and all other labels to 1."""
    clean = labels.astype(str).str.strip().str.lower()
    benign = clean.isin({"benign", "normal", "normal.", "0", "benign traffic"})
    return (~benign).astype("int32").rename("target")
