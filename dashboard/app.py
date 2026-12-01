"""Interactive SOC-style Streamlit dashboard for CyberNeural-IDS."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st

from src.modeling import load_artifacts, predict_frame

ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = ROOT / "models"
SAMPLE_CSV = ROOT / "test.csv"
MAX_BYTES = 100 * 1024 * 1024

st.set_page_config(
    page_title="CyberNeural IDS — Network Threat Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom SOC / Cybersecurity Dark Styling
st.markdown(
    """
    <style>
    .block-container { padding-top: 1.5rem; padding-bottom: 2rem; }
    .stDeployButton, [data-testid="stAppDeployButton"] { display: none; }
    div[data-testid="stMetric"] {
        background: linear-gradient(145deg, #111827, #162033);
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 14px 18px;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
    }
    div[data-testid="stMetricLabel"] { color: #94a3b8; font-size: 0.85rem; }
    div[data-testid="stMetricValue"] { color: #f8fafc; font-weight: 700; }
    .soc-banner {
        background: linear-gradient(90deg, rgba(14,165,233,0.14), rgba(16,185,129,0.08));
        border: 1px solid rgba(56,189,248,0.3);
        border-radius: 12px;
        padding: 14px 20px;
        margin-bottom: 1.2rem;
    }
    .soc-pill {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 600;
        margin-right: 8px;
    }
    .pill-ready { background: rgba(16,185,129,0.18); color: #34d399; border: 1px solid rgba(16,185,129,0.4); }
    .pill-warn { background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid rgba(245,158,11,0.4); }
    .pill-info { background: rgba(56,189,248,0.18); color: #38bdf8; border: 1px solid rgba(56,189,248,0.4); }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource(show_spinner=False)
def get_cached_artifacts(model_dir_str: str):
    return load_artifacts(model_dir_str)


def _artifacts_ready() -> bool:
    return all((MODEL_DIR / name).exists() for name in ("ids_model.keras", "preprocessor.joblib", "metadata.json"))


def _sample_matches_model(sample_path: Path, model_meta: dict | None) -> bool:
    if not sample_path.exists() or model_meta is None:
        return False
    cols = {str(c).strip() for c in pd.read_csv(sample_path, nrows=0).columns}
    return set(model_meta["input_columns"]).issubset(cols)


def _style_mpl_dark(fig, ax):
    fig.patch.set_facecolor("#0b1120")
    ax.set_facecolor("#111827")
    ax.tick_params(colors="#cbd5e1")
    ax.xaxis.label.set_color("#cbd5e1")
    ax.yaxis.label.set_color("#cbd5e1")
    ax.title.set_color("#f8fafc")
    for spine in ax.spines.values():
        spine.set_color("#334155")


def _parse_arff_stream(stream) -> pd.DataFrame:
    """Parse a Weka ARFF file into a DataFrame by reading @attribute headers and @data rows."""
    import io
    raw_bytes = stream.read()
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
    body = "\n".join(line for line in lines[data_start:] if line.strip() and not line.lstrip().startswith("%"))
    return pd.read_csv(io.StringIO(body), header=None, names=attrs, low_memory=False)


def _read_uploaded_csv(uploaded, model_meta: dict | None = None) -> pd.DataFrame:
    """Read an uploaded CSV, ARFF, TXT, or Parquet file (including headerless NSL-KDD files)."""
    uploaded.seek(0)
    head = uploaded.read(256)
    uploaded.seek(0)
    fname = str(getattr(uploaded, "name", "")).lower()
    if head[:4] == b"PAR1" or fname.endswith(".parquet"):
        return pd.read_parquet(uploaded)
    head_text = head.decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n").lower()
    if fname.endswith(".arff") or head_text.startswith("@relation"):
        return _parse_arff_stream(uploaded)
    df = None
    for kwargs in (
        {"low_memory": False},
        {"low_memory": False, "encoding": "latin-1"},
        {"encoding": "latin-1", "engine": "python", "on_bad_lines": "skip"},
    ):
        try:
            uploaded.seek(0)
            df = pd.read_csv(uploaded, **kwargs)
            break
        except (UnicodeDecodeError, pd.errors.ParserError):
            continue
    if df is None:
        uploaded.seek(0)
        df = pd.read_csv(uploaded, encoding="latin-1", engine="python", on_bad_lines="skip")

    # Auto-detect headerless NSL-KDD files (41 features [+ Label [+ difficulty]])
    if model_meta is not None and len(model_meta.get("input_columns", [])) == 41:
        cols = [str(c).strip() for c in df.columns]
        if (
            "protocol_type" not in cols
            and len(cols) in (41, 42, 43)
            and cols[1].lower() in {"tcp", "udp", "icmp"}
        ):
            names = list(model_meta["input_columns"])
            if len(cols) >= 42:
                names.append("Label")
            if len(cols) == 43:
                names.append("difficulty")
            uploaded.seek(0)
            df = pd.read_csv(uploaded, header=None, names=names, low_memory=False)
            if "difficulty" in df.columns:
                df = df.drop(columns=["difficulty"])
    return df


def _score_dataframe(df: pd.DataFrame, threshold: float | None) -> pd.DataFrame:
    artifacts = get_cached_artifacts(str(MODEL_DIR))
    return predict_frame(df, MODEL_DIR, threshold=threshold, artifacts=artifacts)


artifacts_exist = _artifacts_ready()
meta: dict | None = None
if artifacts_exist:
    meta = json.loads((MODEL_DIR / "metadata.json").read_text(encoding="utf-8"))

# Sidebar
with st.sidebar:
    st.markdown("## 🛡️ CyberNeural IDS")
    st.caption("Deep Learning Network Flow Analyzer")
    page = st.radio(
        "Navigation",
        [
            "🏠 Command Overview",
            "🔍 Traffic Analysis",
            "🚨 Threat Triage",
            "📊 Visual Analytics",
            "🧠 Model & Metrics",
        ],
    )
    st.divider()
    if meta:
        mode = meta["mode"]
        metrics = meta["metrics"]
        st.markdown("**Active Model**")
        st.caption(f"Mode: `{mode.upper()}` · Features: `{len(meta['input_columns'])}`")
        st.caption(f"Test Accuracy: `{metrics['accuracy']:.2%}` · ROC-AUC: `{metrics['roc_auc']:.4f}`")
        threshold = None
        if mode == "binary":
            threshold = st.slider(
                "Alert Decision Threshold",
                min_value=0.10,
                max_value=0.95,
                value=float(meta.get("threshold", 0.50)),
                step=0.05,
                help="Lower threshold catches more attacks (higher recall); higher threshold reduces false alarms.",
            )
    else:
        threshold = None
        st.warning("Model not trained yet.")

    st.divider()
    st.caption("Offline CSV flow analysis. Predictions are decision-support signals, not guaranteed proof of an attack.")

# Header Banner
status_pill = (
    '<span class="soc-pill pill-ready">● MODEL READY</span>'
    if artifacts_exist
    else '<span class="soc-pill pill-warn">● TRAINING REQUIRED</span>'
)
mode_pill = (
    f'<span class="soc-pill pill-info">{meta["mode"].upper()} CLASSIFIER</span>'
    if meta
    else ""
)
st.markdown(
    f"""
    <div class="soc-banner">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <div>
                <h2 style="margin:0;color:#f8fafc;">🛡️ CyberNeural IDS — Network Intrusion Detection</h2>
                <p style="margin:4px 0 0 0;color:#94a3b8;font-size:0.92rem;">
                    Tabular Deep Neural Network for offline network-flow inspection, threat scoring, and triage.
                </p>
            </div>
            <div>{status_pill}{mode_pill}</div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

if not artifacts_exist:
    st.warning(
        "No trained project model found in `models/`. Run `python main.py train --data data/raw` to train and generate `ids_model.keras`, `preprocessor.joblib`, and `metadata.json`."
    )

# ---------------------------------------------------------------------------
# 1. COMMAND OVERVIEW
# ---------------------------------------------------------------------------
if page == "🏠 Command Overview":
    if meta:
        m = meta["metrics"]
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Held-Out Accuracy", f"{m['accuracy']:.2%}")
        c2.metric("Macro F1-Score", f"{m['f1_macro']:.4f}")
        c3.metric("Macro Precision", f"{m['precision_macro']:.4f}")
        c4.metric("Macro Recall", f"{m['recall_macro']:.4f}")
        c5.metric("ROC-AUC", f"{m['roc_auc']:.4f}")

        st.markdown("### Pipeline & Dataset Summary")
        left, right = st.columns([1.3, 1])
        with left:
            st.markdown(
                """
                **End-to-End Architecture:**
                1. **Ingestion & Cleanup:** Normalizes headers, deduplicates exact rows, replaces `±inf`, and drops capture identifiers.
                2. **Leak-Free Partitioning:** Stratified `70%` train / `15%` validation / `15%` held-out test split.
                3. **Train-Only Preprocessing:** Median imputation + `StandardScaler` for numeric features; mode imputation + `OneHotEncoder` for categoricals.
                4. **Neural Classifier:** Dense `128 (ReLU)` → `Dropout(0.30)` → `64 (ReLU)` → `Dropout(0.20)` → Output with class-weighted loss & early stopping.
                """
            )
            cleaning = meta.get("cleaning", {})
            st.info(
                f"Trained on **{m['training_rows']:,}** rows, validated on **{m['validation_rows']:,}**, and evaluated on **{m['test_rows']:,}** held-out test rows "
                f"(after removing **{cleaning.get('duplicates_removed', 0):,}** duplicate rows)."
            )
        with right:
            st.markdown("**Quick Demo**")
            st.write("Run instant inference on the included sample traffic file (`test.csv`) to populate all dashboard views.")
            if _sample_matches_model(SAMPLE_CSV, meta):
                if st.button("⚡ Analyze Included Sample (`test.csv`)", type="primary"):
                    sample_df = pd.read_csv(SAMPLE_CSV, low_memory=False)
                    sample_df.columns = [str(c).strip() for c in sample_df.columns]
                    with st.spinner("Scoring sample network flows..."):
                        res = _score_dataframe(sample_df, threshold)
                    st.session_state["result"] = res
                    st.session_state["source_name"] = "test.csv"
                    st.success(f"Scored {len(res):,} sample flows! Switch to **Traffic Analysis**, **Threat Triage**, or **Visual Analytics** to explore.")
            else:
                st.caption("Upload a flow CSV or Parquet file matching the active model's columns in **Traffic Analysis**.")
    else:
        st.info("Train the model first to view live metrics and run traffic analysis.")

# ---------------------------------------------------------------------------
# 2. TRAFFIC ANALYSIS
# ---------------------------------------------------------------------------
elif page == "🔍 Traffic Analysis":
    st.subheader("Analyze Network Flow CSV")
    col_up, col_demo = st.columns([2, 1])
    with col_up:
        uploaded = st.file_uploader(
            "Upload a CSV, ARFF, TXT (NSL-KDD), or Parquet of network flow features (up to 100 MB)",
            type=["csv", "arff", "parquet", "txt"],
            help="Supports labeled/unlabeled flow CSVs, Weka ARFF files, Parquet files, and headerless NSL-KDD .csv/.txt files.",
        )
    with col_demo:
        if _sample_matches_model(SAMPLE_CSV, meta):
            st.markdown("**Or use sample data**")
            run_sample = st.button("⚡ Load & Score `test.csv`")
        else:
            run_sample = False

    raw_df: pd.DataFrame | None = None
    source_name = ""

    if uploaded is not None:
        if uploaded.size > MAX_BYTES:
            st.error("File exceeds the 100 MB upload limit.")
        else:
            try:
                raw_df = _read_uploaded_csv(uploaded, meta)
                raw_df.columns = [str(c).strip() for c in raw_df.columns]
                source_name = uploaded.name
            except (UnicodeDecodeError, pd.errors.ParserError, OSError, ValueError) as exc:
                st.error(f"Could not parse CSV: {exc}")
    elif run_sample:
        raw_df = pd.read_csv(SAMPLE_CSV, low_memory=False)
        raw_df.columns = [str(c).strip() for c in raw_df.columns]
        source_name = "test.csv"

    if raw_df is not None:
        if raw_df.empty:
            st.error("The CSV has no data rows.")
        elif not artifacts_exist:
            st.error("Train the model before scoring data.")
        else:
            try:
                with st.spinner("Validating schema and running neural inference..."):
                    result = _score_dataframe(raw_df, threshold)
                st.session_state["result"] = result
                st.session_state["source_name"] = source_name
            except (ValueError, FileNotFoundError) as exc:
                st.error(f"Analysis failed: {exc}")

    result = st.session_state.get("result")
    if result is not None:
        src = st.session_state.get("source_name", "uploaded CSV")
        mal_count = int(result["is_malicious"].sum())
        ben_count = len(result) - mal_count
        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Total Flows", f"{len(result):,}")
        k2.metric("Benign Flows", f"{ben_count:,}")
        k3.metric("Malicious Alerts", f"{mal_count:,}")
        k4.metric("Threat Rate", f"{mal_count / max(1, len(result)):.1%}")

        st.caption(f"Showing results for **{src}**")
        f1, f2 = st.columns([1, 1])
        filter_cls = f1.selectbox("Filter by status", ["All", "Malicious only", "Benign only"])
        min_conf = f2.slider("Minimum confidence", 0.0, 1.0, 0.0, 0.05)

        view = result[result["confidence"] >= min_conf]
        if filter_cls == "Malicious only":
            view = view[view["is_malicious"]]
        elif filter_cls == "Benign only":
            view = view[~view["is_malicious"]]

        st.dataframe(view.head(1000), width="stretch")
        st.download_button(
            "⬇️ Download Full Predictions CSV",
            result.to_csv(index=False).encode("utf-8"),
            "ids_predictions.csv",
            "text/csv",
        )

# ---------------------------------------------------------------------------
# 3. THREAT TRIAGE
# ---------------------------------------------------------------------------
elif page == "🚨 Threat Triage":
    st.subheader("Malicious Flow Triage Queue")
    result = st.session_state.get("result")
    if result is None:
        st.info("Upload and analyze a CSV (or load `test.csv`) in **Traffic Analysis** first.")
    else:
        malicious = result[result["is_malicious"]].sort_values("malicious_score", ascending=False)
        crit = int((malicious["malicious_score"] >= 0.90).sum())
        high = int(((malicious["malicious_score"] >= 0.70) & (malicious["malicious_score"] < 0.90)).sum())
        med = int((malicious["malicious_score"] < 0.70).sum())

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Flagged", f"{len(malicious):,}")
        c2.metric("Critical (≥ 0.90)", f"{crit:,}")
        c3.metric("High (0.70–0.89)", f"{high:,}")
        c4.metric("Medium (< 0.70)", f"{med:,}")

        if malicious.empty:
            st.success("No malicious flows detected at the current threshold.")
        else:
            proto_col = next((c for c in ("protocol_type", "Protocol") if c in malicious.columns), None)
            if "service" in malicious.columns or proto_col:
                st.markdown("#### Top Targeted Protocols & Services")
                col_a, col_b = st.columns(2)
                if proto_col:
                    col_a.bar_chart(malicious[proto_col].astype(str).value_counts().head(10))
                if "service" in malicious.columns:
                    col_b.bar_chart(malicious["service"].astype(str).value_counts().head(10))

            st.markdown("#### Flagged Records (Sorted by Threat Score)")
            st.dataframe(malicious.head(500), width="stretch")
            st.download_button(
                "⬇️ Export Malicious Alerts CSV",
                malicious.to_csv(index=False).encode("utf-8"),
                "ids_malicious_alerts.csv",
                "text/csv",
            )

# ---------------------------------------------------------------------------
# 4. VISUAL ANALYTICS
# ---------------------------------------------------------------------------
elif page == "📊 Visual Analytics":
    st.subheader("Traffic & Model Visualizations")
    result = st.session_state.get("result")
    if result is not None:
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**Predicted Class Distribution**")
            st.bar_chart(result["prediction"].value_counts())
        with col2:
            st.markdown("**Benign vs Malicious Share**")
            totals = [int((~result["is_malicious"]).sum()), int(result["is_malicious"].sum())]
            fig, ax = plt.subplots(figsize=(5, 4))
            _style_mpl_dark(fig, ax)
            wedges, texts, autotexts = ax.pie(
                totals,
                labels=["Benign", "Malicious"],
                autopct="%1.1f%%",
                colors=["#10b981", "#ef4444"],
                wedgeprops={"width": 0.45, "edgecolor": "#0b1120"},
                textprops={"color": "#f8fafc"},
            )
            ax.set_title("Traffic Verdict Breakdown")
            st.pyplot(fig)
            plt.close(fig)

        st.markdown("**Malicious Score Distribution**")
        fig, ax = plt.subplots(figsize=(9, 3.2))
        _style_mpl_dark(fig, ax)
        ax.hist(result["malicious_score"], bins=25, color="#38bdf8", edgecolor="#0b1120", alpha=0.9)
        ax.set(xlabel="Predicted Malicious Probability", ylabel="Flow Count", title="Model Threat Score Separation")
        st.pyplot(fig)
        plt.close(fig)

    if artifacts_exist:
        st.divider()
        st.markdown("### Held-Out Test Evaluation Plots")
        plots = [
            ("training_curves.png", "Training & Validation Curves"),
            ("confusion_matrix.png", "Held-Out Test Confusion Matrix"),
            ("class_metrics.png", "Per-Class Precision / Recall / F1"),
        ]
        cols = st.columns(2)
        idx = 0
        for filename, title in plots:
            path = MODEL_DIR / filename
            if path.exists():
                with cols[idx % 2]:
                    st.markdown(f"**{title}**")
                    st.image(str(path), width="stretch")
                idx += 1

    if result is None and not artifacts_exist:
        st.info("Train the model and analyze a CSV to populate charts.")

# ---------------------------------------------------------------------------
# 5. MODEL & METRICS
# ---------------------------------------------------------------------------
elif page == "🧠 Model & Metrics":
    st.subheader("Model Architecture & Held-Out Evaluation")
    if meta:
        m = meta["metrics"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Mode", meta["mode"].upper())
        c2.metric("Input Columns", len(meta["input_columns"]))
        c3.metric("Encoded Features", meta["feature_count_after_encoding"])
        c4.metric("Classes", len(meta["class_names"]))

        st.markdown("**Neural Network Architecture**")
        st.code(
            "Input(encoded_features)\n"
            "  → Dense(128, activation='relu') → Dropout(0.30)\n"
            "  → Dense(64,  activation='relu') → Dropout(0.20)\n"
            f"  → Dense({1 if meta['mode']=='binary' else len(meta['class_names'])}, "
            f"activation={'sigmoid' if meta['mode']=='binary' else 'softmax'})",
            language="text",
        )

        st.markdown("**Per-Class Held-Out Classification Report**")
        report_df = pd.DataFrame(m["classification_report"]).T
        st.dataframe(report_df.round(4), width="stretch")

        with st.expander("View Input Feature Schema & Class Weights"):
            st.write("Input Columns:", meta["input_columns"])
            st.write("Class Weights:", meta.get("class_weight", {}))
    else:
        st.info("No `metadata.json` found. Train the model first.")
