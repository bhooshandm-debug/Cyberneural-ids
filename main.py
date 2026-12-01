"""Command-line entry point: python main.py train --data data/raw"""
import argparse
import json
from src.preprocessing import find_label_column, read_dataset


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the CyberNeural network intrusion classifier")
    sub = parser.add_subparsers(dest="command", required=True)
    i = sub.add_parser("inspect", help="Inspect CSV shape, missing values, duplicates, and labels")
    i.add_argument("--data", required=True, help="CSV path or folder containing CSV files")
    i.add_argument("--label", default=None, help="Target column (auto-detected by default)")
    i.add_argument("--max-rows", type=int, default=None, help="Optional uniform sample size for large datasets")
    t = sub.add_parser("train", help="Train and evaluate using a labeled CSV or CSV directory")
    t.add_argument("--data", required=True, help="CSV path or folder containing CSV files")
    t.add_argument("--label", default=None, help="Target column (auto-detected by default)")
    t.add_argument("--mode", choices=("binary", "multiclass"), default="binary")
    t.add_argument("--epochs", type=int, default=20)
    t.add_argument("--batch-size", type=int, default=512)
    t.add_argument("--max-rows", type=int, default=None, help="Optional deterministic sample for a first run")
    t.add_argument("--output", default="models")
    args = parser.parse_args()
    if args.command == "inspect":
        frame = read_dataset(args.data, max_rows=args.max_rows)
        summary = {"rows_loaded": int(len(frame)), "columns": int(len(frame.columns)),
                   "duplicate_rows": int(frame.duplicated().sum()),
                   "missing_values_by_column": frame.isna().sum().sort_values(ascending=False).head(20).astype(int).to_dict(),
                   "column_types": frame.dtypes.astype(str).to_dict()}
        try:
            label = find_label_column(frame, args.label)
            summary["label_column"] = label
            summary["label_counts"] = frame[label].astype("string").str.strip().value_counts(dropna=False).to_dict()
        except ValueError as error:
            summary["label_note"] = str(error)
        print(json.dumps(summary, indent=2, default=str))
    elif args.command == "train":
        from src.modeling import train
        train(args.data, args.output, args.label, args.mode, args.epochs, args.batch_size, args.max_rows)


if __name__ == "__main__":
    main()
