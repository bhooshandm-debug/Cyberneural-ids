# Final-Year Project Report: Network Attack Detection Using Deep Learning

> **Results note:** Fill in the bracketed fields only after running `main.py train`. No dataset was bundled with this project and no performance result is asserted here.

## Abstract

This project implements an educational network intrusion detection workflow that classifies labeled network-flow records as benign or malicious using a feed-forward artificial neural network. A preprocessing pipeline imputes missing values, scales numerical columns, and one-hot encodes categorical columns. It is fitted on training records only. A stratified training, validation, and test split is used to reduce class-distribution differences between partitions. The trained model is evaluated using accuracy, macro precision, macro recall, macro F1, ROC-AUC, and a confusion matrix. A Streamlit dashboard accepts a feature CSV and displays offline predictions with confidence scores. The system does not capture live packets, and its predictions should be interpreted as decision support. Actual results: [insert metrics produced by the project run].

## 1. Introduction

Networks carry business, personal, and infrastructure traffic and are exposed to misuse and attacks. An intrusion detection system (IDS) examines observed behavior and raises alerts when patterns resemble known malicious activity. This project explores a supervised deep-learning approach using labeled flow records rather than packet payloads.

## 2. Problem statement

Manual inspection of large traffic datasets is slow and difficult. A classifier can learn patterns from labeled examples and prioritize records for analyst review. The challenge is to learn useful patterns without leaking test information, to report errors as well as successes, and to avoid overstating what a dataset model can do in a real network.

## 3. Objectives

1. Build a reproducible CSV preprocessing and training pipeline.
2. Train a compact TensorFlow ANN for binary or multiclass traffic labels.
3. Fit transformations only on training data and preserve them for inference.
4. Measure model quality on a held-out test split using multiple metrics.
5. Provide a guarded dashboard for offline CSV analysis.
6. Document dataset provenance, limitations, and safe interpretation.

## 4. Existing and proposed systems

An existing IDS may rely on signatures or static rules. These can be understandable but may miss patterns not explicitly represented. The proposed project learns a statistical mapping from flow features to dataset labels. It is a supervised benchmark and learning prototype, not a replacement for mature monitoring, incident response, or endpoint/network controls.

## 5. System architecture

```mermaid
flowchart TD
  A[Official labeled flow CSVs] --> B[Inspect columns and labels]
  B --> C[Remove exact duplicates and invalid labels]
  C --> D[Stratified train validation test split]
  D --> E[Fit imputation encoding scaling on train only]
  E --> F[Train ANN with validation early stopping]
  F --> G[Held-out prediction and metrics]
  F --> H[Save Keras model]
  E --> I[Save fitted preprocessor]
  J[Feature-only uploaded CSV] --> K[Validate required schema]
  H --> L[Inference]
  I --> L
  K --> L
  L --> M[Prediction confidence and alert view]
```

## 6. Methodology

1. Load either one CSV or all CSV files in a directory.
2. Strip whitespace from headers, remove exact duplicate records, replace infinities, discard rows without labels, drop common identifier/time columns and all-missing columns.
3. In binary mode, map benign/normal labels to 0 and all remaining labels to 1. In multiclass mode, label-encode the categories.
4. Split into 70% training, 15% validation, and 15% test using stratification.
5. Fit median imputation and standard scaling for numeric features, and most-frequent imputation and one-hot encoding for categorical features on training data only.
6. Compute balanced class weights from training labels only. Train a small dense ANN. Early stopping monitors validation loss and restores the best weights.
7. Calculate metrics using only test rows and save model, preprocessing, metadata, metrics, and charts.

## 7. Dataset description

The recommended dataset is CICIDS2017 from the Canadian Institute for Cybersecurity, University of New Brunswick. Its official page describes labeled CICFlowMeter CSV flow records, benign traffic, and common attack families. Features include flow duration, packet/byte counts and rates, packet lengths, flags, and forward/backward flow statistics. Consult the official dataset and associated paper for definitions and acquisition details. Cite: I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.

The project does not contain the data. Record the exact downloaded files and dataset version in the final report. Dataset label balance, collection environment, duplicated or correlated flows, and possible identifying fields influence evaluation. Remove identifiers and consider time/host-based splits for a stronger generalization study.

## 8. Algorithms

The selected baseline is an ANN for fixed-width tabular features: Dense(128, ReLU), Dropout(0.30), Dense(64, ReLU), Dropout(0.20), and a sigmoid (binary) or softmax (multiclass) output. Adam optimizes binary cross-entropy or sparse categorical cross-entropy. ReLU adds nonlinear capacity; dropout reduces co-adaptation; sigmoid produces a binary score; softmax produces class scores.

CNNs are strongest when local patterns in ordered inputs have meaning, such as signals or images. LSTMs handle ordered sequences. Flow rows here are independent fixed-width tables, so these models add complexity without an inherent sequence or spatial structure. An autoencoder can learn a normal-only reconstruction baseline, but anomaly thresholds and evaluation require careful calibration. The ANN is a practical first model, not a claim of superiority; compare it with simpler ML baselines in future work.

## 9. Implementation

The repository separates preprocessing (`src/preprocessing.py`), modeling and inference (`src/modeling.py`), CLI (`main.py`), and presentation (`dashboard/app.py`). The same saved `ColumnTransformer` is used at inference. CSV files are size-limited, parsed as data, checked for required columns, and never executed. The dashboard reports predictions and labels them as model outputs.

## 10. Results and discussion

**Dataset/files used:** [fill in]

**Run configuration:** [binary/multiclass, max rows, epochs, hardware]

**Held-out test results:** [copy accuracy, macro precision, macro recall, macro F1, ROC-AUC from `models/metrics.json`]

**Confusion matrix:** [insert `models/confusion_matrix.png` and explain each cell]

Discuss whether malicious recall is acceptable, what kinds of false positives occur, how class imbalance affected results, and whether the split reflects deployment. Do not rely on accuracy alone. Training results are dataset- and split-specific and do not guarantee performance on new networks.

## 11. Advantages

- Reproducible preprocessing and model persistence.
- Binary and multiclass training options.
- Validation data supports early stopping; held-out test data supports final measurement.
- Dashboard lets a reviewer inspect predictions without executing uploaded files.
- Multiple metrics expose errors hidden by aggregate accuracy.

## 12. Limitations

- Offline CSV workflow only; no packet capture or production stream processing.
- Trained only on the labels and feature distribution supplied by the user.
- Random row splitting can overestimate performance when records are correlated.
- Current baseline does not automatically balance classes or tune thresholds.
- Confidence values are raw scores and may not be calibrated.
- A dataset detection is not proof of malicious intent; false positives and false negatives are possible.

## 13. Future scope

Use group-aware or chronological splits; compare ANN with logistic regression, random forest, and gradient boosting; apply training-only class weights; tune thresholds for a chosen false-positive/false-negative cost; calibrate probabilities; explain feature contributions; test on a second dataset; and design a separate authorized flow-export pipeline for streaming inference.

## 14. Conclusion

This project demonstrates a complete supervised learning path from labeled flow CSVs to a saved ANN and offline prediction dashboard. It emphasizes train-only preprocessing and measured held-out evaluation. The actual usefulness of the classifier must be judged from metrics produced with a documented dataset and split, and further validation is required before any operational use.

## 15. References

1. Canadian Institute for Cybersecurity, University of New Brunswick, [CICIDS2017 official dataset page](https://www.unb.ca/cic/datasets/ids-2017.html).
2. I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.
3. TensorFlow/Keras documentation: https://www.tensorflow.org/guide/keras
4. Scikit-learn documentation: https://scikit-learn.org/stable/user_guide.html
5. Streamlit documentation: https://docs.streamlit.io/
