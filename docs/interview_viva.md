# Interview and Viva Preparation

## Two-minute project explanation

“My project is Network Attack Detection Using Deep Learning. It classifies labeled network-flow records as benign or malicious, and it can also classify attack categories if trained in multiclass mode. I use Python, Pandas, Scikit-learn, TensorFlow/Keras, and Streamlit. First, I clean the CSV data and split it into training, validation, and test sets. I fit imputation, one-hot encoding, and scaling using training data only to avoid leakage. Then I train a compact feed-forward ANN with ReLU layers, dropout, and Adam. I evaluate the held-out test predictions with precision, recall, F1, ROC-AUC, and a confusion matrix because accuracy alone can hide missed attacks in imbalanced data. I save both the model and its preprocessing pipeline. The Streamlit dashboard accepts feature CSVs and shows predictions, confidence scores, and suspicious records. This is offline flow analysis, not live packet monitoring. The model is a decision-support prototype and can produce false alarms or miss attacks.”

## Five-minute presentation outline

1. **Motivation:** Network traffic volume makes manual inspection difficult; an IDS can prioritize suspicious records.
2. **Problem:** Learn a useful benign/attack mapping from labeled flow features while measuring mistakes honestly.
3. **Data:** CICIDS2017 provides labeled flow records and multiple attack families. State which files and rows you actually used.
4. **Pipeline:** Clean headers/duplicates/invalid labels; split stratified; fit imputer, encoder, and scaler on training only.
5. **Model:** ANN with 128 and 64 ReLU units, dropout, sigmoid or softmax output, Adam, and appropriate cross-entropy.
6. **Evaluation:** Show actual test metrics and confusion matrix. Explain malicious recall, false positives, and imbalance.
7. **Demo:** Upload a feature-only CSV, show predictions and download output. Note that the dashboard does not sniff packets.
8. **Limitations:** Dataset shift, related-flow leakage risk, class imbalance, uncalibrated scores, and no live monitoring.
9. **Future work:** Time/host-based split, class weighting, threshold tuning, model comparison, second dataset, and separate authorized flow exporter.

## 20 Viva questions and answers

1. **What is an IDS?** A system that examines activity and alerts when it resembles a policy violation or attack.
2. **What is the project's input?** A CSV row containing network-flow features, not raw packet bytes.
3. **What is a flow?** A summary of traffic associated with a communication, often grouped by endpoints, ports, and protocol over an interval.
4. **What does benign mean?** The dataset labels that record as normal; it does not guarantee every real-world behavior is safe.
5. **Why use CICIDS2017?** It offers labeled flow CSVs and multiple common attack categories from a documented research dataset.
6. **What is a label?** The target category the model learns to predict.
7. **Why remove duplicates?** Exact duplicate records can bias training and distort evaluation.
8. **What is data leakage?** Information from validation/test data influences model fitting, producing overly optimistic evaluation.
9. **How do you avoid preprocessing leakage?** Split first; fit the ColumnTransformer on training rows only and transform held-out rows afterward.
10. **Why encode categorical columns?** Neural networks require numeric inputs; one-hot encoding maps categories to indicator features.
11. **Why scale numeric data?** Similar feature scales can make gradient-based optimization more stable.
12. **What is an epoch?** One pass of the training algorithm over all training examples.
13. **What is dropout?** A regularization method that randomly disables some units during training.
14. **Why use ReLU?** It is a simple nonlinear activation that supports efficient training of hidden layers.
15. **What is precision?** Fraction of predicted positives that are true positives.
16. **What is recall?** Fraction of actual positives that the model finds.
17. **Why is accuracy insufficient?** A majority-class predictor can achieve high accuracy while missing rare attacks.
18. **What is a false positive?** Benign traffic incorrectly flagged as malicious.
19. **What is a false negative?** Malicious traffic incorrectly classified as benign.
20. **Does this project monitor a live network?** No. It predicts from uploaded CSV flow records; live capture is outside this implementation.

## 20 Technical interview questions and answers

1. **Why an ANN for this dataset?** Flow rows are fixed-width tabular vectors; a dense model is a direct, understandable baseline.
2. **Why not start with CNN?** Columns do not naturally form spatial neighborhoods like pixels; convolution would impose an arbitrary local structure.
3. **When is an LSTM appropriate?** When examples are ordered time sequences and temporal dependencies are part of the input.
4. **What is an autoencoder?** A network trained to reconstruct its input through a compressed representation; large reconstruction error can indicate unusual data.
5. **Why not use an autoencoder here?** It requires a separate normal-only training and threshold-calibration design; supervised labels support a simpler first classifier.
6. **Why binary cross-entropy?** The binary output is a sigmoid score trained against a 0/1 target.
7. **Why sparse categorical cross-entropy?** Multiclass targets are integer class IDs and the output is a softmax distribution.
8. **What does Adam do?** It adapts gradient step sizes using moving estimates of gradient means and squared gradients.
9. **What is early stopping?** Stop when validation loss no longer improves and restore the best validation checkpoint.
10. **Why stratification?** It preserves approximate class proportions in each split.
11. **What limitation remains with random splitting?** Correlated records from the same host/time period can occur across splits and inflate generalization estimates.
12. **How would you handle imbalance?** Measure per-class recall; try class weights or training-only resampling and preserve an untouched test set.
13. **What is ROC-AUC?** The area under the receiver-operating-characteristic curve; it summarizes ranking across thresholds.
14. **Why macro F1?** It weights class F1 scores equally, making minority-class performance visible.
15. **Why persist preprocessing?** Inference must use the same feature encoding and scaling learned during training.
16. **How are unknown categories handled?** OneHotEncoder with `handle_unknown="ignore"` maps unseen categories without crashing.
17. **How do you prevent uploaded-file execution?** The app parses CSV bytes as data, limits size, checks columns, and never evaluates file content as code.
18. **What does confidence mean?** A raw model output score; unless calibrated, it should not be interpreted as a reliable probability.
19. **How do you pick an alert threshold?** Tune on validation data for an explicit operational cost, then report final performance on held-out test data.
20. **How would you deploy real-time detection?** Build and validate an authorized flow exporter that emits the exact training schema, then add a monitored inference service with latency, drift, privacy, and alert controls.

## Concepts to explain simply

- **ANN:** Connected layers learn weighted combinations of input features.
- **CNN:** Uses shared filters to detect local patterns in structured neighborhoods, commonly images.
- **LSTM:** A recurrent network designed to preserve information across ordered sequences.
- **Autoencoder:** Learns to compress and reconstruct inputs; reconstruction error can flag novelty.
- **Network flow features:** Summaries such as duration, packet/byte counts, rates, packet lengths, and protocol/flag indicators.
- **Why deep learning:** It can learn nonlinear feature interactions, but it is not automatically better than simpler models and needs enough representative data.
- **How this differs from image classification:** Inputs are tabular measurements about network communication, not pixels; there is no natural 2D image grid.
- **Applications:** Alert prioritization, traffic triage, research benchmarking, and security operations decision support.
- **Key limitation:** Dataset performance may not transfer to new networks, attack strategies, or collection processes.
