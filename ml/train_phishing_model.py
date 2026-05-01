import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix

# =========================
# CONFIG
# =========================
DATASET_PATH = "./database/Phishing_Email.csv"
MODEL_OUT_PATH = "phishing_tfidf_lr.joblib"

# The Kaggle dataset commonly uses these columns:
TEXT_COL = "Email Text"
LABEL_COL = "Email Type"

# In this dataset, labels are usually strings like:
#   "Phishing Email" and "Safe Email"
# We'll treat "Phishing Email" as the positive class (phishing).
PHISHING_LABEL = "Phishing Email"


def main() -> None:
    # =========================
    # 1) LOAD DATA
    # =========================
    df = pd.read_csv(DATASET_PATH)

    # =========================
    # 2) CLEAN DATA
    # =========================
    # Some rows have missing Email Text (NaN). We drop those rows.
    # This is important because ML vectorizers expect actual text.
    before = len(df)
    df = df.dropna(subset=[TEXT_COL]).copy()
    after = len(df)

    print(f"Loaded rows: {before}")
    print(f"Rows after dropping missing '{TEXT_COL}': {after} (dropped {before - after})")

    # Ensure the text column is a string
    df[TEXT_COL] = df[TEXT_COL].astype(str)

    # Extract features (X) and labels (y)
    X = df[TEXT_COL]
    y = df[LABEL_COL].astype(str)

    # =========================
    # 3) TRAIN/TEST SPLIT
    # =========================
    # We split into train and test sets so we can evaluate on unseen examples.
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42, # makes the split reproducible
        stratify=y, # keeps the class balance (phishing vs not) similar in train and test
    )

    # =========================
    # 4) BUILD A SIMPLE, EXPLAINABLE MODEL
    # =========================
    # We use a Pipeline so training + prediction is one object:
    #
    # Step A: TF-IDF vectorizer
    # - Converts text into numeric features.
    # - Words (and short phrases) become features.
    # - TF-IDF means:
    #   TF (term frequency): how often a word appears in the email
    #   IDF (inverse document frequency): down-weights words that appear in many emails
    #
    # We use ngram_range=(1,2) to include both:
    # - single words (unigrams)
    # - two-word phrases (bigrams)
    #
    # Step B: Logistic Regression classifier
    # - A fast linear classifier.
    # - Works well for text classification with TF-IDF features.
    model = Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            max_features=200_000,   # limit features to keep it fast
            min_df=2,               # ignore very rare terms (appear in <2 emails)
        )),
        ("clf", LogisticRegression(
            max_iter=2000,
            n_jobs=None,            # keep default; may be ignored on some platforms
        )),
    ])

    # =========================
    # 5) TRAIN
    # =========================
    print("\nTraining model...")
    model.fit(X_train, y_train)
    print("Training done.")

    # =========================
    # 6) EVALUATE
    # =========================
    # We evaluate on the test set (unseen data).
    y_pred = model.predict(X_test)

    print("\n=== Classification Report (Test Set) ===")
    # This prints precision/recall/f1 for each class
    print(classification_report(y_test, y_pred))

    print("\n=== Confusion Matrix (rows=true, cols=pred) ===")
    # Confusion matrix helps explain false positives/false negatives
    labels = sorted(y.unique().tolist())
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    print("Labels order:", labels)
    print(cm)

    # =========================
    # 7) SAVE MODEL
    # =========================
    # We save the full pipeline (TF-IDF + classifier) into one file.
    # Later, our ML scanner will load this file and call predict_proba/predict.
    print(f"\nSaving model to: {MODEL_OUT_PATH}")
    joblib.dump(model, MODEL_OUT_PATH)
    print("Saved!")

    # =========================
    # 8) QUICK DEMO: probability on 1 example
    # =========================
    # If the classifier supports predict_proba, we can get a phishing probability.
    example = "Urgent: verify your account now by clicking this link!"
    if hasattr(model, "predict_proba"):
        proba = model.predict_proba([example])[0]
        classes = list(model.classes_)
        phishing_idx = classes.index(PHISHING_LABEL) if PHISHING_LABEL in classes else 1
        print("\nExample text:", example)
        print("Classes:", classes)
        print("Phishing probability:", float(proba[phishing_idx]))


if __name__ == "__main__":
    main()