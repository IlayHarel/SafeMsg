# ML Folder

This folder contains scripts and artifacts for training and inspecting the phishing text classifier used by the server.

## What is here

- `database/Phishing_Email.csv`  
  Main dataset (email text + label) from [Kaggle](https://www.kaggle.com/datasets/subhajournal/phishingemails/data).

- `install_database/install_database.py`  
  Downloads the dataset from Kaggle using `kagglehub`.

- `install_database/database-sanity-check.py`  
  Quick check that dataset columns and label distribution look correct. **Run from `ml/install_database/`** (it reads `../database/Phishing_Email.csv`).

- `train_phishing_model.py`  
  Trains a TF-IDF + Logistic Regression model and saves **`phishing_tfidf_lr.joblib` in the current working directory**. **Run from `ml/`** so the dataset path `./database/Phishing_Email.csv` and the output file land next to this README (where `TextClassifierScanner` expects `ml/phishing_tfidf_lr.joblib`).

- `inspect_top_phishing_terms.py`  
  Loads the trained model and extracts top suspicious words/phrases by coefficient.
  Output files are written to `out/`. **Run from `ml/`** (model path `./phishing_tfidf_lr.joblib`).

## Quick flow

From the project root:

```bash
pip install -r requirements.txt
```

Download dataset (works from project root):

```bash
python ml/install_database/install_database.py
```

Sanity-check dataset (working directory must be `ml/install_database`):

```bash
cd ml/install_database
python database-sanity-check.py
```

Train model (working directory must be `ml/`):

```bash
cd ml
python train_phishing_model.py
```

Inspect top terms (working directory must be `ml/`):

```bash
cd ml
python inspect_top_phishing_terms.py
```

## How server uses this

`TextClassifierScanner` in the server loads `ml/phishing_tfidf_lr.joblib`.  
If the file is missing or invalid, the scanner disables itself and the rest of the server still works.
