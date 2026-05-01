import pandas as pd
from pathlib import Path

# Adjust the file name if needed after you see what's inside the folder.
csv_path = Path("../database/Phishing_Email.csv")

df = pd.read_csv(csv_path)
print(df.columns)
print(df["Email Type"].value_counts())
print(df["Email Text"].isna().sum(), "missing Email Text rows")