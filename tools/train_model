"""
train_model.py - train the ARTEX flow detector with an honest train/test split
and save it for the defender controller to use.

Reads ~/flows.csv (benign + attack rows from flow_monitor.py), trains a scaled,
class-balanced LogisticRegression on 70% of the data, reports metrics on the
held-out 30%, and saves model + scaler to ~/artex_model.joblib.

Usage: python3 train_model.py --csv ~/flows.csv --out ~/artex_model.joblib

Deps: pip install scikit-learn pandas numpy joblib   (joblib ships with sklearn)
"""

import argparse
import os

import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

FEATURES = ["duration", "packets", "bytes", "pps", "bpp", "priority"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="~/flows.csv")
    ap.add_argument("--out", default="~/artex_model.joblib")
    ap.add_argument("--threshold", type=float, default=0.5,
                    help="attack probability cutoff the defender will use")
    args = ap.parse_args()

    df = pd.read_csv(os.path.expanduser(args.csv))
    df = df[df["label"].isin(["benign", "attack"])].copy()
    X = df[FEATURES].fillna(0.0).to_numpy(dtype=float)
    y = (df["label"] == "attack").astype(int).to_numpy()
    print(f"dataset: {len(y)} flows, {int(y.sum())} attack / {int((1-y).sum())} benign")

    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=0)

    scaler = StandardScaler().fit(Xtr)
    # RandomForest (nonlinear) handles the bimodal-benign / middle-band-attack
    # split that a linear model cannot. Scaling is kept (harmless for trees) so
    # the defender's feature pipeline is identical.
    clf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                 random_state=0)
    clf.fit(scaler.transform(Xtr), ytr)

    pred = clf.predict(scaler.transform(Xte))
    print("\n--- held-out test metrics (honest) ---")
    print(classification_report(yte, pred, target_names=["benign", "attack"], zero_division=0))
    print("confusion matrix [rows=true, cols=pred] (benign, attack):")
    print(confusion_matrix(yte, pred))

    joblib.dump({"model": clf, "scaler": scaler, "features": FEATURES, "threshold": args.threshold},
                os.path.expanduser(args.out))
    print(f"\nsaved model -> {args.out} (threshold={args.threshold})")


if __name__ == "__main__":
    main()
