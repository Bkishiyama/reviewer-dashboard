"""
fl_client.py - Flower federated-learning client for ARTEX flow detection.

v2: scales features, balances classes, and trains to convergence each round,
so the global model actually separates attack from benign rather than defaulting
to the majority class.

Each client trains a LogisticRegression on its OWN flows.csv and shares only
model weights with the server - never the raw rows.

Usage: python3 fl_client.py --csv ~/flows.csv --server 127.0.0.1:8080

Deps: pip install "flwr==1.7.0" scikit-learn pandas numpy
"""

import argparse
import os
import warnings

import numpy as np
import pandas as pd
import flwr as fl
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import log_loss, accuracy_score, precision_score, recall_score

FEATURES = ["duration", "packets", "bytes", "pps", "bpp", "priority"]


def load(csv_path):
    df = pd.read_csv(csv_path)
    df = df[df["label"].isin(["benign", "attack"])].copy()
    if df.empty:
        raise SystemExit(f"No benign/attack rows in {csv_path}. "
                         "Run a benign and an attack capture first.")
    X = df[FEATURES].fillna(0.0).to_numpy(dtype=float)
    y = (df["label"] == "attack").astype(int).to_numpy()
    return X, y


def get_params(model):
    if hasattr(model, "coef_"):
        return [model.coef_, model.intercept_]
    return [np.zeros((1, len(FEATURES))), np.zeros((1,))]


def set_params(model, params):
    model.coef_ = params[0]
    model.intercept_ = params[1]
    return model


def init_model():
    # class_weight balances the 130:23 skew; more iterations let it converge;
    # warm_start keeps the weights the server pushes between rounds.
    m = LogisticRegression(max_iter=200, warm_start=True, class_weight="balanced")
    m.classes_ = np.array([0, 1])
    m.coef_ = np.zeros((1, len(FEATURES)))
    m.intercept_ = np.zeros((1,))
    return m


class FlowClient(fl.client.NumPyClient):
    def __init__(self, X, y):
        # scale features so no single column dominates the linear model
        self.scaler = StandardScaler().fit(X)
        self.X = self.scaler.transform(X)
        self.y = y
        self.model = init_model()

    def get_parameters(self, config):
        return get_params(self.model)

    def fit(self, parameters, config):
        set_params(self.model, parameters)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.model.fit(self.X, self.y)
        return get_params(self.model), len(self.X), {}

    def evaluate(self, parameters, config):
        set_params(self.model, parameters)
        pred = self.model.predict(self.X)
        proba = self.model.predict_proba(self.X)
        loss = log_loss(self.y, proba, labels=[0, 1])
        acc = accuracy_score(self.y, pred)
        prec = precision_score(self.y, pred, zero_division=0)
        rec = recall_score(self.y, pred, zero_division=0)
        return float(loss), len(self.X), {"accuracy": float(acc), "precision": float(prec), "recall": float(rec)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="~/flows.csv")
    ap.add_argument("--server", default="127.0.0.1:8080")
    args = ap.parse_args()
    X, y = load(os.path.expanduser(args.csv))
    print(f"loaded {len(X)} flows, {int(y.sum())} attack / {int((1-y).sum())} benign")
    fl.client.start_numpy_client(server_address=args.server, client=FlowClient(X, y))
