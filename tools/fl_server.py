"""
fl_server.py - Flower federated-learning server (FedAvg) for ARTEX detection.

Start this first, then start N clients (fl_client.py). The server averages the
clients' LogisticRegression weights each round and reports aggregate accuracy.

Usage: python3 fl_server.py --rounds 5 --min-clients 2

Deps: pip install "flwr==1.7.0" scikit-learn numpy
"""

import argparse
import flwr as fl


def weighted_metrics(metrics):
    # metrics: list of (num_examples, {"accuracy":.., "precision":.., "recall":..})
    total = sum(n for n, _ in metrics)
    if total == 0:
        return {"accuracy": 0.0}
    keys = metrics[0][1].keys()
    return {k: sum(n * m[k] for n, m in metrics) / total for k in keys}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--min-clients", type=int, default=2)
    ap.add_argument("--address", default="0.0.0.0:8080")
    args = ap.parse_args()

    strategy = fl.server.strategy.FedAvg(
        min_fit_clients=args.min_clients, min_evaluate_clients=args.min_clients,
        min_available_clients=args.min_clients, evaluate_metrics_aggregation_fn=weighted_metrics,
    )

    fl.server.start_server(
        server_address=args.address, config=fl.server.ServerConfig(num_rounds=args.rounds), strategy=strategy,
    )
