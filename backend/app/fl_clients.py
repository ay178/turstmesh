"""Federated clients built on Flower's NumPyClient API (flwr.client.NumPyClient).
They are driven in-process by the simulation loop (no gRPC server / Ray), which keeps the demo light and deterministic."""
import numpy as np
from flwr.client import NumPyClient

def _sig(z): return 1 / (1 + np.exp(-z))

def apply_attack(d, kind, rng):
    """Controlled attack on a local update (isolated simulation only)."""
    if kind == "scale": return d * 15
    if kind == "sign_flip": return -3 * d
    return d + rng.normal(scale=3 * np.linalg.norm(d), size=d.shape)  # noise

class HonestClient(NumPyClient):
    def __init__(self, code, X, y, lr=0.5, steps=3):
        self.code, self.X, self.y, self.lr, self.steps = code, X, y, lr, steps
    def get_parameters(self, config): return [np.zeros(self.X.shape[1])]
    def fit(self, parameters, config):
        w = parameters[0].copy()
        for _ in range(self.steps): w -= self.lr * self.X.T @ (_sig(self.X @ w) - self.y) / len(self.y)  # local training on private data
        return [w], len(self.y), {}
    def evaluate(self, parameters, config):
        p = np.clip(_sig(self.X @ parameters[0]), 1e-9, 1 - 1e-9)
        return float(-(self.y * np.log(p) + (1 - self.y) * np.log(1 - p)).mean()), len(self.y), {"accuracy": float(((p > .5) == self.y).mean())}

class MaliciousClient(HonestClient):
    """Trains honestly, then tampers with its update before returning it to the server."""
    def __init__(self, *a, attack="scale", rng=None, **k):
        super().__init__(*a, **k); self.attack, self.rng = attack, rng
    def fit(self, parameters, config):
        (w,), n, m = super().fit(parameters, config)
        d = apply_attack(w - parameters[0], self.attack, self.rng)
        return [parameters[0] + d], n, {**m, "attack": self.attack}
