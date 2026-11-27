"""Network + model-update anomaly detectors, trust engine, coordination analysis.
Trust/risk scores are RELATIVE indicators, not probabilities. Weights are an initial engineering choice."""
import numpy as np
from sklearn.ensemble import IsolationForest

WEIGHTS = {"network": 0.25, "update": 0.40, "historical": 0.20, "coordination": 0.15}
THRESHOLDS = {"medium": 30, "high": 60, "critical": 80}

def risk_level(r):
    return "critical" if r >= THRESHOLDS["critical"] else "high" if r >= THRESHOLDS["high"] else "medium" if r >= THRESHOLDS["medium"] else "low"

def severity_of(score):
    return risk_level(score)

# ---------- network ----------
# metric: (sigma floor, direction) ; direction 1 = only high is bad, 0 = both
NET_METRICS = {"latency": (5.0, 1), "jitter": (1.0, 1), "packet_loss": (0.2, 1),
               "bandwidth": (8.0, 0), "communication_frequency": (1.5, 1)}

def detect_network(tel):
    """tel: {code: {metric: value}} -> {code: (score, details)}. Baseline = peer median (robust z)."""
    out = {c: [0.0, []] for c in tel}
    for m, (floor, direction) in NET_METRICS.items():
        vals = np.array([t[m] for t in tel.values()])
        med = np.median(vals); mad = np.median(np.abs(vals - med)) * 1.4826
        sigma = max(mad, floor)
        for c, t in tel.items():
            z = (t[m] - med) / sigma
            z = z if direction else abs(z)
            if z >= 3:
                out[c][0] = max(out[c][0], min(100.0, (z - 2) / 4 * 100))
                out[c][1].append({"metric": m, "observed": round(t[m], 2), "baseline": round(float(med), 2),
                                  "deviation": round(float(z), 2),
                                  "reason": f"{m} {t[m]:.1f} is {z:.1f} robust deviations from peer median {med:.1f}"})
    return {c: (v[0], v[1]) for c, v in out.items()}

# ---------- model updates ----------
def detect_updates(deltas, history=None):
    """deltas: {code: np.ndarray}. history: array of past [norm, dev, cos] rows for Isolation Forest."""
    codes = list(deltas)
    norms = np.array([np.linalg.norm(deltas[c]) for c in codes])
    med_norm = np.median(norms); sigma = max(np.median(np.abs(norms - med_norm)) * 1.4826, 0.1 * med_norm, 1e-9)
    med_vec = np.median(np.stack([deltas[c] for c in codes]), axis=0)
    feats = []
    res = {}
    for c, n in zip(codes, norms):
        d = deltas[c]
        cos = float(d @ med_vec / (np.linalg.norm(d) * np.linalg.norm(med_vec) + 1e-12))
        z = float((n - med_norm) / sigma)
        feats.append([float(n), abs(z), cos])
        res[c] = {"norm": float(n), "z": z, "cos": cos, "median_norm": float(med_norm)}
    iso = {c: 0.0 for c in codes}
    hist = np.array(history) if history is not None and len(history) else np.empty((0, 3))
    allf = np.vstack([hist, np.array(feats)])
    if len(allf) >= 24:
        model = IsolationForest(n_estimators=100, random_state=0).fit(allf)
        sc = -model.decision_function(np.array(feats))
        for c, s in zip(codes, sc): iso[c] = float(np.clip(s * 200, 0, 100))
    for c in codes:
        r = res[c]
        z_part = min(100.0, max(0.0, (abs(r["z"]) - 2) / 4 * 100))
        cos_part = min(100.0, max(0.0, (0.5 - r["cos"]) / 1.5 * 100))
        score = min(100.0, max(z_part, cos_part) + 0.3 * iso[c] * (1 if max(z_part, cos_part) > 0 else 0))
        reasons = []
        if z_part > 0:
            reasons.append(f"Client {c} submitted an update whose norm ({r['norm']:.2f}) deviated {abs(r['z']):.1f} robust "
                           f"deviations from the participant median ({r['median_norm']:.2f}); statistical deviation, not proof of malice.")
        if cos_part > 0:
            reasons.append(f"Update direction had cosine similarity {r['cos']:.2f} with the median update (peers are typically high).")
        if iso[c] > 50 and reasons: reasons.append(f"Isolation Forest also rated the update as isolated ({iso[c]:.0f}).")
        r.update(score=score, iso=iso[c], flag=score >= 50, reason=" ".join(reasons) or "within baseline")
    return res

# ---------- trust ----------
def compute_trust(net, upd, hist, coord, weights=None):
    w = weights or WEIGHTS
    risk = w["network"] * net + w["update"] * upd + w["historical"] * hist + w["coordination"] * coord
    risk = float(np.clip(risk, 0, 100))
    return {"overall_risk": round(risk, 2), "trust_score": round(100 - risk, 2), "risk_level": risk_level(risk)}

def validate_weights(w):
    if set(w) != set(WEIGHTS) or any(v < 0 for v in w.values()) or abs(sum(w.values()) - 1) > 1e-6:
        raise ValueError("weights must have keys network/update/historical/coordination, be >=0 and sum to 1")

# ---------- coordination ----------
def coordination_edges(flags_by_round):
    """flags_by_round: {round_no: set(codes flagged)} -> edges for pairs flagged together. Labelled 'potential', never 'confirmed'."""
    pairs = {}
    for rn, codes in flags_by_round.items():
        cs = sorted(codes)
        for i in range(len(cs)):
            for j in range(i + 1, len(cs)):
                pairs.setdefault((cs[i], cs[j]), []).append(rn)
    return [{"source": a, "target": b, "label": "Correlated Anomaly", "rounds": rs,
             "reason": f"{a} and {b} were both flagged in {len(rs)} common round(s); correlation alone is insufficient to conclude collusion.",
             "label_strength": "Potential Coordination" if len(rs) >= 3 else "Correlated Anomaly"} for (a, b), rs in pairs.items()]
