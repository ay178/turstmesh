"""Controlled federated-learning simulation (numpy logistic regression, 6 clients). Isolated; synthetic data only."""
from dataclasses import dataclass
import numpy as np
from sqlalchemy import select
from .models import *
from . import detectors as D
from .fl_clients import HonestClient, MaliciousClient
from flwr.server.strategy.aggregate import aggregate as fl_aggregate

CODES = [f"CL-0{i}" for i in range(1, 7)]
MAL = "CL-04"

@dataclass
class Config:
    malicious_enabled: bool = True
    attack: str = "scale"          # scale | sign_flip | noise
    attack_start: int = 3
    auto_quarantine: bool = True

def _sig(z): return 1 / (1 + np.exp(-z))

class FLState:
    def __init__(self, seed=42, dim=10):
        self.rng = np.random.default_rng(seed); self.dim = dim; self.round = 0
        tw = self.rng.normal(size=dim)
        def make(n):
            X = self.rng.normal(size=(n, dim)) + self.rng.normal(scale=0.2, size=dim)
            return X, (_sig(X @ tw) > self.rng.random(n)).astype(float)
        self.data = {c: make(200) for c in CODES}; self.test = make(1000); self.w = np.zeros(dim)
    def eval(self):
        X, y = self.test; p = np.clip(_sig(X @ self.w), 1e-9, 1 - 1e-9)
        return float(((p > .5) == y).mean()), float(-(y * np.log(p) + (1 - y) * np.log(1 - p)).mean())

STATE = FLState()
def reset_state(): global STATE; STATE = FLState()

def _telemetry(rng, attacking):
    t = {"latency": rng.normal(40, 4), "jitter": rng.normal(4, .8), "packet_loss": abs(rng.normal(.5, .15)),
         "bandwidth": rng.normal(90, 6), "communication_frequency": rng.normal(10, 1)}
    if attacking:  # simulated metadata only
        t["latency"] += 70; t["communication_frequency"] += 18
    return t

def ensure_clients(db):
    for c in CODES:
        if not db.scalar(select(Client).where(Client.client_code == c)):
            db.add(Client(client_code=c, name=f"Federated Node {c[-2:]}"))
    db.flush()

def audit(db, user, action, rtype, rid, details=None):
    db.add(AuditLog(user=user, action=action, resource_type=rtype, resource_id=str(rid), details=details or {}))

def _alert(db, cl, rnd, atype, score, title, desc, ev):
    if db.scalar(select(SecurityAlert).where(SecurityAlert.client_id == cl.id, SecurityAlert.alert_type == atype,
                                             SecurityAlert.status != "resolved")): return None
    a = SecurityAlert(alert_type=atype, severity=D.severity_of(score), title=title, description=desc,
                      client_id=cl.id, round_id=rnd.id, evidence=ev); db.add(a); db.flush(); return a

def run_round(db, cfg: Config, weights=None):
    st = STATE; ensure_clients(db)
    row = db.get(SimState, 1)  # DB is the source of truth for round counter and global weights
    st.round = row.round_number if row else 0
    st.w = np.array(row.weights) if row else np.zeros(st.dim)
    st.round += 1
    st.rng = np.random.default_rng(1000 + st.round)  # reproducible per round, independent of process history
    rnd = Round(round_number=st.round); db.add(rnd); db.flush()
    cl = {c.client_code: c for c in db.scalars(select(Client))}
    deltas, tel = {}, {}
    results = {}
    for code, (X, y) in st.data.items():
        atk = cfg.malicious_enabled and code == MAL and st.round >= cfg.attack_start
        client = MaliciousClient(code, X, y, attack=cfg.attack, rng=st.rng) if atk else HonestClient(code, X, y)
        params, n, _m = client.fit([st.w.copy()], {})          # Flower NumPyClient.fit
        results[code] = (params, n)
        deltas[code] = params[0] - st.w
        tel[code] = _telemetry(st.rng, atk)
    unit = {k: deltas[k] / (np.linalg.norm(deltas[k]) + 1e-12) for k in CODES}
    rnd.similarity = {"clients": CODES, "matrix": [[round(float(unit[a] @ unit[b]), 4) for b in CODES] for a in CODES]}
    net = D.detect_network(tel)
    hist = [[a.update_norm, abs(a.update_deviation), a.cosine_similarity] for a in db.scalars(select(ModelUpdateAnalysis))]
    upd = D.detect_updates(deltas, hist)
    flagged = {c for c in CODES if upd[c]["flag"] or net[c][0] >= 25}
    # coordination from recent flagged history
    past = {}
    for a in db.scalars(select(ModelUpdateAnalysis).where(ModelUpdateAnalysis.anomaly_flag == True)):
        past.setdefault(a.round_id, set()).add(a.client_id)
    id2code = {c.id: k for k, c in cl.items()}
    for ev in db.scalars(select(NetworkEvent).where(NetworkEvent.anomaly_flag == True)):
        past.setdefault(ev.round_id, set()).add(ev.client_id)
    for code in CODES:
        c = cl[code]; c.last_seen = now()
        db.add(NetworkEvent(client_id=c.id, round_id=rnd.id, anomaly_score=net[code][0], anomaly_flag=net[code][0] >= 25,
                            details=net[code][1], **tel[code]))
        u = upd[code]
        db.add(ModelUpdateAnalysis(client_id=c.id, round_id=rnd.id, update_norm=u["norm"], update_deviation=u["z"],
                                   cosine_similarity=u["cos"], isolation_score=u["iso"], anomaly_score=u["score"],
                                   anomaly_flag=u["flag"], detection_reason=u["reason"]))
    db.flush()
    for code in CODES:
        c = cl[code]; u = upd[code]
        prev = db.scalars(select(TrustAssessment).where(TrustAssessment.client_id == c.id).order_by(TrustAssessment.id.desc()).limit(5)).all()
        hist_risk = float(np.mean([p.overall_risk for p in prev])) if prev else 0.0
        upd_risk = 0.6 * u["score"] + 0.4 * (prev[0].update_risk if prev else 0.0)
        # coordination: recent shared flagged rounds with another client
        recent = [r for r in range(max(1, st.round - 4), st.round + 1)]
        rid2no = {r.id: r.round_number for r in db.scalars(select(Round))}
        shared = 0
        for rid, cs in {**past, rnd.id: flagged | {cl[k].id for k in flagged}}.items():
            ids = {cl[k].id for k in flagged} if rid == rnd.id else cs
            if c.id in ids and len(ids) > 1 and rid2no.get(rid, 0) in recent: shared += 1
        coord = min(100.0, shared * 25.0)
        t = D.compute_trust(net[code][0], upd_risk, hist_risk, coord, weights)
        prev_level = c.risk_level
        expl = (f"net={net[code][0]:.0f}, update={upd_risk:.0f}, hist={hist_risk:.0f}, coord={coord:.0f} "
                f"(initial engineering weights; relative indicator, not a probability). {u['reason']}")
        db.add(TrustAssessment(client_id=c.id, round_id=rnd.id, network_risk=net[code][0], update_risk=upd_risk,
                               historical_risk=hist_risk, coordination_risk=coord, explanation=expl, **t))
        c.trust_score, c.risk_score, c.risk_level = t["trust_score"], t["overall_risk"], t["risk_level"]
        if u["flag"]:
            _alert(db, c, rnd, "Model Update Anomaly", u["score"], f"Suspicious model update from {code}", u["reason"],
                   {"method": "robust z-score + cosine + isolation forest", "observed": u["norm"], "baseline": u["median_norm"],
                    "deviation": u["z"], "cosine": u["cos"], "round": st.round})
        if net[code][0] >= 25:
            _alert(db, c, rnd, "Network Anomaly", net[code][0], f"Network anomaly on {code}",
                   "; ".join(d["reason"] for d in net[code][1]), {"metrics": net[code][1], "round": st.round})
        if t["risk_level"] in ("high", "critical") and prev_level not in ("high", "critical"):
            a = _alert(db, c, rnd, "Trust Score Degradation", t["overall_risk"], f"Trust degraded for {code}", expl, {"assessment": t})
            if cfg.auto_quarantine and c.status != "quarantined":
                quarantine(db, c, "auto-policy: risk reached high/critical", "system", a)
    part = [k for k in CODES if cl[k].status != "quarantined"]
    if part: st.w = fl_aggregate([results[k] for k in part])[0]   # Flower FedAvg over non-quarantined clients
    rnd.global_accuracy, rnd.global_loss = st.eval()
    rnd.participating_clients, rnd.excluded_clients = part, [k for k in CODES if k not in part]
    rnd.status, rnd.completed_at = "completed", now()
    if row: row.round_number, row.weights = st.round, st.w.tolist()
    else: db.add(SimState(id=1, round_number=st.round, weights=st.w.tolist()))
    db.commit(); return rnd

def quarantine(db, client, reason, user, alert=None):
    client.status = "quarantined"
    db.add(MitigationAction(client_id=client.id, alert_id=alert.id if alert else None, action_type="quarantine",
                            reason=reason, initiated_by=user))
    audit(db, user, "quarantine", "client", client.client_code, {"reason": reason})

def restore(db, client, user):
    client.status = "active"
    for m in db.scalars(select(MitigationAction).where(MitigationAction.client_id == client.id, MitigationAction.status == "active")):
        m.status, m.restored_at = "restored", now()
    audit(db, user, "restore", "client", client.client_code)


def reset_simulation_data(db):
    """Delete all simulated data (users and generated reports are kept). Order respects foreign keys."""
    for m in (AlertNote, SimState, InvestigationNote, Investigation, AuditLog, MitigationAction, SecurityAlert,
              TrustAssessment, ModelUpdateAnalysis, NetworkEvent, Round, Client):
        db.query(m).delete()
    reset_state()
