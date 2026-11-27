import os, hashlib, secrets, jwt
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, Field
from sqlalchemy import select, func, text, Integer
from sqlalchemy.orm import Session
from . import simulation as S, detectors as D
from .runner import RUNNER
from collections import deque
from fastapi import Request
import time as _time
from .db import engine, get_db, SessionLocal
from .models import *

if os.getenv("AUTO_CREATE_TABLES", "true").lower() == "true":  # dev/tests; Docker uses Alembic migrations instead
    Base.metadata.create_all(engine)
SECRET = os.getenv("JWT_SECRET") or secrets.token_hex(32)  # set JWT_SECRET in prod so tokens survive restarts
app = FastAPI(title="TRUSTMESH AI API", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","),
                   allow_methods=["*"], allow_headers=["*"])
oauth = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
P = "/api/v1"
CFG = {"weights": dict(D.WEIGHTS)}

def hash_pw(p, salt=None):
    salt = salt or secrets.token_hex(16)
    return f"{salt}${hashlib.pbkdf2_hmac('sha256', p.encode(), salt.encode(), 200_000).hex()}"
def check_pw(p, h):
    salt, _ = h.split("$"); return secrets.compare_digest(hash_pw(p, salt), h)

def current_user(tok: str = Depends(oauth), db: Session = Depends(get_db)) -> User:
    try: name = jwt.decode(tok, SECRET, algorithms=["HS256"])["sub"]
    except Exception: raise HTTPException(401, "Invalid or expired token")
    u = db.scalar(select(User).where(User.username == name))
    if not u: raise HTTPException(401, "Unknown user")
    return u

def admin_only(u: User = Depends(current_user)) -> User:
    if u.role != "admin": raise HTTPException(403, "Admin role required")
    return u

_FAILS: dict[str, deque] = {}
MAX_FAILS, WINDOW = 5, 300  # 5 failed logins per 5 minutes per (client IP, username)
def _limited(key):
    q = _FAILS.setdefault(key, deque()); now_ = _time.time()
    while q and now_ - q[0] > WINDOW: q.popleft()
    return len(q) >= MAX_FAILS

class Reg(BaseModel):
    username: str = Field(min_length=3, max_length=64); email: str; password: str = Field(min_length=8)
class Login(BaseModel):
    username: str; password: str

@app.post(f"{P}/auth/register", status_code=201)
def register(b: Reg, db: Session = Depends(get_db)):
    if db.scalar(select(User).where((User.username == b.username) | (User.email == b.email))): raise HTTPException(409, "User exists")
    first = db.scalar(select(func.count(User.id))) == 0
    if not first and os.getenv("ALLOW_REGISTRATION", "true").lower() != "true":
        raise HTTPException(403, "Registration is disabled")  # the very first user can always register
    db.add(User(username=b.username, email=b.email, password_hash=hash_pw(b.password), role="admin" if first else "analyst")); db.commit()
    return {"username": b.username}

@app.post(f"{P}/auth/login")
def login(b: Login, request: Request, db: Session = Depends(get_db)):
    key = f"{request.client.host if request.client else '?'}|{b.username}"
    if _limited(key): raise HTTPException(429, "Too many failed attempts. Try again in a few minutes.")
    u = db.scalar(select(User).where(User.username == b.username))
    if not u or not check_pw(b.password, u.password_hash):
        _FAILS.setdefault(key, deque()).append(_time.time()); raise HTTPException(401, "Bad credentials")
    _FAILS.pop(key, None)
    tok = jwt.encode({"sub": u.username, "exp": datetime.now(timezone.utc) + timedelta(hours=8)}, SECRET)
    return {"access_token": tok, "token_type": "bearer"}

@app.get(f"{P}/auth/me")
def me(u: User = Depends(current_user)): return {"username": u.username, "email": u.email, "role": u.role}

@app.get(f"{P}/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("select 1")); return {"status": "ok", "database": "ok"}

def cdict(c):
    return {"id": c.id, "client_code": c.client_code, "name": c.name, "status": c.status, "trust_score": c.trust_score,
            "risk_score": c.risk_score, "risk_level": c.risk_level, "last_seen": c.last_seen}
def get_client(db, code):
    c = db.scalar(select(Client).where(Client.client_code == code))
    if not c: raise HTTPException(404, "Client not found")
    return c

@app.get(f"{P}/clients")
def clients(search: str = "", risk_level: str | None = None, skip: int = 0, limit: int = Query(50, le=200),
            db: Session = Depends(get_db), _: User = Depends(current_user)):
    q = select(Client).where(Client.client_code.ilike(f"%{search}%"))
    if risk_level: q = q.where(Client.risk_level == risk_level)
    return [cdict(c) for c in db.scalars(q.order_by(Client.client_code).offset(skip).limit(limit))]

@app.get(f"{P}/clients/{{code}}")
def client_detail(code: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    c = get_client(db, code)
    ta = db.scalars(select(TrustAssessment).where(TrustAssessment.client_id == c.id).order_by(TrustAssessment.id)).all()
    return {**cdict(c), "history": [{"round_id": t.round_id, "trust_score": t.trust_score, "overall_risk": t.overall_risk,
            "network_risk": t.network_risk, "update_risk": t.update_risk, "historical_risk": t.historical_risk,
            "coordination_risk": t.coordination_risk, "explanation": t.explanation} for t in ta]}

class Mit(BaseModel):
    reason: str = Field(min_length=3); confirm: bool

@app.post(f"{P}/clients/{{code}}/quarantine")
def q_client(code: str, b: Mit, db: Session = Depends(get_db), u: User = Depends(current_user)):
    if not b.confirm: raise HTTPException(400, "Confirmation required")
    c = get_client(db, code)
    if c.status == "quarantined": raise HTTPException(409, "Already quarantined")
    S.quarantine(db, c, b.reason, u.username); db.commit(); return cdict(c)

@app.post(f"{P}/clients/{{code}}/restore")
def r_client(code: str, db: Session = Depends(get_db), u: User = Depends(current_user)):
    c = get_client(db, code)
    if c.status != "quarantined": raise HTTPException(409, "Client is not quarantined")
    S.restore(db, c, u.username); db.commit(); return cdict(c)

class SimReq(BaseModel):
    rounds: int = Field(10, ge=1, le=100); malicious_enabled: bool = True
    attack: str = Field("scale", pattern="^(scale|sign_flip|noise)$"); attack_start: int = Field(3, ge=1)
    auto_quarantine: bool = True
    background: bool = False  # run in a background thread so it can be paused / resumed / stopped
    delay_seconds: float = Field(0, ge=0, le=10)

def _busy():
    if RUNNER.active: raise HTTPException(409, "A background simulation is active; stop it first")

@app.post(f"{P}/simulation/start")
def sim_start(b: SimReq, db: Session = Depends(get_db), u: User = Depends(current_user)):
    _busy()
    cfg = S.Config(b.malicious_enabled, b.attack, b.attack_start, b.auto_quarantine)
    if b.background:
        RUNNER.start(cfg, b.rounds, b.delay_seconds, dict(CFG["weights"]))
        S.audit(db, u.username, "simulation_start_background", "simulation", "-", b.model_dump()); db.commit()
        return sim_status(db, u)
    for _ in range(b.rounds): S.run_round(db, cfg, CFG["weights"])
    S.audit(db, u.username, "simulation_run", "simulation", "-", b.model_dump()); db.commit()
    return sim_status(db, u)

@app.post(f"{P}/simulation/step")
def sim_step(b: SimReq, db: Session = Depends(get_db), _: User = Depends(current_user)):
    _busy()
    S.run_round(db, S.Config(b.malicious_enabled, b.attack, b.attack_start, b.auto_quarantine), CFG["weights"])
    return sim_status(db, _)

@app.get(f"{P}/simulation/status")
def sim_status(db: Session = Depends(get_db), _: User = Depends(current_user)):
    r = db.scalar(select(Round).order_by(Round.round_number.desc()))
    return {"runner": RUNNER.info(), "current_round": r.round_number if r else 0, "global_accuracy": r.global_accuracy if r else None,
            "global_loss": r.global_loss if r else None}

@app.post(f"{P}/simulation/reset")
def sim_reset(db: Session = Depends(get_db), u: User = Depends(admin_only)):
    _busy()
    S.reset_simulation_data(db)
    S.audit(db, u.username, "simulation_reset", "simulation", "-"); db.commit(); return {"status": "reset"}

@app.get(f"{P}/rounds")
def rounds(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [{"round_number": r.round_number, "status": r.status, "global_accuracy": r.global_accuracy, "global_loss": r.global_loss,
             "participating_clients": r.participating_clients, "excluded_clients": r.excluded_clients,
             "alerts": db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.round_id == r.id))}
            for r in db.scalars(select(Round).order_by(Round.round_number))]

def adict(a, db):
    c = db.get(Client, a.client_id)
    return {"id": a.id, "alert_type": a.alert_type, "severity": a.severity, "title": a.title, "description": a.description,
            "client": c.client_code if c else None, "round_id": a.round_id, "status": a.status, "evidence": a.evidence,
            "created_at": a.created_at, "acknowledged_at": a.acknowledged_at, "resolved_at": a.resolved_at}

@app.get(f"{P}/alerts")
def alerts(status: str | None = None, severity: str | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    q = select(SecurityAlert).order_by(SecurityAlert.id.desc())
    if status: q = q.where(SecurityAlert.status == status)
    if severity: q = q.where(SecurityAlert.severity == severity)
    return [adict(a, db) for a in db.scalars(q)]

ORDER = ["open", "acknowledged", "investigating", "resolved"]
class St(BaseModel):
    status: str = Field(pattern="^(acknowledged|investigating|resolved)$")

@app.patch(f"{P}/alerts/{{aid}}/status")
def alert_status(aid: int, b: St, db: Session = Depends(get_db), u: User = Depends(current_user)):
    a = db.get(SecurityAlert, aid)
    if not a: raise HTTPException(404, "Alert not found")
    if ORDER.index(b.status) != ORDER.index(a.status) + 1: raise HTTPException(409, f"Invalid transition {a.status} -> {b.status}")
    a.status = b.status
    if b.status == "acknowledged": a.acknowledged_at = now()
    if b.status == "resolved": a.resolved_at = now()
    S.audit(db, u.username, "alert_status", "alert", aid, {"to": b.status}); db.commit(); return adict(a, db)

@app.get(f"{P}/trust/clients")
def trust(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [cdict(c) for c in db.scalars(select(Client).order_by(Client.trust_score))]

@app.get(f"{P}/network/anomalies")
def net_anoms(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [{"client": db.get(Client, e.client_id).client_code, "round_id": e.round_id, "score": e.anomaly_score, "details": e.details}
            for e in db.scalars(select(NetworkEvent).where(NetworkEvent.anomaly_flag == True))]

@app.get(f"{P}/model/anomalies")
def model_anoms(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [{"client": db.get(Client, m.client_id).client_code, "round_id": m.round_id, "update_norm": m.update_norm,
             "deviation": m.update_deviation, "cosine": m.cosine_similarity, "score": m.anomaly_score, "explanation": m.detection_reason}
            for m in db.scalars(select(ModelUpdateAnalysis).where(ModelUpdateAnalysis.anomaly_flag == True))]

@app.get(f"{P}/coordination/graph")
def graph(db: Session = Depends(get_db), _: User = Depends(current_user)):
    rn = {r.id: r.round_number for r in db.scalars(select(Round))}; code = {c.id: c.client_code for c in db.scalars(select(Client))}
    fl = {}
    for m in db.scalars(select(ModelUpdateAnalysis).where(ModelUpdateAnalysis.anomaly_flag == True)): fl.setdefault(rn[m.round_id], set()).add(code[m.client_id])
    for e in db.scalars(select(NetworkEvent).where(NetworkEvent.anomaly_flag == True)): fl.setdefault(rn[e.round_id], set()).add(code[e.client_id])
    return {"nodes": [{"id": c.client_code, "risk_level": c.risk_level, "risk_score": c.risk_score} for c in db.scalars(select(Client))],
            "edges": D.coordination_edges(fl)}

@app.get(f"{P}/dashboard/overview")
def overview(db: Session = Depends(get_db), _: User = Depends(current_user)):
    cs = db.scalars(select(Client)).all()
    cnt = lambda m, *w: db.scalar(select(func.count(m.id)).where(*w))
    return {"total_clients": len(cs), "active_clients": sum(c.status == "active" for c in cs),
            "suspicious_clients": sum(c.risk_level in ("medium", "high", "critical") for c in cs),
            "critical_alerts": cnt(SecurityAlert, SecurityAlert.severity == "critical"),
            "average_trust_score": round(sum(c.trust_score for c in cs) / len(cs), 2) if cs else None,
            "network_anomalies": cnt(NetworkEvent, NetworkEvent.anomaly_flag == True),
            "mitigated_threats": cnt(MitigationAction), "rounds_completed": cnt(Round, Round.status == "completed")}

@app.get(f"{P}/settings/trust-weights")
def get_w(_: User = Depends(current_user)): return CFG["weights"]
@app.put(f"{P}/settings/trust-weights")
def put_w(w: dict[str, float], u: User = Depends(admin_only), db: Session = Depends(get_db)):
    try: D.validate_weights(w)
    except ValueError as e: raise HTTPException(422, str(e))
    CFG["weights"] = w; save_setting(db, "trust_weights", w); S.audit(db, u.username, "weights_update", "settings", "weights", w); db.commit(); return w

@app.get(f"{P}/audit")
def audit_log(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [{"user": a.user, "action": a.action, "resource": f"{a.resource_type}:{a.resource_id}", "details": a.details, "timestamp": a.timestamp}
            for a in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200))]

# ---------------- Phase 3: network, model analysis, clusters ----------------
def _maps(db):
    return ({c.id: c.client_code for c in db.scalars(select(Client))}, {r.id: r.round_number for r in db.scalars(select(Round))})

@app.get(f"{P}/network/events")
def net_events(client: str | None = None, round_number: int | None = None, limit: int = Query(500, le=2000),
               db: Session = Depends(get_db), _: User = Depends(current_user)):
    code, rn = _maps(db); q = select(NetworkEvent).order_by(NetworkEvent.id)
    if client: q = q.where(NetworkEvent.client_id == get_client(db, client).id)
    if round_number is not None:
        r = db.scalar(select(Round).where(Round.round_number == round_number))
        q = q.where(NetworkEvent.round_id == (r.id if r else -1))
    return [{"client": code[e.client_id], "round": rn[e.round_id], "latency": e.latency, "jitter": e.jitter, "packet_loss": e.packet_loss,
             "bandwidth": e.bandwidth, "communication_frequency": e.communication_frequency, "anomaly_score": e.anomaly_score,
             "anomaly_flag": e.anomaly_flag, "details": e.details} for e in db.scalars(q.limit(limit))]

@app.get(f"{P}/network/metrics")
def net_metrics(db: Session = Depends(get_db), _: User = Depends(current_user)):
    code, _r = _maps(db); out = []
    for cid, k in code.items():
        row = db.execute(select(func.avg(NetworkEvent.latency), func.avg(NetworkEvent.jitter), func.avg(NetworkEvent.packet_loss),
                                func.avg(NetworkEvent.bandwidth), func.avg(NetworkEvent.communication_frequency), func.count(NetworkEvent.id),
                                func.sum(func.cast(NetworkEvent.anomaly_flag, Integer)))
                         .where(NetworkEvent.client_id == cid)).one()
        out.append({"client": k, "avg_latency": row[0], "avg_jitter": row[1], "avg_packet_loss": row[2], "avg_bandwidth": row[3],
                    "avg_comm_frequency": row[4], "samples": row[5], "anomalies": int(row[6] or 0)})
    return sorted(out, key=lambda x: x["client"])

@app.get(f"{P}/model/updates")
def model_updates(client: str | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    code, rn = _maps(db); q = select(ModelUpdateAnalysis).order_by(ModelUpdateAnalysis.id)
    if client: q = q.where(ModelUpdateAnalysis.client_id == get_client(db, client).id)
    return [{"client": code[m.client_id], "round": rn[m.round_id], "update_norm": m.update_norm, "deviation": m.update_deviation,
             "cosine": m.cosine_similarity, "isolation_score": m.isolation_score, "anomaly_score": m.anomaly_score,
             "anomaly_flag": m.anomaly_flag, "explanation": m.detection_reason} for m in db.scalars(q)]

@app.get(f"{P}/model/metrics")
def model_metrics(db: Session = Depends(get_db), _: User = Depends(current_user)):
    sus = {}
    for m in db.scalars(select(ModelUpdateAnalysis).where(ModelUpdateAnalysis.anomaly_flag == True)): sus[m.round_id] = sus.get(m.round_id, 0) + 1
    rounds_ = db.scalars(select(Round).where(Round.status == "completed").order_by(Round.round_number)).all()
    n = len(S.CODES)
    return {"rounds": [{"round": r.round_number, "accuracy": r.global_accuracy, "loss": r.global_loss, "suspicious_updates": sus.get(r.id, 0),
                        "acceptance_rate": len(r.participating_clients) / n} for r in rounds_],
            "total_suspicious_updates": sum(sus.values())}

@app.get(f"{P}/coordination/clusters")
def clusters(min_shared_rounds: int = 1, db: Session = Depends(get_db), user: User = Depends(current_user)):
    g = graph(db, user); parent = {n["id"]: n["id"] for n in g["nodes"]}
    def find(x):
        while parent[x] != x: parent[x] = parent[parent[x]]; x = parent[x]
        return x
    es = [e for e in g["edges"] if len(e["rounds"]) >= min_shared_rounds]
    for e in es: parent[find(e["source"])] = find(e["target"])
    groups = {}
    for n in parent: groups.setdefault(find(n), []).append(n)
    return [{"members": sorted(m), "label": "Suspicious Cluster (potential coordination, unconfirmed)",
             "evidence": [e for e in es if e["source"] in m]} for m in groups.values() if len(m) > 1]

# ---------------- Phase 4: forensics, reports, settings ----------------
import io, csv, json, sys, platform
from xml.sax.saxutils import escape
from fastapi.responses import Response

def build_timeline(db, client=None, event_type=None, severity=None, limit=500):
    code, rn = _maps(db); rts = {r.id: r.started_at for r in db.scalars(select(Round))}; ev = []
    for a in db.scalars(select(SecurityAlert)):
        ev.append({"timestamp": a.created_at, "type": "alert", "severity": a.severity, "client": code.get(a.client_id), "round": rn.get(a.round_id),
                   "title": a.title, "detail": a.description, "ref": {"alert_id": a.id}})
    for e in db.scalars(select(NetworkEvent).where(NetworkEvent.anomaly_flag == True)):
        ev.append({"timestamp": e.timestamp, "type": "network", "severity": D.risk_level(e.anomaly_score), "client": code.get(e.client_id), "round": rn.get(e.round_id),
                   "title": "Network anomaly", "detail": "; ".join(d["reason"] for d in (e.details or [])), "ref": {"round": rn.get(e.round_id)}})
    for m in db.scalars(select(ModelUpdateAnalysis).where(ModelUpdateAnalysis.anomaly_flag == True)):
        ev.append({"timestamp": rts.get(m.round_id), "type": "model_update", "severity": D.risk_level(m.anomaly_score), "client": code.get(m.client_id), "round": rn.get(m.round_id),
                   "title": "Suspicious model update", "detail": m.detection_reason, "ref": {"round": rn.get(m.round_id)}})
    for m in db.scalars(select(MitigationAction)):
        ev.append({"timestamp": m.initiated_at, "type": "mitigation", "severity": "medium", "client": code.get(m.client_id), "round": None,
                   "title": f"{m.action_type} ({m.status})", "detail": f"{m.reason} — by {m.initiated_by}", "ref": {"alert_id": m.alert_id}})
    last = {}
    for t in db.scalars(select(TrustAssessment).order_by(TrustAssessment.id)):
        if t.client_id in last and last[t.client_id] != t.risk_level:
            ev.append({"timestamp": t.created_at, "type": "trust_change", "severity": t.risk_level, "client": code.get(t.client_id), "round": rn.get(t.round_id),
                       "title": f"Risk level {last[t.client_id]} → {t.risk_level}", "detail": t.explanation, "ref": {"round": rn.get(t.round_id)}})
        last[t.client_id] = t.risk_level
    ev = [e for e in ev if (not client or e["client"] == client) and (not event_type or e["type"] == event_type) and (not severity or e["severity"] == severity)]
    ev.sort(key=lambda e: (e["timestamp"] is not None, e["timestamp"]), reverse=True)
    return ev[:limit]

@app.get(f"{P}/forensics/timeline")
def f_timeline(client: str | None = None, event_type: str | None = None, severity: str | None = None,
               db: Session = Depends(get_db), _: User = Depends(current_user)):
    return build_timeline(db, client, event_type, severity)

class InvIn(BaseModel):
    title: str = Field(min_length=3, max_length=200); severity: str = Field("medium", pattern="^(low|medium|high|critical)$")
    client: str | None = None; alert_ids: list[int] = []
class NoteIn(BaseModel):
    content: str = Field(min_length=1, max_length=4000)

def inv_dict(i, db):
    c = db.get(Client, i.client_id) if i.client_id else None
    return {"id": i.id, "title": i.title, "status": i.status, "severity": i.severity, "client": c.client_code if c else None,
            "alert_ids": i.alert_ids, "assigned_user": i.assigned_user, "created_at": i.created_at, "updated_at": i.updated_at}

@app.post(f"{P}/forensics/investigations", status_code=201)
def inv_create(b: InvIn, db: Session = Depends(get_db), u: User = Depends(current_user)):
    cid = get_client(db, b.client).id if b.client else None
    for a in b.alert_ids:
        if not db.get(SecurityAlert, a): raise HTTPException(404, f"Alert {a} not found")
    i = Investigation(title=b.title, severity=b.severity, client_id=cid, alert_ids=b.alert_ids, assigned_user=u.username)
    db.add(i); db.flush(); S.audit(db, u.username, "investigation_create", "investigation", i.id, {"title": b.title}); db.commit()
    return inv_dict(i, db)

@app.get(f"{P}/forensics/investigations")
def inv_list(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [inv_dict(i, db) for i in db.scalars(select(Investigation).order_by(Investigation.id.desc()))]

@app.get(f"{P}/forensics/investigations/{{iid}}")
def inv_detail(iid: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    i = db.get(Investigation, iid)
    if not i: raise HTTPException(404, "Investigation not found")
    d = inv_dict(i, db)
    notes = db.scalars(select(InvestigationNote).where(InvestigationNote.investigation_id == iid).order_by(InvestigationNote.id)).all()
    d["notes"] = [{"user": n.user, "content": n.content, "created_at": n.created_at} for n in notes]
    d["timeline"] = build_timeline(db, client=d["client"])
    return d

@app.post(f"{P}/forensics/investigations/{{iid}}/notes", status_code=201)
def inv_note(iid: int, b: NoteIn, db: Session = Depends(get_db), u: User = Depends(current_user)):
    i = db.get(Investigation, iid)
    if not i: raise HTTPException(404, "Investigation not found")
    db.add(InvestigationNote(investigation_id=iid, user=u.username, content=b.content)); i.updated_at = now()
    S.audit(db, u.username, "investigation_note", "investigation", iid); db.commit(); return {"ok": True}

class InvSt(BaseModel):
    status: str = Field(pattern="^(in_progress|closed)$")
@app.patch(f"{P}/forensics/investigations/{{iid}}/status")
def inv_status(iid: int, b: InvSt, db: Session = Depends(get_db), u: User = Depends(current_user)):
    i = db.get(Investigation, iid)
    if not i: raise HTTPException(404, "Investigation not found")
    order = ["open", "in_progress", "closed"]
    if order.index(b.status) != order.index(i.status) + 1: raise HTTPException(409, f"Invalid transition {i.status} -> {b.status}")
    i.status = b.status; S.audit(db, u.username, "investigation_status", "investigation", iid, {"to": b.status}); db.commit(); return inv_dict(i, db)

# ---- reports ----
REPORT_TYPES = {"security_summary": "Security Summary Report", "client_trust": "Client Trust Report", "network_anomaly": "Network Anomaly Report",
                "model_anomaly": "Model Update Anomaly Report", "training_round": "Training Round Report",
                "forensic_investigation": "Forensic Investigation Report", "mitigation_history": "Mitigation History Report"}
CAVEAT = "Trust and risk scores are relative indicators, not probabilities. Flagged updates are statistical outliers, not proof of malicious intent. Coordination findings are potential, not confirmed."

def build_report(db, rtype):
    code, rn = _maps(db); cl = db.scalars(select(Client).order_by(Client.client_code)).all()
    alerts_ = db.scalars(select(SecurityAlert).order_by(SecurityAlert.id)).all()
    nets = db.scalars(select(NetworkEvent).where(NetworkEvent.anomaly_flag == True)).all()
    mods = db.scalars(select(ModelUpdateAnalysis).where(ModelUpdateAnalysis.anomaly_flag == True)).all()
    mits = db.scalars(select(MitigationAction).order_by(MitigationAction.id)).all()
    sev = {s: sum(a.severity == s for a in alerts_) for s in ["low", "medium", "high", "critical"]}
    risky = [c for c in cl if c.risk_level in ("high", "critical")]
    base = {"low_alerts": sev["low"], "medium_alerts": sev["medium"], "high_alerts": sev["high"], "critical_alerts": sev["critical"]}
    T = {}
    T["clients"] = {"heading": "Clients", "columns": ["Client", "Status", "Trust", "Risk", "Level"],
                    "rows": [[c.client_code, c.status, round(c.trust_score, 1), round(c.risk_score, 1), c.risk_level] for c in cl]}
    T["alerts"] = {"heading": "Security alerts", "columns": ["ID", "Type", "Severity", "Client", "Round", "Status", "Title"],
                   "rows": [[a.id, a.alert_type, a.severity, code.get(a.client_id), rn.get(a.round_id), a.status, a.title] for a in alerts_]}
    T["net"] = {"heading": "Network anomalies", "columns": ["Client", "Round", "Metric", "Observed", "Baseline", "Deviation", "Reason"],
                "rows": [[code[e.client_id], rn[e.round_id], d["metric"], d["observed"], d["baseline"], d["deviation"], d["reason"]] for e in nets for d in (e.details or [])]}
    T["mod"] = {"heading": "Suspicious model updates", "columns": ["Client", "Round", "Norm", "Deviation z", "Cosine", "Score", "Explanation"],
                "rows": [[code[m.client_id], rn[m.round_id], round(m.update_norm, 3), round(m.update_deviation, 2), round(m.cosine_similarity, 3), round(m.anomaly_score, 1), m.detection_reason] for m in mods]}
    T["rounds"] = {"heading": "Training rounds", "columns": ["Round", "Status", "Accuracy", "Loss", "Participants", "Excluded"],
                   "rows": [[r.round_number, r.status, round(r.global_accuracy or 0, 4), round(r.global_loss or 0, 4), len(r.participating_clients or []), ", ".join(r.excluded_clients or []) or "-"]
                            for r in db.scalars(select(Round).order_by(Round.round_number))]}
    T["mit"] = {"heading": "Mitigation actions", "columns": ["ID", "Client", "Action", "Reason", "Status", "Initiated", "Restored", "By"],
                "rows": [[m.id, code.get(m.client_id), m.action_type, m.reason, m.status, str(m.initiated_at)[:19], str(m.restored_at)[:19] if m.restored_at else "-", m.initiated_by] for m in mits]}
    invs = db.scalars(select(Investigation).order_by(Investigation.id)).all()
    T["inv"] = {"heading": "Investigations", "columns": ["ID", "Title", "Status", "Severity", "Client", "Alerts", "Notes"],
                "rows": [[i.id, i.title, i.status, i.severity, inv_dict(i, db)["client"] or "-", ", ".join(map(str, i.alert_ids or [])) or "-",
                          " | ".join(n.content for n in db.scalars(select(InvestigationNote).where(InvestigationNote.investigation_id == i.id))) or "-"] for i in invs]}
    top = f" Highest relative risk: {max(cl, key=lambda c: c.risk_score).client_code} ({max(c.risk_score for c in cl):.1f})." if cl and max(c.risk_score for c in cl) > 0 else ""
    findings = [f"{c.client_code}: relative risk {c.risk_score:.1f} ({c.risk_level}), status {c.status}." for c in risky] or ["No client is currently rated high or critical."]
    spec = {
        "security_summary": ({**base, "clients": len(cl), "quarantined": sum(c.status == "quarantined" for c in cl), "network_anomalies": len(nets), "suspicious_updates": len(mods), "mitigations": len(mits)},
                             f"{len(alerts_)} alerts, {len(nets)} flagged network events and {len(mods)} suspicious updates recorded across {len(cl)} clients.{top}", ["clients", "alerts", "mit"]),
        "client_trust": ({"clients": len(cl), "avg_trust": round(sum(c.trust_score for c in cl) / len(cl), 2) if cl else None, "high_or_critical": len(risky)},
                         f"Trust overview of {len(cl)} clients; {len(risky)} rated high or critical.{top}", ["clients"]),
        "network_anomaly": ({"flagged_events": len(nets), "metric_violations": len(T["net"]["rows"])}, f"{len(nets)} network events flagged by robust peer-baseline detection (simulated metadata).", ["net"]),
        "model_anomaly": ({"suspicious_updates": len(mods)}, f"{len(mods)} model updates were flagged as statistical outliers.", ["mod"]),
        "training_round": ({"rounds": len(T["rounds"]["rows"])}, f"{len(T['rounds']['rows'])} training rounds recorded.", ["rounds"]),
        "forensic_investigation": ({"investigations": len(invs), "open": sum(i.status != "closed" for i in invs)}, f"{len(invs)} investigations on record.", ["inv", "alerts"]),
        "mitigation_history": ({"actions": len(mits), "active": sum(m.status == "active" for m in mits)}, f"{len(mits)} mitigation actions, all reversible.", ["mit"]),
    }[rtype]
    return {"title": REPORT_TYPES[rtype], "generated_at": now().isoformat(timespec="seconds"), "executive_summary": spec[1], "metrics": spec[0],
            "findings": findings, "notice": CAVEAT, "sections": [T[k] for k in spec[2]]}

def render(rep, fmt):
    if fmt == "json": return json.dumps(rep, indent=2, default=str).encode(), "application/json"
    if fmt == "csv":
        o = io.StringIO(); w = csv.writer(o)
        w.writerow([rep["title"]]); w.writerow(["Generated", rep["generated_at"]]); w.writerow(["Summary", rep["executive_summary"]]); w.writerow(["Notice", rep["notice"]])
        w.writerow([]); [w.writerow([k, v]) for k, v in rep["metrics"].items()]
        for f in rep["findings"]: w.writerow(["Finding", f])
        for s in rep["sections"]: w.writerow([]); w.writerow([s["heading"]]); w.writerow(s["columns"]); w.writerows(s["rows"])
        return o.getvalue().encode(), "text/csv"
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    buf = io.BytesIO(); doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=24, rightMargin=24, topMargin=24, bottomMargin=24)
    st = getSampleStyleSheet(); sm = ParagraphStyle("sm", parent=st["BodyText"], fontSize=7, leading=9)
    p = lambda t, s=st["BodyText"]: Paragraph(escape(str(t)), s)
    els = [p(rep["title"], st["Title"]), p(f"Generated: {rep['generated_at']}"), Spacer(1, 8), p("Executive summary", st["Heading2"]), p(rep["executive_summary"]),
           Spacer(1, 6), p("Key metrics", st["Heading2"])]
    els.append(Table([[p(k, sm), p(v, sm)] for k, v in rep["metrics"].items()], colWidths=[180, 120], style=[("GRID", (0, 0), (-1, -1), .3, colors.grey)]))
    els += [Spacer(1, 6), p("Findings", st["Heading2"])] + [p("• " + f) for f in rep["findings"]] + [Spacer(1, 4), p("Notice: " + rep["notice"], sm)]
    for s in rep["sections"]:
        els += [Spacer(1, 10), p(s["heading"], st["Heading2"])]
        rows = s["rows"][:300]
        if not rows: els.append(p("No records.")); continue
        w = doc.width / len(s["columns"])
        t = Table([[p(c, sm) for c in s["columns"]]] + [[p(x, sm) for x in r] for r in rows], colWidths=[w] * len(s["columns"]), repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .3, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        els.append(t)
        if len(s["rows"]) > 300: els.append(p(f"Showing first 300 of {len(s['rows'])} rows; use CSV/JSON for the full data.", sm))
    doc.build(els); return buf.getvalue(), "application/pdf"

class RepIn(BaseModel):
    report_type: str = Field(pattern="^(" + "|".join(REPORT_TYPES) + ")$"); format: str = Field(pattern="^(pdf|csv|json)$")

@app.post(f"{P}/reports/generate", status_code=201)
def rep_generate(b: RepIn, db: Session = Depends(get_db), u: User = Depends(current_user)):
    rep = build_report(db, b.report_type); data, _m = render(rep, b.format)
    r = Report(report_type=b.report_type, fmt=b.format, title=rep["title"], created_by=u.username, size_bytes=len(data), content=data)
    db.add(r); db.flush(); S.audit(db, u.username, "report_generate", "report", r.id, b.model_dump()); db.commit()
    return {"id": r.id, "title": r.title, "report_type": r.report_type, "format": r.fmt, "size_bytes": r.size_bytes, "created_at": r.created_at}

@app.get(f"{P}/reports")
def rep_list(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [{"id": r.id, "title": r.title, "report_type": r.report_type, "format": r.fmt, "size_bytes": r.size_bytes, "created_by": r.created_by, "created_at": r.created_at}
            for r in db.scalars(select(Report).order_by(Report.id.desc()))]

@app.get(f"{P}/reports/{{rid}}/download")
def rep_download(rid: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    r = db.get(Report, rid)
    if not r: raise HTTPException(404, "Report not found")
    mt = {"pdf": "application/pdf", "csv": "text/csv", "json": "application/json"}[r.fmt]
    return Response(r.content, media_type=mt, headers={"Content-Disposition": f'attachment; filename="{r.report_type}_{r.id}.{r.fmt}"'})

# ---- settings / system ----
class Pw(BaseModel):
    current_password: str; new_password: str = Field(min_length=8)
@app.post(f"{P}/auth/change-password")
def change_pw(b: Pw, db: Session = Depends(get_db), u: User = Depends(current_user)):
    if not check_pw(b.current_password, u.password_hash): raise HTTPException(400, "Current password is incorrect")
    u.password_hash = hash_pw(b.new_password); S.audit(db, u.username, "password_change", "user", u.id); db.commit(); return {"ok": True}

@app.get(f"{P}/settings/risk-thresholds")
def get_th(_: User = Depends(current_user)): return D.THRESHOLDS
@app.put(f"{P}/settings/risk-thresholds")
def put_th(t: dict[str, float], u: User = Depends(admin_only), db: Session = Depends(get_db)):
    if set(t) != {"medium", "high", "critical"} or not (0 < t["medium"] < t["high"] < t["critical"] <= 100):
        raise HTTPException(422, "Need medium < high < critical, all within (0, 100]")
    D.THRESHOLDS.update(t); save_setting(db, "risk_thresholds", dict(D.THRESHOLDS)); S.audit(db, u.username, "thresholds_update", "settings", "risk", t); db.commit(); return D.THRESHOLDS

@app.get(f"{P}/system/info")
def sys_info(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return {"app_version": app.version, "python": sys.version.split()[0], "platform": platform.system(), "database": engine.dialect.name,
            "weights": CFG["weights"], "thresholds": D.THRESHOLDS, "counts": {"clients": db.scalar(select(func.count(Client.id))), "alerts": db.scalar(select(func.count(SecurityAlert.id))),
            "rounds": db.scalar(select(func.count(Round.id))), "reports": db.scalar(select(func.count(Report.id))), "investigations": db.scalar(select(func.count(Investigation.id)))}}


# ---------------- Phase 6: persisted settings, similarity heatmap ----------------
def save_setting(db, key, value):
    row = db.get(AppSetting, key)
    if row: row.value = value
    else: db.add(AppSetting(key=key, value=value))

def load_settings():
    """Restore persisted weights/thresholds (called at startup). Silent if the table does not exist yet."""
    try:
        with SessionLocal() as db:
            for row in db.scalars(select(AppSetting)):
                if row.key == "trust_weights": CFG["weights"] = row.value
                elif row.key == "risk_thresholds": D.THRESHOLDS.update(row.value)
    except Exception:
        pass
load_settings()

@app.get(f"{P}/model/similarity")
def similarity(round_number: int | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    q = select(Round).where(Round.similarity.isnot(None))
    r = db.scalar(q.where(Round.round_number == round_number)) if round_number is not None else db.scalar(q.order_by(Round.round_number.desc()))
    if not r: raise HTTPException(404, "No similarity data for that round")
    return {"round": r.round_number, **r.similarity}


# ---------------- Phase 7: simulation control, alert notes ----------------
def _ctl(fn, name, db, u):
    try: fn()
    except RuntimeError as e: raise HTTPException(409, str(e))
    S.audit(db, u.username, f"simulation_{name}", "simulation", "-"); db.commit(); return sim_status(db, u)

@app.post(f"{P}/simulation/pause")
def sim_pause(db: Session = Depends(get_db), u: User = Depends(current_user)): return _ctl(RUNNER.pause, "pause", db, u)
@app.post(f"{P}/simulation/resume")
def sim_resume(db: Session = Depends(get_db), u: User = Depends(current_user)): return _ctl(RUNNER.resume, "resume", db, u)
@app.post(f"{P}/simulation/stop")
def sim_stop(db: Session = Depends(get_db), u: User = Depends(current_user)): return _ctl(RUNNER.stop, "stop", db, u)

@app.get(f"{P}/alerts/{{aid}}")
def alert_get(aid: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    a = db.get(SecurityAlert, aid)
    if not a: raise HTTPException(404, "Alert not found")
    notes = db.scalars(select(AlertNote).where(AlertNote.alert_id == aid).order_by(AlertNote.id)).all()
    return {**adict(a, db), "notes": [{"user": n.user, "content": n.content, "created_at": n.created_at} for n in notes]}

@app.post(f"{P}/alerts/{{aid}}/notes", status_code=201)
def alert_note(aid: int, b: NoteIn, db: Session = Depends(get_db), u: User = Depends(current_user)):
    if not db.get(SecurityAlert, aid): raise HTTPException(404, "Alert not found")
    db.add(AlertNote(alert_id=aid, user=u.username, content=b.content)); S.audit(db, u.username, "alert_note", "alert", aid); db.commit()
    return {"ok": True}
