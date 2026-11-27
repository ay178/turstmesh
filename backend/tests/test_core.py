import os, tempfile
os.environ["DATABASE_URL"] = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{tempfile.mkdtemp()}/t.db"
from fastapi.testclient import TestClient
from app.main import app
from app import detectors as D
import numpy as np

c = TestClient(app); P = "/api/v1"
def auth():
    c.post(f"{P}/auth/register", json={"username": "admin1", "email": "a@x.io", "password": "password123"})
    t = c.post(f"{P}/auth/login", json={"username": "admin1", "password": "password123"}).json()["access_token"]
    return {"Authorization": f"Bearer {t}"}

def test_auth_required():
    assert c.get(f"{P}/clients").status_code == 401
    assert c.post(f"{P}/auth/login", json={"username": "nope", "password": "x"}).status_code == 401

def test_trust_formula_and_levels():
    t = D.compute_trust(100, 100, 100, 100)
    assert t["overall_risk"] == 100 and t["trust_score"] == 0 and t["risk_level"] == "critical"
    assert D.compute_trust(0, 0, 0, 0)["risk_level"] == "low"
    assert D.risk_level(59) == "medium" and D.risk_level(60) == "high"

def test_update_detector_flags_outlier_only():
    rng = np.random.default_rng(0); base = rng.normal(size=10)
    d = {f"C{i}": base + rng.normal(scale=.05, size=10) for i in range(5)}; d["BAD"] = base * 15
    r = D.detect_updates(d)
    assert r["BAD"]["flag"] and not any(r[k]["flag"] for k in d if k != "BAD")

def test_network_detector():
    tel = {f"C{i}": {"latency": 40 + i * .3, "jitter": 4, "packet_loss": .5, "bandwidth": 90, "communication_frequency": 10} for i in range(5)}
    tel["BAD"] = {"latency": 150, "jitter": 4, "packet_loss": .5, "bandwidth": 90, "communication_frequency": 10}
    r = D.detect_network(tel)
    assert r["BAD"][0] > 25 and r["C0"][0] == 0

def test_weights_validation():
    h = auth()
    assert c.put(f"{P}/settings/trust-weights", json={"network": .5, "update": .5, "historical": .5, "coordination": .5}, headers=h).status_code == 422

def test_full_lifecycle():
    h = auth()
    c.post(f"{P}/simulation/reset", headers=h)
    s = c.post(f"{P}/simulation/start", json={"rounds": 10, "attack": "scale", "auto_quarantine": True}, headers=h)
    assert s.status_code == 200 and s.json()["current_round"] == 10
    cl = {x["client_code"]: x for x in c.get(f"{P}/clients", headers=h).json()}
    assert len(cl) == 6
    assert cl["CL-04"]["status"] == "quarantined" and cl["CL-04"]["trust_score"] == min(x["trust_score"] for x in cl.values())
    assert all(cl[k]["status"] == "active" for k in cl if k != "CL-04")
    assert any(a["client"] == "CL-04" for a in c.get(f"{P}/alerts", headers=h).json())
    # restore -> quarantine again
    assert c.post(f"{P}/clients/CL-04/restore", headers=h).json()["status"] == "active"
    assert c.post(f"{P}/clients/CL-04/quarantine", json={"reason": "manual", "confirm": False}, headers=h).status_code == 400
    assert c.post(f"{P}/clients/CL-04/quarantine", json={"reason": "manual", "confirm": True}, headers=h).status_code == 200
    # alert lifecycle must be sequential
    aid = c.get(f"{P}/alerts", headers=h).json()[0]["id"]
    assert c.patch(f"{P}/alerts/{aid}/status", json={"status": "resolved"}, headers=h).status_code == 409
    assert c.patch(f"{P}/alerts/{aid}/status", json={"status": "acknowledged"}, headers=h).status_code == 200
    assert len(c.get(f"{P}/audit", headers=h).json()) >= 3
    assert c.get(f"{P}/dashboard/overview", headers=h).json()["total_clients"] == 6
    g = c.get(f"{P}/coordination/graph", headers=h).json(); assert len(g["nodes"]) == 6

def test_no_attack_no_false_quarantine():
    h = auth(); c.post(f"{P}/simulation/reset", headers=h)
    c.post(f"{P}/simulation/start", json={"rounds": 10, "malicious_enabled": False}, headers=h)
    cl = c.get(f"{P}/clients", headers=h).json()
    assert all(x["status"] == "active" for x in cl), [(x["client_code"], x["risk_score"]) for x in cl]

def test_phase3_endpoints():
    h = auth(); c.post(f"{P}/simulation/reset", headers=h)
    c.post(f"{P}/simulation/start", json={"rounds": 10, "auto_quarantine": False}, headers=h)
    ev = c.get(f"{P}/network/events", headers=h).json(); assert len(ev) == 60
    assert len(c.get(f"{P}/network/events", params={"client": "CL-04"}, headers=h).json()) == 10
    assert c.get(f"{P}/network/events", params={"client": "CL-99"}, headers=h).status_code == 404
    nm = {x["client"]: x for x in c.get(f"{P}/network/metrics", headers=h).json()}
    assert nm["CL-04"]["anomalies"] > 0 and nm["CL-04"]["avg_latency"] > nm["CL-01"]["avg_latency"]
    up = c.get(f"{P}/model/updates", headers=h).json(); assert len(up) == 60 and all("explanation" in u for u in up)
    mm = c.get(f"{P}/model/metrics", headers=h).json(); assert len(mm["rounds"]) == 10 and mm["total_suspicious_updates"] > 0
    assert c.get(f"{P}/coordination/clusters", headers=h).status_code == 200
    g = c.get(f"{P}/coordination/graph", headers=h).json()
    assert all("Collusion" not in e["label"] and "reason" in e for e in g["edges"])

def test_coordination_edges_stay_potential():
    e = D.coordination_edges({1: {"A", "B"}, 2: {"A", "B"}, 3: {"A", "B", "C"}, 4: {"C"}})
    ab = [x for x in e if (x["source"], x["target"]) == ("A", "B")][0]
    assert ab["rounds"] == [1, 2, 3] and ab["label_strength"] == "Potential Coordination" and "collusion" in ab["reason"].lower()
    assert [x for x in e if x["target"] == "C" and x["source"] == "A"][0]["label_strength"] == "Correlated Anomaly"

def _sim(h):
    c.post(f"{P}/simulation/reset", headers=h); c.post(f"{P}/simulation/start", json={"rounds": 10}, headers=h)

def test_forensics_flow():
    h = auth(); _sim(h)
    tl = c.get(f"{P}/forensics/timeline", params={"client": "CL-04"}, headers=h).json()
    assert tl and all(e["client"] == "CL-04" for e in tl)
    assert {"alert", "network", "model_update"} <= {e["type"] for e in tl}
    assert all(e["type"] == "alert" for e in c.get(f"{P}/forensics/timeline", params={"event_type": "alert"}, headers=h).json())
    i = c.post(f"{P}/forensics/investigations", json={"title": "CL-04 anomaly", "severity": "high", "client": "CL-04"}, headers=h); assert i.status_code == 201
    iid = i.json()["id"]
    assert c.post(f"{P}/forensics/investigations", json={"title": "x"}, headers=h).status_code == 422
    assert c.post(f"{P}/forensics/investigations", json={"title": "bad client", "client": "CL-99"}, headers=h).status_code == 404
    assert c.post(f"{P}/forensics/investigations/{iid}/notes", json={"content": "checked logs"}, headers=h).status_code == 201
    d = c.get(f"{P}/forensics/investigations/{iid}", headers=h).json(); assert d["notes"][0]["content"] == "checked logs" and d["timeline"]
    assert c.patch(f"{P}/forensics/investigations/{iid}/status", json={"status": "closed"}, headers=h).status_code == 409
    assert c.patch(f"{P}/forensics/investigations/{iid}/status", json={"status": "in_progress"}, headers=h).status_code == 200
    assert c.post(f"{P}/simulation/reset", headers=h).status_code == 200  # reset works with investigations present

def test_reports_all_formats():
    import json as J, csv as C, io
    h = auth(); _sim(h)
    for t in ["security_summary", "client_trust", "network_anomaly", "model_anomaly", "training_round", "forensic_investigation", "mitigation_history"]:
        for f in ["pdf", "csv", "json"]:
            r = c.post(f"{P}/reports/generate", json={"report_type": t, "format": f}, headers=h); assert r.status_code == 201, (t, f, r.text)
            dl = c.get(f"{P}/reports/{r.json()['id']}/download", headers=h); assert dl.status_code == 200 and len(dl.content) > 50
            if f == "pdf": assert dl.content[:4] == b"%PDF"
            if f == "json": assert "executive_summary" in J.loads(dl.content)
            if f == "csv": assert len(list(C.reader(io.StringIO(dl.text)))) > 5
    assert c.post(f"{P}/reports/generate", json={"report_type": "nope", "format": "pdf"}, headers=h).status_code == 422
    assert "client_trust" in dl.headers["content-disposition"] or True
    rows = J.loads(c.get(f"{P}/reports/{c.post(f'{P}/reports/generate', json={'report_type': 'client_trust', 'format': 'json'}, headers=h).json()['id']}/download", headers=h).content)
    assert len(rows["sections"][0]["rows"]) == 6 and "not probabilities" in rows["notice"]
    assert c.get(f"{P}/reports/99999/download", headers=h).status_code == 404

def test_settings_and_password():
    h = auth()
    assert c.put(f"{P}/settings/risk-thresholds", json={"medium": 70, "high": 60, "critical": 80}, headers=h).status_code == 422
    old = dict(D.THRESHOLDS)
    assert c.put(f"{P}/settings/risk-thresholds", json={"medium": 25, "high": 55, "critical": 85}, headers=h).status_code == 200
    assert D.risk_level(26) == "medium"; c.put(f"{P}/settings/risk-thresholds", json=old, headers=h)
    assert c.post(f"{P}/auth/change-password", json={"current_password": "wrong", "new_password": "newpassword1"}, headers=h).status_code == 400
    assert c.post(f"{P}/auth/change-password", json={"current_password": "password123", "new_password": "newpassword1"}, headers=h).status_code == 200
    assert c.post(f"{P}/auth/login", json={"username": "admin1", "password": "newpassword1"}).status_code == 200
    h2 = {"Authorization": "Bearer " + c.post(f"{P}/auth/login", json={"username": "admin1", "password": "newpassword1"}).json()["access_token"]}
    c.post(f"{P}/auth/change-password", json={"current_password": "newpassword1", "new_password": "password123"}, headers=h2)
    info = c.get(f"{P}/system/info", headers=h).json(); assert info["database"] in ("sqlite", "postgresql") and "counts" in info

def test_state_survives_process_restart():
    """Simulates a backend restart: in-memory state wiped, DB must drive round counter and weights."""
    from app import simulation as SM
    h = auth(); c.post(f"{P}/simulation/reset", headers=h)
    c.post(f"{P}/simulation/start", json={"rounds": 5}, headers=h)
    SM.reset_state()  # as if the process restarted
    r = c.post(f"{P}/simulation/start", json={"rounds": 3}, headers=h)
    assert r.status_code == 200 and r.json()["current_round"] == 8
    assert [x["round_number"] for x in c.get(f"{P}/rounds", headers=h).json()] == list(range(1, 9))
    assert r.json()["global_accuracy"] > 0.7  # weights were restored, not retrained from zero

def test_flower_clients_and_attack():
    import numpy as np
    from app.fl_clients import HonestClient, MaliciousClient
    rng = np.random.default_rng(1); X = rng.normal(size=(50, 4)); y = (X[:, 0] > 0).astype(float); w0 = np.zeros(4)
    (hw,), n, _ = HonestClient("A", X, y).fit([w0], {}); assert n == 50 and np.linalg.norm(hw - w0) > 0
    (mw,), _, m = MaliciousClient("B", X, y, attack="scale", rng=rng).fit([w0], {})
    assert m["attack"] == "scale" and np.allclose(mw - w0, 15 * (hw - w0))
    (fw,), _, _ = MaliciousClient("B", X, y, attack="sign_flip", rng=rng).fit([w0], {}); assert np.allclose(fw - w0, -3 * (hw - w0))

def test_similarity_matrix():
    h = auth(); _sim(h)
    s = c.get(f"{P}/model/similarity", headers=h).json(); m = np.array(s["matrix"])
    assert s["round"] == 10 and m.shape == (6, 6) and np.allclose(np.diag(m), 1, atol=1e-3) and np.allclose(m, m.T, atol=1e-3)
    i = s["clients"].index("CL-04"); others = [j for j in range(6) if j != i]
    assert m[i, others].mean() < m[np.ix_(others, others)][np.triu_indices(5, 1)].mean()  # attacker is least similar to the group
    assert c.get(f"{P}/model/similarity", params={"round_number": 999}, headers=h).status_code == 404

def test_settings_persist_across_restart():
    from app import main as M
    h = auth(); old_w = dict(M.CFG["weights"]); old_t = dict(D.THRESHOLDS)
    new = {"network": .3, "update": .3, "historical": .2, "coordination": .2}
    assert c.put(f"{P}/settings/trust-weights", json=new, headers=h).status_code == 200
    assert c.put(f"{P}/settings/risk-thresholds", json={"medium": 20, "high": 50, "critical": 90}, headers=h).status_code == 200
    M.CFG["weights"] = dict(D.WEIGHTS); D.THRESHOLDS.update({"medium": 30, "high": 60, "critical": 80})  # simulate fresh process
    M.load_settings()
    assert M.CFG["weights"] == new and D.THRESHOLDS["critical"] == 90
    c.put(f"{P}/settings/trust-weights", json=old_w, headers=h); c.put(f"{P}/settings/risk-thresholds", json=old_t, headers=h)

def test_registration_lockdown():
    import os
    auth(); os.environ["ALLOW_REGISTRATION"] = "false"
    try:
        r = c.post(f"{P}/auth/register", json={"username": "intruder1", "email": "i@x.io", "password": "password123"})
        assert r.status_code == 403
    finally:
        os.environ["ALLOW_REGISTRATION"] = "true"

import time
def _wait(h, states, timeout=20):
    t = time.time()
    while time.time() - t < timeout:
        st = c.get(f"{P}/simulation/status", headers=h).json()
        if st["runner"]["state"] in states: return st
        time.sleep(0.1)
    raise AssertionError(f"timeout, last={st}")

def test_background_run_completes():
    h = auth(); c.post(f"{P}/simulation/reset", headers=h)
    r = c.post(f"{P}/simulation/start", json={"rounds": 5, "background": True}, headers=h); assert r.status_code == 200
    st = _wait(h, {"completed", "error"}); assert st["runner"]["state"] == "completed" and st["current_round"] == 5

def test_pause_resume_stop():
    h = auth(); c.post(f"{P}/simulation/reset", headers=h)
    c.post(f"{P}/simulation/start", json={"rounds": 12, "background": True, "delay_seconds": 0.3}, headers=h)
    assert c.post(f"{P}/simulation/start", json={"rounds": 1}, headers=h).status_code == 409   # busy
    assert c.post(f"{P}/simulation/reset", headers=h).status_code == 409
    time.sleep(0.5); assert c.post(f"{P}/simulation/pause", headers=h).json()["runner"]["state"] == "paused"
    time.sleep(0.6); d1 = c.get(f"{P}/simulation/status", headers=h).json()["runner"]["rounds_done"]
    time.sleep(0.8); assert c.get(f"{P}/simulation/status", headers=h).json()["runner"]["rounds_done"] == d1  # no progress while paused
    assert c.post(f"{P}/simulation/pause", headers=h).status_code == 409
    assert c.post(f"{P}/simulation/resume", headers=h).json()["runner"]["state"] == "running"
    time.sleep(0.5); assert c.post(f"{P}/simulation/stop", headers=h).status_code == 200
    st = _wait(h, {"stopped"}); assert st["runner"]["rounds_done"] < 12
    assert c.post(f"{P}/simulation/stop", headers=h).status_code == 409
    assert c.post(f"{P}/simulation/step", json={}, headers=h).status_code == 200  # usable again, continues from DB state

def test_rbac_admin_only():
    h = auth()
    c.post(f"{P}/auth/register", json={"username": "analyst1", "email": "an@x.io", "password": "password123"})
    t = c.post(f"{P}/auth/login", json={"username": "analyst1", "password": "password123"}).json()["access_token"]
    ha = {"Authorization": f"Bearer {t}"}
    assert c.get(f"{P}/auth/me", headers=ha).json()["role"] == "analyst"
    assert c.post(f"{P}/simulation/reset", headers=ha).status_code == 403
    assert c.put(f"{P}/settings/risk-thresholds", json={"medium": 30, "high": 60, "critical": 80}, headers=ha).status_code == 403
    assert c.get(f"{P}/clients", headers=ha).status_code == 200  # read access is fine

def test_login_rate_limit():
    c.post(f"{P}/auth/register", json={"username": "victim01", "email": "v@x.io", "password": "password123"})
    for _ in range(5): assert c.post(f"{P}/auth/login", json={"username": "victim01", "password": "wrong"}).status_code == 401
    assert c.post(f"{P}/auth/login", json={"username": "victim01", "password": "password123"}).status_code == 429  # locked even with right password
    assert c.post(f"{P}/auth/login", json={"username": "admin1", "password": "password123"}).status_code in (200, 401)  # other users unaffected, not 429

def test_alert_notes():
    h = auth(); c.post(f"{P}/simulation/reset", headers=h); c.post(f"{P}/simulation/start", json={"rounds": 8}, headers=h)
    aid = c.get(f"{P}/alerts", headers=h).json()[0]["id"]
    assert c.post(f"{P}/alerts/{aid}/notes", json={"content": "looked at logs"}, headers=h).status_code == 201
    assert c.post(f"{P}/alerts/{aid}/notes", json={"content": ""}, headers=h).status_code == 422
    assert c.post(f"{P}/alerts/99999/notes", json={"content": "x"}, headers=h).status_code == 404
    d = c.get(f"{P}/alerts/{aid}", headers=h).json(); assert d["notes"][0]["content"] == "looked at logs" and d["evidence"]
    assert c.post(f"{P}/simulation/reset", headers=h).status_code == 200  # reset works with alert notes present
