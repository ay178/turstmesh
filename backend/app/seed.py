"""Demo seed. Usage: python -m app.seed [--rounds 12] [--reset]
Creates a demo admin (if missing) and runs a reproducible simulation: 6 clients, CL-04 is the controlled malicious one.
All data is simulated. Does nothing if data already exists unless --reset is given."""
import argparse, os, secrets
from sqlalchemy import select, func
from .db import SessionLocal
from .models import User, Round, SecurityAlert, Client, Investigation, InvestigationNote
from . import simulation as S
from .main import hash_pw

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--rounds", type=int, default=12); ap.add_argument("--reset", action="store_true")
    args = ap.parse_args(); db = SessionLocal()
    try:
        name = os.getenv("SEED_ADMIN_USERNAME", "admin")
        if not db.scalar(select(User).where(User.username == name)):
            pw = os.getenv("SEED_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
            db.add(User(username=name, email=f"{name}@trustmesh.local", password_hash=hash_pw(pw), role="admin")); db.commit()
            print(f"[seed] created admin '{name}'" + ("" if os.getenv("SEED_ADMIN_PASSWORD") else f" with generated password: {pw}  (shown once)"))
        else:
            print(f"[seed] admin '{name}' already exists")
        if args.reset:
            S.reset_simulation_data(db); db.commit(); print("[seed] simulation data reset")
        elif db.scalar(select(func.count(Round.id))):
            print("[seed] simulation data already present; use --reset to rebuild"); return
        cfg = S.Config(malicious_enabled=True, attack="scale", attack_start=3, auto_quarantine=True)
        for _ in range(args.rounds): S.run_round(db, cfg)
        cl4 = db.scalar(select(Client).where(Client.client_code == S.MAL))
        alerts = [a.id for a in db.scalars(select(SecurityAlert).where(SecurityAlert.client_id == cl4.id))]
        inv = Investigation(title="CL-04 anomalous updates and network behaviour", severity="high", client_id=cl4.id, alert_ids=alerts, assigned_user=name)
        db.add(inv); db.flush()
        db.add(InvestigationNote(investigation_id=inv.id, user="system", content=f"Opened automatically by the demo seed from {len(alerts)} detector alert(s). Simulated data."))
        db.commit(); print(f"[seed] ran {args.rounds} rounds, {len(alerts)} alerts for {S.MAL}, 1 investigation")
    finally:
        db.close()

if __name__ == "__main__":
    main()
