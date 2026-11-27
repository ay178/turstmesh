from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, ForeignKey, JSON, Text, LargeBinary
from sqlalchemy.orm import declarative_base

Base = declarative_base()
def now(): return datetime.now(timezone.utc)

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(128), unique=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(16), default="analyst")
    created_at = Column(DateTime(timezone=True), default=now)

class Client(Base):
    __tablename__ = "clients"
    id = Column(Integer, primary_key=True)
    client_code = Column(String(16), unique=True, index=True)
    name = Column(String(64))
    status = Column(String(16), default="active")  # active | quarantined
    trust_score = Column(Float, default=100)
    risk_score = Column(Float, default=0)
    risk_level = Column(String(16), default="low")
    created_at = Column(DateTime(timezone=True), default=now)
    last_seen = Column(DateTime(timezone=True), default=now)

class Round(Base):
    __tablename__ = "rounds"
    id = Column(Integer, primary_key=True)
    round_number = Column(Integer, unique=True, index=True)
    status = Column(String(16), default="running")
    started_at = Column(DateTime(timezone=True), default=now)
    completed_at = Column(DateTime(timezone=True))
    global_accuracy = Column(Float)
    global_loss = Column(Float)
    participating_clients = Column(JSON, default=list)
    excluded_clients = Column(JSON, default=list)
    similarity = Column(JSON)  # pairwise cosine similarity of this round's client updates

class NetworkEvent(Base):
    __tablename__ = "network_events"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True)
    round_id = Column(Integer, ForeignKey("rounds.id"), index=True)
    timestamp = Column(DateTime(timezone=True), default=now)
    latency = Column(Float); jitter = Column(Float); packet_loss = Column(Float)
    bandwidth = Column(Float); communication_frequency = Column(Float)
    anomaly_score = Column(Float, default=0)
    anomaly_flag = Column(Boolean, default=False)
    details = Column(JSON, default=list)  # per-metric observed/baseline/deviation

class ModelUpdateAnalysis(Base):
    __tablename__ = "model_update_analyses"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True)
    round_id = Column(Integer, ForeignKey("rounds.id"), index=True)
    update_norm = Column(Float); update_deviation = Column(Float); cosine_similarity = Column(Float)
    isolation_score = Column(Float, default=0)
    anomaly_score = Column(Float, default=0)
    anomaly_flag = Column(Boolean, default=False)
    detection_reason = Column(Text)

class TrustAssessment(Base):
    __tablename__ = "trust_assessments"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True)
    round_id = Column(Integer, ForeignKey("rounds.id"))
    network_risk = Column(Float); update_risk = Column(Float)
    historical_risk = Column(Float); coordination_risk = Column(Float)
    overall_risk = Column(Float); trust_score = Column(Float); risk_level = Column(String(16))
    explanation = Column(Text)
    created_at = Column(DateTime(timezone=True), default=now)

class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id = Column(Integer, primary_key=True)
    alert_type = Column(String(48)); severity = Column(String(16))
    title = Column(String(200)); description = Column(Text)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True)
    round_id = Column(Integer, ForeignKey("rounds.id"))
    status = Column(String(16), default="open")
    evidence = Column(JSON, default=dict)
    created_at = Column(DateTime(timezone=True), default=now)
    acknowledged_at = Column(DateTime(timezone=True)); resolved_at = Column(DateTime(timezone=True))

class MitigationAction(Base):
    __tablename__ = "mitigation_actions"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True)
    alert_id = Column(Integer, ForeignKey("security_alerts.id"), nullable=True)
    action_type = Column(String(32)); reason = Column(Text)
    status = Column(String(16), default="active")  # active | restored
    initiated_at = Column(DateTime(timezone=True), default=now)
    restored_at = Column(DateTime(timezone=True))
    initiated_by = Column(String(64))

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    user = Column(String(64)); action = Column(String(64))
    resource_type = Column(String(32)); resource_id = Column(String(32))
    details = Column(JSON, default=dict)
    timestamp = Column(DateTime(timezone=True), default=now)

class Investigation(Base):
    __tablename__ = "investigations"
    id = Column(Integer, primary_key=True)
    title = Column(String(200), nullable=False)
    status = Column(String(16), default="open")  # open | in_progress | closed
    severity = Column(String(16), default="medium")
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=True, index=True)
    alert_ids = Column(JSON, default=list)
    assigned_user = Column(String(64))
    created_at = Column(DateTime(timezone=True), default=now)
    updated_at = Column(DateTime(timezone=True), default=now, onupdate=now)

class InvestigationNote(Base):
    __tablename__ = "investigation_notes"
    id = Column(Integer, primary_key=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id"), index=True)
    user = Column(String(64)); content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now)

class Report(Base):
    __tablename__ = "reports"
    id = Column(Integer, primary_key=True)
    report_type = Column(String(32)); fmt = Column(String(8)); title = Column(String(200))
    created_by = Column(String(64)); created_at = Column(DateTime(timezone=True), default=now)
    size_bytes = Column(Integer); content = Column(LargeBinary)

class SimState(Base):
    """Single-row persisted simulation state so restarts / seed scripts / multiple processes stay consistent."""
    __tablename__ = "sim_state"
    id = Column(Integer, primary_key=True)
    round_number = Column(Integer, default=0)
    weights = Column(JSON, default=list)


class AppSetting(Base):
    """Persisted runtime settings (trust weights, risk thresholds)."""
    __tablename__ = "app_settings"
    key = Column(String(64), primary_key=True)
    value = Column(JSON, nullable=False)

class AlertNote(Base):
    __tablename__ = "alert_notes"
    id = Column(Integer, primary_key=True)
    alert_id = Column(Integer, ForeignKey("security_alerts.id"), index=True)
    user = Column(String(64)); content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now)
