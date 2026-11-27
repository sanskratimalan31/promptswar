from datetime import datetime, timezone
from typing import Any
from uuid import uuid4
import json
import os

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import create_engine, Integer, String, DateTime, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

APP_VERSION = "1.0.0"
DB_URL = os.getenv("VEIL_DATABASE_URL", "sqlite:///./veil.db")
engine = create_engine(DB_URL, connect_args={"check_same_thread": False} if DB_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

class Base(DeclarativeBase):
    pass

class Rule(Base):
    __tablename__ = "rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    entity_type: Mapped[str] = mapped_column(String(40))
    pattern: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(String(300), default="")
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class Preference(Base):
    __tablename__ = "preferences"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    theme: Mapped[str] = mapped_column(String(20), default="dark")
    default_mode: Mapped[str] = mapped_column(String(30), default="full")
    enabled_entities: Mapped[str] = mapped_column(Text, default='["email","phone","ipv4","ipv6","pan","aadhaar","credit_card"]')

class Audit(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    entity_counts: Mapped[str] = mapped_column(Text)
    redaction_mode: Mapped[str] = mapped_column(String(30))
    duration_ms: Mapped[int] = mapped_column(Integer)
    export_status: Mapped[str] = mapped_column(String(30), default="not_exported")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(bind=engine)

app = FastAPI(title="VEIL Private Data Studio API", version=APP_VERSION)
# Configure this to your actual frontend origin before deployment.
allowed_origins = os.getenv("VEIL_CORS_ORIGINS", "http://localhost:5500,http://127.0.0.1:5500,http://localhost:5173,http://127.0.0.1:5173").split(",")
app.add_middleware(CORSMiddleware, allow_origins=[x.strip() for x in allowed_origins], allow_credentials=False, allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type"])

class RuleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=80, pattern=r"^[A-Za-z0-9 _-]+$")
    entity_type: str = Field(min_length=2, max_length=40)
    pattern: str = Field(min_length=1, max_length=500)
    description: str = Field(default="", max_length=300)
    enabled: bool = True

class PreferenceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    theme: str = Field(default="dark", pattern="^(dark|light|system)$")
    default_mode: str = Field(default="full", pattern="^(full|partial|pseudonym)$")
    enabled_entities: list[str] = Field(default_factory=lambda: ["email", "phone", "ipv4", "ipv6", "pan", "aadhaar", "credit_card"], max_length=20)

class AuditIn(BaseModel):
    # Strict schema: no raw document, detected value, snippet or mapping accepted.
    model_config = ConfigDict(extra="forbid")
    entity_counts: dict[str, int] = Field(max_length=20)
    redaction_mode: str = Field(pattern="^(full|partial|pseudonym)$")
    duration_ms: int = Field(ge=0, le=600000)
    export_status: str = Field(default="not_exported", pattern="^(not_exported|txt|csv)$")

@app.get("/api/health")
def health():
    try:
        with engine.connect() as conn:
            conn.exec_driver_sql("SELECT 1")
        db_status = "connected"
    except Exception:
        db_status = "unavailable"
    return {"status": "ok", "version": APP_VERSION, "database": db_status, "processing": "client-side-only"}

@app.get("/api/config")
def config():
    return {"app": "VEIL", "version": APP_VERSION, "processing": "client-side-only", "entities": ["email", "phone", "ipv4", "ipv6", "pan", "aadhaar", "credit_card"], "redaction_modes": ["full", "partial", "pseudonym"], "max_file_bytes": 5_000_000}

@app.get("/api/rules")
def get_rules():
    with SessionLocal() as db:
        return [{"id": r.id, "name": r.name, "entity_type": r.entity_type, "pattern": r.pattern, "description": r.description, "enabled": bool(r.enabled)} for r in db.query(Rule).order_by(Rule.id).all()]

@app.post("/api/rules", status_code=201)
def create_rule(data: RuleIn):
    # Prevent obviously risky expressions; frontend should also execute custom regex locally with safeguards.
    if "(?=" in data.pattern or "(?<=" in data.pattern or "\\1" in data.pattern:
        raise HTTPException(400, "Lookarounds and backreferences are not allowed in custom rules.")
    with SessionLocal() as db:
        if db.query(Rule).filter_by(name=data.name).first():
            raise HTTPException(409, "A rule with this name already exists.")
        r = Rule(name=data.name, entity_type=data.entity_type, pattern=data.pattern, description=data.description, enabled=int(data.enabled))
        db.add(r); db.commit(); db.refresh(r)
        return {"id": r.id, "name": r.name, "entity_type": r.entity_type, "pattern": r.pattern, "description": r.description, "enabled": bool(r.enabled)}

@app.put("/api/rules/{rule_id}")
def update_rule(rule_id: int, data: RuleIn):
    with SessionLocal() as db:
        r = db.get(Rule, rule_id)
        if not r: raise HTTPException(404, "Rule not found")
        duplicate = db.query(Rule).filter(Rule.name == data.name, Rule.id != rule_id).first()
        if duplicate: raise HTTPException(409, "A rule with this name already exists")
        r.name=data.name; r.entity_type=data.entity_type; r.pattern=data.pattern; r.description=data.description; r.enabled=int(data.enabled)
        db.commit(); db.refresh(r)
        return {"id": r.id, "name": r.name, "entity_type": r.entity_type, "pattern": r.pattern, "description": r.description, "enabled": bool(r.enabled)}

@app.delete("/api/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int):
    with SessionLocal() as db:
        r = db.get(Rule, rule_id)
        if not r: raise HTTPException(404, "Rule not found")
        db.delete(r); db.commit()

@app.get("/api/preferences")
def get_preferences():
    with SessionLocal() as db:
        p = db.get(Preference, 1)
        if not p:
            p = Preference(id=1); db.add(p); db.commit(); db.refresh(p)
        return {"theme": p.theme, "default_mode": p.default_mode, "enabled_entities": json.loads(p.enabled_entities)}

@app.put("/api/preferences")
def update_preferences(data: PreferenceIn):
    with SessionLocal() as db:
        p = db.get(Preference, 1)
        if not p: p = Preference(id=1); db.add(p)
        p.theme=data.theme; p.default_mode=data.default_mode; p.enabled_entities=json.dumps(data.enabled_entities)
        db.commit()
        return {"theme": p.theme, "default_mode": p.default_mode, "enabled_entities": data.enabled_entities}

@app.post("/api/audit", status_code=201)
def create_audit(data: AuditIn):
    # Only aggregate counts and metadata are accepted. Never send raw text or entity values.
    if any(not isinstance(v, int) or v < 0 for v in data.entity_counts.values()):
        raise HTTPException(422, "Counts must be non-negative integers")
    scan_id = "scan_" + uuid4().hex[:12]
    with SessionLocal() as db:
        event = Audit(scan_id=scan_id, entity_counts=json.dumps(data.entity_counts), redaction_mode=data.redaction_mode, duration_ms=data.duration_ms, export_status=data.export_status)
        db.add(event); db.commit(); db.refresh(event)
        return {"scan_id": scan_id, "entity_counts": data.entity_counts, "redaction_mode": event.redaction_mode, "duration_ms": event.duration_ms, "export_status": event.export_status, "created_at": event.created_at.isoformat()}

@app.get("/api/audit")
def get_audit(limit: int = 50):
    limit = max(1, min(limit, 100))
    with SessionLocal() as db:
        rows = db.query(Audit).order_by(Audit.id.desc()).limit(limit).all()
        return [{"scan_id": a.scan_id, "entity_counts": json.loads(a.entity_counts), "redaction_mode": a.redaction_mode, "duration_ms": a.duration_ms, "export_status": a.export_status, "created_at": a.created_at.isoformat()} for a in rows]

@app.delete("/api/audit", status_code=204)
def clear_audit():
    with SessionLocal() as db:
        db.query(Audit).delete(); db.commit()
