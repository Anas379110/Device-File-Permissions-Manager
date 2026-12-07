import fnmatch
import os
from datetime import datetime, timedelta
from typing import Literal
from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from .db import engine, Session, Base
from .models import Rule, UserRole, AccessLog, Alert

Base.metadata.create_all(engine)
app = FastAPI(title="Device & File Permissions Manager")
STATIC = os.path.join(os.path.dirname(__file__), "static")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
ACTIONS = ("read", "write", "delete", "copy")
DENY_LIMIT, WINDOW_MIN = 3, 10


def db():
    s = Session()
    try:
        yield s
    finally:
        s.close()


def need_admin(x_admin_token: str = Header(default="")):
    if not ADMIN_TOKEN or x_admin_token != ADMIN_TOKEN:
        raise HTTPException(401, "admin token required")


class RuleIn(BaseModel):
    subject_type: Literal["user", "device", "role"]
    subject: str = Field(min_length=1, max_length=120)
    pattern: str = Field(min_length=1, max_length=300)
    effect: Literal["allow", "deny"]
    actions: list[Literal["read", "write", "delete", "copy"]] = Field(min_length=1)


class RoleIn(BaseModel):
    user: str = Field(min_length=1, max_length=120)
    role: str = Field(min_length=1, max_length=120)


class CheckIn(BaseModel):
    user: str = Field(min_length=1, max_length=120)
    device: str = Field(min_length=1, max_length=120)
    path: str = Field(min_length=1, max_length=300)
    action: Literal["read", "write", "delete", "copy"]


def norm(p: str) -> str:
    return p.replace("\\", "/")


def decide(s, user, device, path, action):
    """Deny wins. Otherwise an allow rule is required. Default is deny."""
    roles = [r.role for r in s.scalars(select(UserRole).where(UserRole.user == user))]
    path = norm(path)
    matched = []
    for r in s.scalars(select(Rule)):
        who = (r.subject_type == "user" and r.subject in (user, "*")) or (r.subject_type == "device" and r.subject in (device, "*")) \
            or (r.subject_type == "role" and r.subject in roles)
        if who and action in r.actions.split(",") and fnmatch.fnmatchcase(path.lower(), norm(r.pattern).lower()):
            matched.append(r)
    for r in matched:
        if r.effect == "deny":
            return False, f"denied by rule #{r.id} ({r.subject_type} {r.subject})"
    for r in matched:
        return True, f"allowed by rule #{r.id} ({r.subject_type} {r.subject})"
    return False, "no allow rule (default deny)"


@app.get("/health")
def health(s=Depends(db)):
    return {"status": "ok", "rules": len(s.scalars(select(Rule.id)).all())}


@app.get("/api/rules")
def rules(s=Depends(db)):
    return [{"id": r.id, "subject_type": r.subject_type, "subject": r.subject, "pattern": r.pattern,
             "effect": r.effect, "actions": r.actions.split(",")} for r in s.scalars(select(Rule).order_by(Rule.id))]


@app.post("/api/rules", dependencies=[Depends(need_admin)])
def add_rule(b: RuleIn, s=Depends(db)):
    r = Rule(subject_type=b.subject_type, subject=b.subject, pattern=b.pattern, effect=b.effect, actions=",".join(sorted(set(b.actions))))
    s.add(r)
    s.commit()
    return {"id": r.id}


@app.delete("/api/rules/{rid}", dependencies=[Depends(need_admin)])
def del_rule(rid: int, s=Depends(db)):
    r = s.get(Rule, rid)
    if not r:
        raise HTTPException(404, "rule not found")
    s.delete(r)
    s.commit()
    return {"deleted": rid}


@app.post("/api/roles", dependencies=[Depends(need_admin)])
def assign_role(b: RoleIn, s=Depends(db)):
    if s.scalars(select(UserRole).where(UserRole.user == b.user, UserRole.role == b.role)).first():
        raise HTTPException(409, "role already assigned")
    s.add(UserRole(user=b.user, role=b.role))
    s.commit()
    return {"user": b.user, "role": b.role}


@app.post("/api/check")
def check(b: CheckIn, s=Depends(db)):
    ok, why = decide(s, b.user, b.device, b.path, b.action)
    now = datetime.utcnow()
    s.add(AccessLog(user=b.user, device=b.device, path=norm(b.path), action=b.action, allowed=int(ok), reason=why))
    s.flush()
    if not ok:
        since = now - timedelta(minutes=WINDOW_MIN)
        n = len([1 for x in s.scalars(select(AccessLog).where(AccessLog.user == b.user, AccessLog.allowed == 0, AccessLog.at >= since))])
        recent = s.scalars(select(Alert).where(Alert.user == b.user, Alert.kind == "repeated_denials", Alert.at >= since)).first()
        if n >= DENY_LIMIT and not recent:
            s.add(Alert(user=b.user, kind="repeated_denials", detail=f"{n} denied attempts in {WINDOW_MIN} minutes"))
    s.commit()
    return {"allowed": ok, "reason": why}


@app.get("/api/log", dependencies=[Depends(need_admin)])
def log(s=Depends(db)):
    return [{"at": x.at.isoformat(), "user": x.user, "device": x.device, "path": x.path, "action": x.action,
             "allowed": bool(x.allowed), "reason": x.reason} for x in s.scalars(select(AccessLog).order_by(AccessLog.id.desc()).limit(100))]


@app.get("/api/alerts", dependencies=[Depends(need_admin)])
def alerts(s=Depends(db)):
    return [{"at": a.at.isoformat(), "user": a.user, "kind": a.kind, "detail": a.detail}
            for a in s.scalars(select(Alert).order_by(Alert.id.desc()).limit(50))]


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


app.mount("/static", StaticFiles(directory=STATIC), name="static")
