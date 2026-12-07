"""Load a few sample rules on first start."""
from app.main import Session, Base, engine, Rule, UserRole, select

Base.metadata.create_all(engine)
s = Session()
if not s.scalars(select(Rule)).first():
    s.add(UserRole(user="sara", role="finance"))
    s.add(Rule(subject_type="role", subject="finance", pattern="d:/finance/*", effect="allow", actions="read,write"))
    s.add(Rule(subject_type="user", subject="omar", pattern="d:/shared/*", effect="allow", actions="read,copy"))
    s.add(Rule(subject_type="device", subject="kiosk-01", pattern="*", effect="deny", actions="copy,delete,write"))
    s.add(Rule(subject_type="user", subject="*", pattern="d:/finance/payroll/*", effect="deny", actions="delete"))
    s.commit()
s.close()
