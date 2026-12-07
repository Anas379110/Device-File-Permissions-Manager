# Device & File Permissions Manager
Classification: Business Platform. A working permission-rules service with an access check, an access log and alerts.

Live: https://device-file-permissions.onrender.com/

## What it does
- Allow and deny rules per user, role or device, on path patterns (glob, case-insensitive, `\` and `/` both work), for the actions read, write, delete and copy. Subject `*` matches everyone.
- Role assignment for users (RBAC).
- Access check: deny wins; without a matching allow rule the answer is deny. Every check is written to the access log with the reason.
- Alerts: 3 denied attempts by the same user within 10 minutes raise one alert.
- Managing rules, the log and alerts need the admin token (`X-Admin-Token`, set with `ADMIN_TOKEN`).
- Small web page for rules, access checks, alerts and the log. Sample rules load on first start.

## Not included in this version
This version is a web service. The Windows desktop client (C# WinForms, .NET 8) and Windows API hooks are not part of it, so it does not intercept real file operations. It evaluates and records access requests sent to it, and it does not run fully offline.

## Run
```
docker compose up --build   # http://localhost:8000
```
Env: `DATABASE_URL` (PostgreSQL, SQLite if unset), `ADMIN_TOKEN`.

## API
`GET /health`, `GET/POST /api/rules`, `DELETE /api/rules/{id}`, `POST /api/roles`, `POST /api/check`, `GET /api/log`, `GET /api/alerts`.

Details in [TECHSTACK.md](./TECHSTACK.md).
