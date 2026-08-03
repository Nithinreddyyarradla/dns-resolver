# Python Login API

A basic FastAPI login API using SQLite, Argon2 password hashing,
and JWT bearer tokens.

## Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Check that the API is running |
| POST | `/api/auth/register` | Create a user |
| POST | `/api/auth/login` | Log in and receive a JWT |
| GET | `/api/auth/me` | Return the authenticated user |

## Run on macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Copy the generated value into `.env` as `JWT_SECRET`, then run:

```bash
uvicorn app.main:app --reload
```

API documentation:

- http://127.0.0.1:8000/docs
- http://127.0.0.1:8000/redoc

## Register

```bash
curl -X POST http://127.0.0.1:8000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"nithin","password":"password123"}'
```

## Log in

```bash
curl -X POST http://127.0.0.1:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"nithin","password":"password123"}'
```

Copy the returned `access_token`.

## Get the current user

```bash
curl http://127.0.0.1:8000/api/auth/me \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

## Run tests

```bash
pytest
```

## Important

This is a learning project. Before production use, add HTTPS, secret
management, refresh tokens, rate limiting, database migrations,
account recovery, audit logging, and token revocation.
