# AuthMicro

Authentication microservice built with FastAPI, PostgreSQL, Redis, and JWT.

Provides user registration, login with refresh token rotation, TOTP-based two-factor authentication, and a password reset flow.

## Stack

- **FastAPI** — async web framework
- **PostgreSQL** — user and token storage via SQLAlchemy (async)
- **Redis** — rate limiting
- **JWT** — stateless access tokens + rotatable refresh tokens
- **bcrypt** — password hashing
- **pyotp** — TOTP 2FA (Google Authenticator, Authy, etc.)

## Quick Start

```bash
# Clone the repo
git clone https://github.com/cfvbhgc/auth-micro.git
cd auth-micro

# Copy env file
cp .env.example .env

# Start all services
docker compose up --build
```

The API will be available at **http://localhost:8001**. Interactive docs at **http://localhost:8001/docs**.

## API Endpoints

### Health

| Method | Endpoint  | Description    | Auth Required |
|--------|-----------|----------------|---------------|
| GET    | `/health` | Health check   | No            |

### Authentication

| Method | Endpoint            | Description                          | Auth Required |
|--------|---------------------|--------------------------------------|---------------|
| POST   | `/auth/register`    | Register a new account               | No            |
| POST   | `/auth/login`       | Login with email + password          | No            |
| POST   | `/auth/login/2fa`   | Login with email + password + TOTP   | No            |
| POST   | `/auth/refresh`     | Refresh access token                 | No            |
| POST   | `/auth/logout`      | Revoke a refresh token               | Yes           |
| GET    | `/auth/me`          | Get current user profile             | Yes           |

### Two-Factor Authentication

| Method | Endpoint            | Description                          | Auth Required |
|--------|---------------------|--------------------------------------|---------------|
| POST   | `/auth/2fa/setup`   | Generate TOTP secret + QR URI        | Yes           |
| POST   | `/auth/2fa/verify`  | Verify code and enable 2FA           | Yes           |
| POST   | `/auth/2fa/disable` | Disable 2FA (requires TOTP code)     | Yes           |

### Password Reset

| Method | Endpoint                       | Description                  | Auth Required |
|--------|--------------------------------|------------------------------|---------------|
| POST   | `/auth/password/reset-request` | Request a password reset     | No            |
| POST   | `/auth/password/reset-confirm` | Confirm reset with token     | No            |

## Project Structure

```
auth-micro/
├── app/
│   ├── main.py              # FastAPI app, lifespan, middleware
│   ├── config.py            # Settings from environment
│   ├── database.py          # SQLAlchemy async engine + session
│   ├── models.py            # User, RefreshToken ORM models
│   ├── schemas.py           # Pydantic request/response schemas
│   ├── routers/
│   │   ├── auth.py          # Register, login, refresh, logout
│   │   ├── totp.py          # 2FA setup, verify, disable
│   │   └── password.py      # Password reset flow
│   ├── services/
│   │   ├── jwt_handler.py   # JWT creation and verification
│   │   ├── password.py      # bcrypt hash + verify
│   │   └── totp_service.py  # TOTP generation + verification
│   ├── middleware/
│   │   ├── auth_middleware.py   # JWT Bearer dependency
│   │   └── rate_limiter.py     # Redis-based rate limiting
│   └── utils/
│       └── email.py         # Mock email sender (logs to stdout)
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .env.example
└── .gitignore
```

## Rate Limiting

Auth endpoints are rate-limited to **5 requests per minute** per IP address using Redis. Exceeding the limit returns `429 Too Many Requests`.

## Token Flow

1. **Register/Login** returns an access token (15 min) and refresh token (7 days)
2. Use the access token in `Authorization: Bearer <token>` headers
3. When the access token expires, call `/auth/refresh` with the refresh token
4. Refresh tokens are **rotated** on each use — the old one is revoked and a new one is issued
5. **Logout** revokes the refresh token server-side

## 2FA Flow

1. Call `POST /auth/2fa/setup` to get a TOTP secret and provisioning URI
2. Scan the QR code (from the URI) with an authenticator app
3. Submit a code via `POST /auth/2fa/verify` to finalize setup
4. Future logins require `POST /auth/login/2fa` with the TOTP code

## Environment Variables

| Variable                      | Default                                    | Description              |
|-------------------------------|--------------------------------------------|--------------------------|
| `DATABASE_URL`                | `postgresql://auth:auth123@db:5432/authdb` | PostgreSQL connection    |
| `REDIS_URL`                   | `redis://redis:6379/0`                     | Redis connection         |
| `JWT_SECRET`                  | `super-secret-jwt-key`                     | JWT signing key          |
| `JWT_ALGORITHM`               | `HS256`                                    | JWT algorithm            |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15`                                       | Access token lifetime    |
| `REFRESH_TOKEN_EXPIRE_DAYS`   | `7`                                        | Refresh token lifetime   |

## License

MIT
