# Aura Fragrance World - Backend API

FastAPI backend for the Aura Fragrance World perfume store: JWT authentication,
role-based access control (customer/admin), product catalogue, shopping cart,
coupon-aware checkout, order management and Gmail-based OTP verification.

Developed by Musaffa (ID: 24103069)

## Features

- User registration & login (ES256 JWT, bcrypt password hashing)
- Role-based access control (customer & admin) enforced server-side
- Perfume catalogue with category, brand and gender filtering + pagination
- Shopping cart with server-side stock validation
- Checkout in a single DB transaction with atomic stock reservation
- Order lifecycle: customer cancellation (pending only) plus admin status
  updates with correct stock bookkeeping
- Order detail with line items (customer + admin views) and logged-in
  password change
- Server-side coupon validation (`AURA10`, `LUXURY15`, `WELCOME20`)
- Admin panel: products, orders, customers, contact inquiries
- Gmail OTP delivery with TTL, attempt limits and rate limiting
- Security headers, CORS allow-list, rate limits on sensitive endpoints
- SQLAlchemy 2.0 ORM with PostgreSQL / SQLite support

## Requirements

- Python 3.11+
- `cryptography` (bundled via `requirements.txt`) for ES256 keys

## Setup

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Generate the JWT key pair (private_key.pem / public_key.pem, git-ignored)
python generate_keys.py

# 4. Configure the environment
cp .env.example .env             # then edit the values

# 5. Run the API
uvicorn main:app --reload
```

- Interactive API docs: <http://127.0.0.1:8000/docs> (disabled when
  `ENVIRONMENT=production`)
- ReDoc: <http://127.0.0.1:8000/redoc>

## Environment variables

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `DATABASE_URL` | no | `sqlite:///./aura_fragrance.db` | SQLAlchemy database URL (SQLite or PostgreSQL) |
| `ENVIRONMENT` | no | `development` | Set to `production` to disable `/docs`, `/redoc`, `/openapi.json` and enable HSTS |
| `FRONTEND_URL` | no | `http://localhost:3000` | CORS allow-list, comma-separated origins |
| `ADMIN_EMAIL` | for admin seed | - | Email of the first admin account |
| `ADMIN_PASSWORD` | for admin seed | - | Password of the first admin account (min 8 chars, never commit it) |
| `JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY` | no | key files | PEM contents as env alternative to `*.pem` files |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | no | `120` | JWT lifetime |
| `SENDER_EMAIL` | for OTP | - | Gmail address used to send OTP mails |
| `APP_PASSWORD` | for OTP | - | Gmail app password |
| `TRUST_PROXY` | no | `false` | Set `true` only behind Vercel/nginx so `X-Forwarded-For` is trusted for rate limiting |
| `RATE_LIMIT_ENABLED` | no | `true` | Set `false` only for local debugging |
| `LOG_LEVEL` | no | `INFO` | Python logging level |

## Tests

```bash
pytest -q
```

The suite runs in-process with `fastapi.testclient` (no server required) and
covers authentication, RBAC, catalogue, cart, checkout (stock, coupons),
OTP/password reset, contact and account blocking.

## API contract notes (for the frontend / integration team)

- `POST /register` no longer accepts a `role` field - every self-registered
  account is a `customer`. Admin accounts are created via `ADMIN_EMAIL` /
  `ADMIN_PASSWORD` on startup.
- `POST /reset-password` now requires an `otp` field. Flow:
  `POST /send-otp` -> user receives code -> `POST /reset-password`
  with `{email, new_password, otp}`.
- `POST /orders/checkout` accepts an optional `coupon_code`; the discount is
  computed server-side and returned as `discount` / `total_amount`.
- Checkout creates orders as **`Pending`**, so the customer can cancel them
  via `PUT /orders/{order_id}/cancel` until the store confirms the order.
- `PUT /admin/orders/{order_id}/status` (admin only) moves an order through
  `Pending` / `Confirmed` / `Shipped` / `Delivered` / `Cancelled`
  (case-insensitive input). Cancelling restores stock exactly once, and
  reactivating a `Cancelled` order re-reserves stock exactly once as well
  (atomic claim, safe under concurrent requests); reactivation returns
  `400` when stock is insufficient.
- `PUT /orders/{order_id}/cancel` cancels an order **only when its status is
  `Pending`**; `Confirmed` / `Shipped` / `Delivered` orders return `400`
  ("Order cannot be cancelled once confirmed"). A successful cancel restores
  the ordered stock atomically.
- `GET /orders/{order_id}` returns one order **with its line items**
  (product name, image, quantity, `price_at_purchase`, `line_total`).
  Own orders only; another customer's order returns `404`.
  `GET /admin/orders/{order_id}` returns the same plus `customer`
  contact details (id, name, email, phone) - admin only.
- `PUT /change-password` (authenticated) changes the signed-in user's
  password after verifying `current_password`; body is
  `{current_password, new_password}` (min 8 chars, must differ from the
  current one), rate-limited to 5/min.
- OTP codes are **single-use**: `POST /verify-otp` consumes the code. For a
  password reset, pass the code **directly** to `POST /reset-password` and
  do not call `/verify-otp` first with the same code.
- `GET /products`, `/admin/orders`, `/admin/customers`, `/admin/inquiries`
  accept `skip` and `limit` (max 100, default 100).
- Login uses OAuth2 form encoding (`application/x-www-form-urlencoded`
  fields `username` and `password`), not JSON.

## Security notes

- Passwords: bcrypt (72-byte limit documented), minimum 8 characters enforced
  by schema validation.
- JWT: ES256 (P-256) keys, `iat` + `exp` claims. Keys live in git-ignored
  `*.pem` files or environment variables - never in the repository.
- Rate limits: login 5/min, register 10/min, reset-password 10/min,
  send-otp 5/min, verify-otp 10/min, contact 5/min (per client IP).
- OTP codes: `secrets`-based, 5 minute TTL, 5 attempts max, single-use.
- Checkout: single transaction with conditional stock UPDATE to prevent
  overselling under concurrency.
- The OTP store is in-memory; multi-worker/serverless deployments should
  move it to Redis.

## Project structure

```
main.py          FastAPI app, routes, schemas, RBAC
auth.py          Password hashing + ES256 JWT helpers
models.py        SQLAlchemy table definitions
database.py      Engine/session setup + lightweight startup migration
otp_service.py   OTP generation, SMTP delivery, verification
generate_keys.py Creates the JWT key pair
test_api.py      End-to-end pytest suite
```

## License

See [LICENSE](LICENSE).
