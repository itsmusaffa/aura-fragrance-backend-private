"""Aura Fragrance World - integrated production API (FastAPI)."""
import logging
import os
from contextlib import asynccontextmanager
from decimal import Decimal
from typing import Optional

import jwt
from fastapi.responses import JSONResponse
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import field_validator, BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import ObjectDeletedError

import auth
import models
import otp_service
from database import SessionLocal, engine, ensure_order_columns, get_db

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger("aura")

# ---------------------------------------------------------------------------
# Schema bootstrap (+ lightweight migration for pre-existing databases)
# ---------------------------------------------------------------------------
models.Base.metadata.create_all(bind=engine)
ensure_order_columns()


# ---------------------------------------------------------------------------
# Startup: seed the first admin account from environment configuration.
# No credentials are hard-coded in the repository.
# ---------------------------------------------------------------------------
def seed_default_admin() -> None:
    admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    admin_password = os.getenv("ADMIN_PASSWORD", "")
    if not admin_email or not admin_password:
        logger.warning(
            "ADMIN_EMAIL / ADMIN_PASSWORD not set - skipping admin seed. "
            "Set both to create the first admin account."
        )
        return
    if len(admin_password) < 8:
        logger.error("ADMIN_PASSWORD must be at least 8 characters - skipping admin seed.")
        return

    db = SessionLocal()
    try:
        if db.query(models.User).filter(models.User.email == admin_email).first():
            return
        admin_user = models.User(
            full_name=os.getenv("ADMIN_NAME", "Store Admin"),
            email=admin_email,
            hashed_password=auth.get_password_hash(admin_password),
            phone=os.getenv("ADMIN_PHONE"),
            address=os.getenv("ADMIN_ADDRESS"),
            role="admin",
            blocked=False,
        )
        db.add(admin_user)
        db.commit()
        logger.info("Seeded default admin account for %s", admin_email)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed_default_admin()
    yield


is_prod = os.getenv("ENVIRONMENT") == "production"
import time

# Per-account brute-force protection: lock account for 15 minutes after 5 failed login attempts
_LOGIN_FAILURES: dict[str, list] = {}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 900


# Structured security audit logger for administrative mutations and honeypot triggers
audit_logger = logging.getLogger("aura.audit")


# Honeypot trap for common scanner/probe paths with proxy-aware IP banning (24h TTL)
_BANNED_IPS: dict[str, float] = {}
_HONEYPOT_PREFIXES = ("/wp-admin", "/wp-login.php", "/phpmyadmin", "/admin.php", "/.env")

app = FastAPI(
    title="Aura Fragrance World - Integrated Production API",
    docs_url=None if is_prod else "/docs",
    redoc_url=None if is_prod else "/redoc",
    openapi_url=None if is_prod else "/openapi.json",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------
def client_address(request: Request) -> str:
    """Rate-limit key = client IP.

    X-Forwarded-For is only trusted when TRUST_PROXY is explicitly enabled;
    otherwise a client could spoof the header to rotate its own key.
    """
    if os.getenv("TRUST_PROXY", "").strip().lower() in {"1", "true", "yes"}:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return get_remote_address(request)


limiter = Limiter(
    key_func=client_address,
    enabled=os.getenv("RATE_LIMIT_ENABLED", "true").strip().lower()
    not in {"0", "false", "no"},
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    if is_prod:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
    return response


allowed_origins = [
    origin.strip()
    for origin in os.getenv("FRONTEND_URL", "http://localhost:3000").split(",")
    if origin.strip()
]

@app.middleware("http")
async def admin_audit_middleware(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/admin") and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        audit_logger.warning(
            "ADMIN_AUDIT | method=%s path=%s status=%s client=%s",
            request.method,
            request.url.path,
            response.status_code,
            request.client.host if request.client else "unknown",
        )
    return response


@app.middleware("http")
async def honeypot_security_middleware(request: Request, call_next):
    client_ip = client_address(request)
    now_ts = time.time()
    if _BANNED_IPS.get(client_ip, 0.0) > now_ts:
        return JSONResponse(status_code=403, content={"detail": "Access denied: IP temporarily banned"})
    _BANNED_IPS.pop(client_ip, None)
    req_path = request.url.path.lower()
    if any(req_path == pr or req_path.startswith(pr + "/") for pr in _HONEYPOT_PREFIXES):
        audit_logger.warning("HONEYPOT_TRIGGERED | ip=%s path=%s", client_ip, request.url.path)
        if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
            _BANNED_IPS[client_ip] = now_ts + 86400
        return JSONResponse(status_code=403, content={"detail": "Unauthorized probe detected and logged"})
    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# ---------------------------------------------------------------------------
# Server-side coupon table (shared by /coupons/validate and checkout so the
# client can never dictate the discount amount).
# ---------------------------------------------------------------------------
COUPONS: dict[str, Decimal] = {
    "AURA10": Decimal("0.10"),
    "LUXURY15": Decimal("0.15"),
    "WELCOME20": Decimal("0.20"),
}


def resolve_coupon(code: str, subtotal: Decimal) -> tuple[str, Decimal]:
    normalized = code.strip().upper()
    rate = COUPONS.get(normalized)
    if rate is None:
        raise HTTPException(status_code=400, detail="Invalid or expired coupon code")
    discount = (subtotal * rate).quantize(Decimal("0.01"))
    return normalized, discount


# ============================= PYDANTIC SCHEMAS =============================
class UserRegister(BaseModel):
    # NOTE: `role` is intentionally absent. The server always creates
    # customers; privilege changes must never come from the client.
    full_name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=5, max_length=100)
    password: str = Field(min_length=8, max_length=128)
    @field_validator("password")
    @classmethod
    def _reject_breached_password(cls, v: str) -> str:
        if auth.is_breached_password(v):
            raise ValueError("Password is too common and found in breach lists")
        return v
    phone: Optional[str] = Field(default=None, max_length=20)
    address: Optional[str] = Field(default=None, max_length=500)


class ProfileUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    phone: Optional[str] = Field(default=None, max_length=20)
    address: Optional[str] = Field(default=None, max_length=500)


class PasswordResetRequest(BaseModel):
    email: str = Field(min_length=5, max_length=100)
    new_password: str = Field(min_length=8, max_length=128)
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class PerfumeCreate(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    brand_name: str = Field(min_length=1, max_length=100)
    category_name: str = Field(min_length=1, max_length=100)
    gender: str
    price: float = Field(gt=0, le=1_000_000)
    size_ml: int = Field(default=100, gt=0, le=5000)
    description: Optional[str] = Field(default=None, max_length=5000)
    image_url: Optional[str] = Field(default=None, max_length=500)
    stock: int = Field(ge=0)


class PerfumeUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=150)
    price: Optional[float] = Field(default=None, gt=0, le=1_000_000)
    stock: Optional[int] = Field(default=None, ge=0)
    description: Optional[str] = Field(default=None, max_length=5000)
    image_url: Optional[str] = Field(default=None, max_length=500)


class CartAdd(BaseModel):
    perfume_id: int
    quantity: int = Field(default=1, ge=1, le=20)


class OrderCheckout(BaseModel):
    shipping_address: str = Field(min_length=5, max_length=500)
    coupon_code: Optional[str] = Field(default=None, max_length=20)


class ContactCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=5, max_length=100)
    subject: Optional[str] = Field(default="General Inquiry", max_length=200)
    message: str = Field(min_length=1, max_length=5000)


class CouponValidate(BaseModel):
    code: str = Field(min_length=1, max_length=20)
    subtotal: float = Field(ge=0)


class OrderStatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=30)


class OTPRequest(BaseModel):
    email: str = Field(min_length=5, max_length=100)


class OTPVerify(BaseModel):
    email: str = Field(min_length=5, max_length=100)
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


# ============================= AUTH & RBAC =============================
# Authenticate current user from Bearer JWT and reject blocked accounts
def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
):
    try:
        payload = auth.decode_access_token(token)
        email = payload.get("sub")
        if not isinstance(email, str):
            raise HTTPException(status_code=401, detail="Invalid token")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Token expired or invalid")

    now_ts = time.time()
    fail_info = _LOGIN_FAILURES.get(email)
    if fail_info and fail_info[1] > now_ts:
        remaining = int((fail_info[1] - now_ts) // 60) + 1
        raise HTTPException(
            status_code=429,
            detail=f"Account temporarily locked due to too many failed attempts. Try again in {remaining} minute(s).",
        )
    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    if user.blocked:
        raise HTTPException(
            status_code=403,
            detail="Your account has been suspended by the store administrator.",
        )
    return user


def get_admin_user(current_user: models.User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied: Admins only")
    return current_user


# ============ 1. AUTHENTICATION, PROFILE & PASSWORD RESET ============
# Register a new customer account with strong password validation and bcrypt hashing
# Revoke the active JWT token immediately upon user logout
@app.post("/logout")
def logout(
    token: str = Depends(oauth2_scheme),
    _current_user: models.User = Depends(get_current_user),
):
    auth.revoke_token(token)
    return {"message": "Successfully logged out and token revoked"}

@app.post("/register", tags=["Authentication"])
@limiter.limit("10/minute")
def register(request: Request, user: UserRegister, db: Session = Depends(get_db)):
    email = user.email.strip().lower()
    if db.query(models.User).filter(models.User.email == email).first():
        raise HTTPException(status_code=400, detail="Email is already registered.")
    new_user = models.User(
        full_name=user.full_name.strip(),
        email=email,
        hashed_password=auth.get_password_hash(user.password),
        phone=user.phone,
        address=user.address,
        role="customer",  # never trust the client for privilege decisions
    )
    db.add(new_user)
    try:
        db.commit()
    except IntegrityError:
        # A concurrent request registered the same email between our
        # pre-check and the INSERT (unique constraint) -> same 400, not 500.
        db.rollback()
        raise HTTPException(status_code=400, detail="Email is already registered.")
    db.refresh(new_user)
    return {
        "id": new_user.id,
        "full_name": new_user.full_name,
        "email": new_user.email,
        "role": new_user.role,
    }


# Authenticate user credentials with IP rate limiting and per-account lockout enforcement
@app.post("/login", tags=["Authentication"])
@limiter.limit("5/minute")
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    email = form_data.username.strip().lower()
    now_ts = time.time()
    fail_rec = _LOGIN_FAILURES.get(email)
    if fail_rec and fail_rec[1] > now_ts:
        mins = int((fail_rec[1] - now_ts) // 60) + 1
        raise HTTPException(status_code=429, detail=f"Account temporarily locked. Try again in {mins} minute(s).")
    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None or not auth.verify_password(form_data.password, user.hashed_password):
        cnt, _ = _LOGIN_FAILURES.get(email, [0, 0.0])
        cnt += 1
        _LOGIN_FAILURES[email] = [cnt, (time.time() + LOCKOUT_SECONDS) if cnt >= MAX_LOGIN_ATTEMPTS else 0.0]
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if user.blocked:
        raise HTTPException(
            status_code=403,
            detail="Your account has been suspended by the store administrator.",
        )
    token = auth.create_access_token(data={"sub": user.email, "role": user.role})
    _LOGIN_FAILURES.pop(email, None)
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": user.role,
        "full_name": user.full_name,
    }


# Verify OTP, update password hash, and invalidate all previously issued user tokens
@app.post("/reset-password", tags=["Authentication"])
@limiter.limit("10/minute")
def reset_password(
    request: Request, data: PasswordResetRequest, db: Session = Depends(get_db)
):
    """Reset a password only after proving mailbox ownership via OTP.

    Without the OTP anyone knowing an email could take over the account, so
    the code issued by /send-otp is mandatory here.
    """
    email = data.email.strip().lower()
    if not otp_service.verify_otp_code(email, data.otp):
        raise HTTPException(status_code=400, detail="Invalid or expired OTP code")

    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None:
        # Do not reveal whether the account exists.
        return {
            "message": "If an account with this email exists, it has been reset."
        }
    if auth.is_breached_password(data.new_password):
        raise HTTPException(status_code=422, detail="Password is too common and found in breach lists")
    user.hashed_password = auth.get_password_hash(data.new_password)
    auth.invalidate_user_tokens(user.email)
    _LOGIN_FAILURES.pop(user.email.lower(), None)
    db.commit()
    return {"message": "Password reset successfully."}


@app.put("/change-password", tags=["Authentication"])
@limiter.limit("5/minute")
def change_password(
    request: Request,
    data: PasswordChange,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """Change the signed-in user's password after verifying the old one."""
    if not auth.verify_password(data.current_password, current_user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if data.new_password == data.current_password:
        raise HTTPException(
            status_code=400,
            detail="New password must be different from the current password",
        )
    if auth.is_breached_password(data.new_password):
        raise HTTPException(status_code=422, detail="Password is too common and found in breach lists")
    current_user.hashed_password = auth.get_password_hash(data.new_password)
    auth.invalidate_user_tokens(current_user.email)
    db.commit()
    return {"message": "Password changed successfully."}


@app.get("/profile", tags=["Customer"])
def get_profile(current_user: models.User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "full_name": current_user.full_name,
        "email": current_user.email,
        "phone": current_user.phone,
        "address": current_user.address,
        "role": current_user.role,
        "blocked": current_user.blocked,
    }


@app.put("/profile", tags=["Customer"])
def update_profile(
    data: ProfileUpdate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    if data.full_name is not None:
        current_user.full_name = data.full_name.strip()
    if data.phone is not None:
        current_user.phone = data.phone
    if data.address is not None:
        current_user.address = data.address
    db.commit()
    db.refresh(current_user)
    return {
        "id": current_user.id,
        "full_name": current_user.full_name,
        "email": current_user.email,
        "phone": current_user.phone,
        "address": current_user.address,
        "role": current_user.role,
    }


# ==================== 2. PUBLIC STOREFRONT & CONTACT ====================
@app.get("/categories", tags=["Public Store"])
def get_all_categories(db: Session = Depends(get_db)):
    return db.query(models.Category).all()


@app.get("/brands", tags=["Public Store"])
def get_all_brands(db: Session = Depends(get_db)):
    return db.query(models.Brand).all()


# List products with multi-field case-insensitive search (?q=) and category, brand, and gender filters
@app.get("/products", tags=["Public Store"])
def get_products(
    q: Optional[str] = None,
    category: Optional[str] = None,
    brand: Optional[str] = None,
    gender: Optional[str] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(models.Perfume)
    if q and q.strip():
        term = f"%{q.strip()}%"
        query = (
            query.outerjoin(models.Brand)
            .outerjoin(models.Category)
            .filter(
                models.Perfume.name.ilike(term)
                | models.Perfume.description.ilike(term)
                | models.Perfume.gender.ilike(term)
                | models.Brand.name.ilike(term)
                | models.Category.name.ilike(term)
            )
            .distinct()
        )
    if category:
        query = query.join(models.Category).filter(models.Category.name.ilike(category))
    if brand:
        query = query.join(models.Brand).filter(models.Brand.name.ilike(brand))
    if gender:
        query = query.filter(models.Perfume.gender.ilike(gender))

    # Deterministic order: offset/limit pagination is undefined without
    # ORDER BY - rows could repeat or vanish between pages.
    perfumes = query.order_by(models.Perfume.id).offset(skip).limit(limit).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "brand": p.brand.name if p.brand else None,
            "category": p.category.name if p.category else None,
            "gender": p.gender,
            "price": p.price,
            "size_ml": p.size_ml,
            "description": p.description,
            "image_url": p.image_url,
            "stock": p.stock,
        }
        for p in perfumes
    ]


@app.get("/products/men", tags=["Public Store"])
def get_men_perfumes(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db),
):
    return get_products(gender="Men", skip=skip, limit=limit, db=db)


@app.get("/products/women", tags=["Public Store"])
def get_women_perfumes(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db),
):
    return get_products(gender="Women", skip=skip, limit=limit, db=db)


@app.get("/products/{perfume_id}", tags=["Public Store"])
def get_single_perfume(perfume_id: int, db: Session = Depends(get_db)):
    p = db.query(models.Perfume).filter(models.Perfume.id == perfume_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Perfume not found")
    return {
        "id": p.id,
        "name": p.name,
        "brand": p.brand.name if p.brand else None,
        "category": p.category.name if p.category else None,
        "gender": p.gender,
        "price": p.price,
        "size_ml": p.size_ml,
        "description": p.description,
        "image_url": p.image_url,
        "stock": p.stock,
    }


@app.post("/contact", tags=["Public Store"])
@limiter.limit("5/minute")
def submit_contact_message(
    request: Request, data: ContactCreate, db: Session = Depends(get_db)
):
    msg = models.ContactMessage(
        name=data.name,
        email=data.email,
        subject=data.subject,
        message=data.message,
    )
    db.add(msg)
    db.commit()
    return {"message": "Thank you! Your inquiry has been received."}


# ============ 3. SHOPPING CART, COUPON & CHECKOUT ============
@app.post("/cart", tags=["Cart & Orders"])
def add_to_cart(
    item: CartAdd,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    perfume = db.query(models.Perfume).filter(models.Perfume.id == item.perfume_id).first()
    if not perfume:
        raise HTTPException(status_code=404, detail="Perfume not found")

    existing = (
        db.query(models.CartItem)
        .filter(
            models.CartItem.user_id == current_user.id,
            models.CartItem.perfume_id == item.perfume_id,
        )
        .first()
    )

    if existing:
        # Atomic SQL increment: two concurrent adds can never lose one of
        # the updates (a read-modify-write here would overwrite the other).
        db.query(models.CartItem).filter(
            models.CartItem.id == existing.id
        ).update(
            {"quantity": models.CartItem.quantity + item.quantity},
            synchronize_session=False,
        )
        db.refresh(existing)
        requested = existing.quantity
    else:
        requested = item.quantity
        db.add(
            models.CartItem(
                user_id=current_user.id,
                perfume_id=item.perfume_id,
                quantity=item.quantity,
            )
        )
        db.flush()  # assign the cart row id before the stock check

    # Stock must cover the *combined* quantity. Checked inside the same
    # transaction, so a failure rolls the cart change back as well.
    try:
        db.refresh(perfume)  # re-read stock written by any concurrent checkout
    except ObjectDeletedError:
        # An admin deleted the product while this request was in flight.
        db.rollback()
        raise HTTPException(status_code=404, detail="Perfume not found")
    if perfume.stock < requested:
        db.rollback()
        raise HTTPException(status_code=400, detail="Insufficient stock available")

    db.commit()
    return {"message": "Added to cart successfully"}


@app.get("/cart", tags=["Cart & Orders"])
def view_cart(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    items = (
        db.query(models.CartItem)
        .filter(models.CartItem.user_id == current_user.id)
        .all()
    )
    cart_data = []
    total_price = Decimal("0")
    for c in items:
        subtotal = c.perfume.price * c.quantity
        total_price += subtotal
        cart_data.append(
            {
                "cart_item_id": c.id,
                "perfume_id": c.perfume.id,
                "name": c.perfume.name,
                "price": float(c.perfume.price),
                "quantity": c.quantity,
                "subtotal": float(subtotal),
                "image_url": c.perfume.image_url,
            }
        )
    return {"items": cart_data, "total_price": float(total_price)}


@app.delete("/cart/{cart_item_id}", tags=["Cart & Orders"])
def remove_from_cart(
    cart_item_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    cart_item = (
        db.query(models.CartItem)
        .filter(
            models.CartItem.id == cart_item_id,
            models.CartItem.user_id == current_user.id,
        )
        .first()
    )
    if not cart_item:
        raise HTTPException(status_code=404, detail="Cart item not found")
    db.delete(cart_item)
    db.commit()
    return {"message": "Item removed from cart"}


@app.post("/coupons/validate", tags=["Cart & Orders"])
@limiter.limit("30/minute")
def validate_coupon(request: Request, data: CouponValidate):
    subtotal = Decimal(str(data.subtotal)).quantize(Decimal("0.01"))
    code, discount = resolve_coupon(data.code, subtotal)
    return {
        "code": code,
        "discount": float(discount),
        "final_total": float(subtotal - discount),
    }


# Process customer checkout with coupon discount calculation and atomic inventory deduction
@app.post("/orders/checkout", tags=["Cart & Orders"])
def checkout_order(
    data: OrderCheckout,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """Place an order in a single transaction.

    Stock is reserved with an atomic conditional UPDATE
    (``stock - qty WHERE stock >= qty``) so two concurrent checkouts can
    never oversell, and a failure anywhere rolls back the whole order.
    """
    if current_user.role == 'admin':
        raise HTTPException(status_code=403, detail='Admin accounts cannot place customer orders')
    cart_items = (
        db.query(models.CartItem)
        .filter(models.CartItem.user_id == current_user.id)
        .all()
    )
    if not cart_items:
        raise HTTPException(status_code=400, detail="Your cart is empty")

    subtotal = Decimal("0")
    for c in cart_items:
        if c.perfume is None:
            # Legacy databases may hold orphan cart rows (product deleted
            # while foreign keys were off) - fail cleanly instead of a 500.
            raise HTTPException(
                status_code=400, detail="A cart item is no longer available"
            )
        subtotal += c.perfume.price * c.quantity

    coupon_code: Optional[str] = None
    discount = Decimal("0")
    if data.coupon_code:
        coupon_code, discount = resolve_coupon(data.coupon_code, subtotal)
    total = subtotal - discount

    # 1) Claim the cart rows we just read. A duplicate submit (double click
    #    or a second tab) finds its rows already gone and aborts here,
    #    before any stock is touched - so one cart can never become two
    #    orders with double stock deduction.
    claimed = (
        db.query(models.CartItem)
        .filter(
            models.CartItem.user_id == current_user.id,
            models.CartItem.id.in_([c.id for c in cart_items]),
        )
        .delete(synchronize_session=False)
    )
    if claimed != len(cart_items):
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="Your cart changed while checking out, please review and try again",
        )

    # 2) Reserve stock atomically (one UPDATE per line, checked by rowcount).
    for c in cart_items:
        reserved = (
            db.query(models.Perfume)
            .filter(
                models.Perfume.id == c.perfume_id,
                models.Perfume.stock >= c.quantity,
            )
            .update(
                {"stock": models.Perfume.stock - c.quantity},
                synchronize_session=False,
            )
        )
        if reserved != 1:
            db.rollback()
            raise HTTPException(
                status_code=400, detail=f"Not enough stock for {c.perfume.name}"
            )

    # 3) Create the order and its line items - one commit. The cart rows
    #    were already claimed in step 1 (same transaction).
    new_order = models.Order(
        user_id=current_user.id,
        total_amount=total,
        discount_amount=discount,
        coupon_code=coupon_code,
        shipping_address=data.shipping_address,
        # Orders start as Pending so the customer can still cancel them;
        # the store moves them to Confirmed via PUT /admin/orders/{id}/status.
        status="Pending",
    )
    db.add(new_order)
    db.flush()  # obtain order.id inside the same transaction

    for c in cart_items:
        db.add(
            models.OrderItem(
                order_id=new_order.id,
                perfume_id=c.perfume_id,
                quantity=c.quantity,
                price_at_purchase=c.perfume.price,
            )
        )

    db.commit()
    return {
        "message": "Order placed successfully",
        "order_id": new_order.id,
        "subtotal": float(subtotal),
        "discount": float(discount),
        "coupon_code": coupon_code,
        "total_amount": float(total),
    }


@app.get("/orders/my", tags=["Cart & Orders"])
def get_my_orders(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    orders = (
        db.query(models.Order)
        .filter(models.Order.user_id == current_user.id)
        .order_by(models.Order.created_at.desc(), models.Order.id.desc())
        .all()
    )
    return [
        {
            "order_id": o.id,
            "total_amount": float(o.total_amount),
            "discount_amount": float(o.discount_amount or Decimal("0")),
            "coupon_code": o.coupon_code,
            "status": o.status,
            "shipping_address": o.shipping_address,
            "created_at": o.created_at,
        }
        for o in orders
    ]


def _order_detail(order: models.Order) -> dict:
    """Serialize one order with its line items (shared by user + admin)."""
    items = [
        {
            "order_item_id": item.id,
            "perfume_id": item.perfume_id,
            "name": item.perfume.name if item.perfume else None,
            "image_url": item.perfume.image_url if item.perfume else None,
            "quantity": item.quantity,
            "price_at_purchase": float(item.price_at_purchase),
            "line_total": float(item.price_at_purchase * item.quantity),
        }
        for item in order.items
    ]
    return {
        "order_id": order.id,
        "status": order.status,
        "total_amount": float(order.total_amount),
        "discount_amount": float(order.discount_amount or Decimal("0")),
        "coupon_code": order.coupon_code,
        "shipping_address": order.shipping_address,
        "created_at": order.created_at,
        "items": items,
    }


@app.get("/orders/{order_id}", tags=["Cart & Orders"])
def get_order_detail(
    order_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """One order with line items - own orders only (others' -> 404)."""
    order = (
        db.query(models.Order)
        .filter(
            models.Order.id == order_id,
            models.Order.user_id == current_user.id,
        )
        .first()
    )
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return _order_detail(order)


# Cancel a pending order and restore reserved item quantities back to inventory
@app.put("/orders/{order_id}/cancel", tags=["Cart & Orders"])
def cancel_order(
    order_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """Cancel a pending order and restore its stock in one transaction.

    Only `Pending` orders may be cancelled; anything already `Confirmed`,
    `Shipped` or `Delivered` is rejected with 400.
    """
    order = (
        db.query(models.Order)
        .filter(
            models.Order.id == order_id,
            models.Order.user_id == current_user.id,  # other users' orders -> 404
        )
        .first()
    )
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")

    if order.status.lower() != "pending":
        raise HTTPException(
            status_code=400,
            detail="Order cannot be cancelled once confirmed",
        )

    # Atomically claim the order: only one request can flip Pending ->
    # Cancelled, so stock can never be restored twice under concurrency.
    claimed = (
        db.query(models.Order)
        .filter(
            models.Order.id == order.id,
            func.lower(models.Order.status) == "pending",
        )
        .update({"status": "Cancelled"}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        db.refresh(order)
        if order.status.lower() == "cancelled":
            raise HTTPException(status_code=400, detail="Order is already cancelled")
        raise HTTPException(
            status_code=400,
            detail="Order cannot be cancelled once confirmed",
        )

    # Restore stock in the SAME transaction as the status change:
    # a failure anywhere rolls back both, so stock and status never diverge.
    for item in order.items:
        db.query(models.Perfume).filter(models.Perfume.id == item.perfume_id).update(
            {"stock": models.Perfume.stock + item.quantity},
            synchronize_session=False,
        )

    db.commit()
    return {
        "message": "Order cancelled successfully",
        "order_id": order.id,
        "status": "Cancelled",
    }


# ============================= 4. ADMIN PANEL =============================
# Create a new perfume product in the catalog (Admin only)
@app.post("/admin/products", tags=["Admin Panel"])
def add_perfume(
    data: PerfumeCreate,
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    if data.gender not in ["Men", "Women", "Unisex"]:
        raise HTTPException(
            status_code=400, detail="Gender must be 'Men', 'Women', or 'Unisex'"
        )

    # Category/brand upsert + product insert happen in ONE transaction.
    category = (
        db.query(models.Category)
        .filter(models.Category.name.ilike(data.category_name))
        .first()
    )
    if not category:
        category = models.Category(name=data.category_name.strip().title())
        db.add(category)
        db.flush()

    brand = (
        db.query(models.Brand).filter(models.Brand.name.ilike(data.brand_name)).first()
    )
    if not brand:
        brand = models.Brand(name=data.brand_name.strip().title())
        db.add(brand)
        db.flush()

    new_perfume = models.Perfume(
        name=data.name,
        gender=data.gender,
        price=data.price,
        size_ml=data.size_ml,
        description=data.description,
        image_url=data.image_url,
        stock=data.stock,
        category_id=category.id,
        brand_id=brand.id,
    )
    db.add(new_perfume)
    try:
        db.commit()
    except IntegrityError:
        # Two admins submitted the same new category/brand at once
        # (unique constraint) -> roll everything back and ask to retry.
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Category or brand was created concurrently, please retry",
        )
    db.refresh(new_perfume)
    return {
        "message": "Perfume added successfully",
        "id": new_perfume.id,
        "name": new_perfume.name,
    }


@app.put("/admin/products/{perfume_id}", tags=["Admin Panel"])
def update_perfume(
    perfume_id: int,
    data: PerfumeUpdate,
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    perfume = db.query(models.Perfume).filter(models.Perfume.id == perfume_id).first()
    if not perfume:
        raise HTTPException(status_code=404, detail="Perfume not found")

    if data.name is not None:
        perfume.name = data.name
    if data.price is not None:
        perfume.price = data.price
    if data.stock is not None:
        perfume.stock = data.stock
    if data.description is not None:
        perfume.description = data.description
    if data.image_url is not None:
        perfume.image_url = data.image_url

    db.commit()
    return {"message": "Perfume updated successfully", "id": perfume.id}


@app.delete("/admin/products/{perfume_id}", tags=["Admin Panel"])
def delete_perfume(
    perfume_id: int,
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    perfume = db.query(models.Perfume).filter(models.Perfume.id == perfume_id).first()
    if not perfume:
        raise HTTPException(status_code=404, detail="Perfume not found")

    # Order history must never lose its product reference.
    referenced = (
        db.query(models.OrderItem)
        .filter(models.OrderItem.perfume_id == perfume_id)
        .first()
    )
    if referenced:
        raise HTTPException(
            status_code=409,
            detail="Cannot delete: product is referenced by existing orders",
        )

    # Remove live cart references explicitly (works on old and new schemas).
    db.query(models.CartItem).filter(
        models.CartItem.perfume_id == perfume_id
    ).delete(synchronize_session=False)

    db.delete(perfume)
    try:
        db.commit()
    except IntegrityError:
        # An order for this product slipped in between the pre-check above
        # and this DELETE (FK RESTRICT) -> 409, not a 500.
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Cannot delete: product is referenced by existing orders",
        )
    return {"message": "Perfume deleted successfully"}


@app.get("/admin/orders", tags=["Admin Panel"])
def get_all_orders(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    orders = (
        db.query(models.Order)
        .order_by(models.Order.created_at.desc(), models.Order.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return [
        {
            "order_id": o.id,
            "customer_name": o.user.full_name if o.user else None,
            "total_amount": float(o.total_amount),
            "discount_amount": float(o.discount_amount or Decimal("0")),
            "coupon_code": o.coupon_code,
            "status": o.status,
            "shipping_address": o.shipping_address,
            "created_at": o.created_at,
        }
        for o in orders
    ]


@app.get("/admin/orders/{order_id}", tags=["Admin Panel"])
def get_admin_order_detail(
    order_id: int,
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    """Full order detail for admins: line items + customer contact info."""
    order = db.query(models.Order).filter(models.Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    detail = _order_detail(order)
    detail["customer"] = {
        "id": order.user.id if order.user else None,
        "full_name": order.user.full_name if order.user else None,
        "email": order.user.email if order.user else None,
        "phone": order.user.phone if order.user else None,
    }
    return detail


# Canonical spelling for every status the order lifecycle may hold.
ORDER_STATUSES = {
    "pending": "Pending",
    "confirmed": "Confirmed",
    "shipped": "Shipped",
    "delivered": "Delivered",
    "cancelled": "Cancelled",
}


@app.put("/admin/orders/{order_id}/status", tags=["Admin Panel"])
def update_order_status(
    order_id: int,
    data: OrderStatusUpdate,
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    """Admin updates an order's status with correct stock bookkeeping.

    - -> Cancelled   : stock is restored (+quantity per line item), exactly
                       once even under concurrent requests
    - Cancelled -> * : stock is re-reserved atomically (400 if sold out)
    - any other move : plain status change
    """
    new_status = ORDER_STATUSES.get(data.status.strip().lower())
    if new_status is None:
        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid status. Allowed: Pending, Confirmed, "
                "Shipped, Delivered, Cancelled"
            ),
        )

    order = db.query(models.Order).filter(models.Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")

    if order.status == new_status:
        return {
            "message": f"Order is already {new_status}",
            "order_id": order.id,
            "status": order.status,
        }

    old_status = order.status

    # Atomic claim for EVERY transition: the row must still be in the exact
    # status we read. This gives two guarantees at once:
    #   - the stock bookkeeping below runs exactly once (no double restore
    #     and no double re-reserve under duplicate/concurrent requests)
    #   - this request can never overwrite a concurrent change (e.g. an
    #     admin confirm racing the customer's own cancel)
    claimed = (
        db.query(models.Order)
        .filter(
            models.Order.id == order.id,
            models.Order.status == old_status,
        )
        .update({"status": new_status}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        db.refresh(order)
        return {
            "message": "Order status changed by another request",
            "order_id": order.id,
            "status": order.status,
        }

    if new_status == "Cancelled":
        # Stock was reserved at checkout -> give it back, same transaction.
        for item in order.items:
            db.query(models.Perfume).filter(
                models.Perfume.id == item.perfume_id
            ).update(
                {"stock": models.Perfume.stock + item.quantity},
                synchronize_session=False,
            )
    elif old_status.lower() == "cancelled":
        # Reinstating a cancelled order must re-reserve its stock,
        # otherwise the shop could sell items it no longer has. Runs in the
        # SAME transaction as the claim: a failure rolls the claim back too,
        # so status and stock never diverge.
        for item in order.items:
            reserved = (
                db.query(models.Perfume)
                .filter(
                    models.Perfume.id == item.perfume_id,
                    models.Perfume.stock >= item.quantity,
                )
                .update(
                    {"stock": models.Perfume.stock - item.quantity},
                    synchronize_session=False,
                )
            )
            if reserved != 1:
                db.rollback()
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "Not enough stock to reactivate this order "
                        f"({item.perfume.name})"
                    ),
                )
    # Plain transitions (Pending -> Confirmed, Shipped -> Delivered, ...)
    # move the status only; checkout already reserved the stock.

    db.commit()
    return {
        "message": "Order status updated",
        "order_id": order.id,
        "status": new_status,
    }


@app.get("/admin/customers", tags=["Admin Panel"])
def all_customers(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    customers = (
        db.query(models.User)
        .filter(models.User.role == "customer")
        .order_by(models.User.id)
        .offset(skip)
        .limit(limit)
        .all()
    )
    return [
        {
            "id": c.id,
            "full_name": c.full_name,
            "email": c.email,
            "phone": c.phone,
            "address": c.address,
            "blocked": c.blocked,
        }
        for c in customers
    ]


@app.put("/admin/customers/{user_id}/block", tags=["Admin Panel"])
def toggle_customer_block(
    user_id: int,
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    user = (
        db.query(models.User)
        .filter(models.User.id == user_id, models.User.role == "customer")
        .first()
    )
    if not user:
        raise HTTPException(status_code=404, detail="Customer not found")
    user.blocked = not user.blocked
    db.commit()
    return {"message": "Customer block status updated", "blocked": user.blocked}


@app.get("/admin/inquiries", tags=["Admin Panel"])
def get_contact_inquiries(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db),
    admin: models.User = Depends(get_admin_user),
):
    return (
        db.query(models.ContactMessage)
        .order_by(
            models.ContactMessage.created_at.desc(),
            models.ContactMessage.id.desc(),
        )
        .offset(skip)
        .limit(limit)
        .all()
    )


# ========================= 5. GMAIL OTP VERIFICATION =========================
# Initiate password reset by sending a time-limited OTP with per-email cooldown
@app.post("/send-otp", tags=["Authentication"])
@limiter.limit("5/minute")
def send_otp(request: Request, data: OTPRequest):
    try:
        success = otp_service.send_otp_email(data.email)
    except ValueError as exc:
        raise HTTPException(status_code=429, detail=str(exc))
    if not success:
        raise HTTPException(status_code=500, detail="Failed to send OTP email.")
    return {"message": f"6-digit OTP sent to {data.email}"}


@app.post("/verify-otp", tags=["Authentication"])
@limiter.limit("10/minute")
def verify_otp(request: Request, data: OTPVerify):
    is_valid = otp_service.verify_otp_code(data.email, data.otp, consume=False)
    if not is_valid:
        raise HTTPException(status_code=400, detail="Invalid or expired OTP code")
    return {"message": "OTP verified successfully", "verified": True}



