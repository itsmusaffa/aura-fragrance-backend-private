import os
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional
from jose import JWTError, jwt

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

import models, auth
from database import engine, get_db, SessionLocal

models.Base.metadata.create_all(bind=engine)

is_prod = os.getenv("ENVIRONMENT") == "production"
app = FastAPI(
    title="Aura Fragrance World - Integrated Production API",
    docs_url=None if is_prod else "/docs",
    redoc_url=None if is_prod else "/redoc",
    openapi_url=None if is_prod else "/openapi.json"
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=[os.getenv("FRONTEND_URL", "http://localhost:3000")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# Auto-seed default Admin matching Frontend (admin@aurafragrance.com / AuraAdmin@2026)
@app.on_event("startup")
def seed_default_admin():
    db = SessionLocal()
    try:
        admin_email = "admin@aurafragrance.com"
        if not db.query(models.User).filter(models.User.email == admin_email).first():
            admin_user = models.User(
                full_name="Aura Store Admin",
                email=admin_email,
                hashed_password=auth.get_password_hash("AuraAdmin@2026"),
                phone="+880 1700-000000",
                address="Banani, Dhaka, Bangladesh",
                role="admin",
                blocked=False
            )
            db.add(admin_user)
            db.commit()
    finally:
        db.close()

# ================= PYDANTIC SCHEMAS =================
class UserRegister(BaseModel):
    full_name: str
    email: str
    password: str
    phone: Optional[str] = None
    address: Optional[str] = None
    role: str = "customer"

class ProfileUpdate(BaseModel):
    full_name: Optional[str] = None
    phone: Optional[str] = None
    address: Optional[str] = None

class PasswordResetRequest(BaseModel):
    email: str
    new_password: str

class PerfumeCreate(BaseModel):
    name: str
    brand_name: str
    category_name: str
    gender: str
    price: float
    size_ml: int = 100
    description: Optional[str] = None
    image_url: Optional[str] = None
    stock: int

class PerfumeUpdate(BaseModel):
    name: Optional[str] = None
    price: Optional[float] = None
    stock: Optional[int] = None
    description: Optional[str] = None
    image_url: Optional[str] = None

class CartAdd(BaseModel):
    perfume_id: int
    quantity: int = 1

class OrderCheckout(BaseModel):
    shipping_address: str

class ContactCreate(BaseModel):
    name: str
    email: str
    subject: Optional[str] = "General Inquiry"
    message: str

class CouponValidate(BaseModel):
    code: str
    subtotal: float

# ================= AUTH & RBAC =================
def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])
        email = payload.get("sub")
        if not isinstance(email, str):
            raise HTTPException(status_code=401, detail="Invalid token")
    except JWTError:
        raise HTTPException(status_code=401, detail="Token expired or invalid")
    
    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    if user.blocked:
        raise HTTPException(status_code=403, detail="Your account has been suspended by the store administrator.")
    return user

def get_admin_user(current_user: models.User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied: Admins only")
    return current_user

# ================= 1. AUTHENTICATION, PROFILE & PASSWORD RESET =================
@app.post("/register", tags=["Authentication"])
def register(user: UserRegister, db: Session = Depends(get_db)):
    email = user.email.strip().lower()
    if db.query(models.User).filter(models.User.email == email).first():
        raise HTTPException(status_code=400, detail="Email is already registered.")
    new_user = models.User(
        full_name=user.full_name.strip(),
        email=email,
        hashed_password=auth.get_password_hash(user.password),
        phone=user.phone,
        address=user.address,
        role=user.role
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return {
        "id": new_user.id,
        "full_name": new_user.full_name,
        "email": new_user.email,
        "role": new_user.role
    }

@app.post("/login", tags=["Authentication"])
@limiter.limit("5/minute")
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):

    email = form_data.username.strip().lower()
    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None or not auth.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if user.blocked:
        raise HTTPException(status_code=403, detail="Your account has been suspended by the store administrator.")
    token = auth.create_access_token(data={"sub": user.email, "role": user.role})
    return {"access_token": token, "token_type": "bearer", "role": user.role, "full_name": user.full_name}

@app.post("/reset-password", tags=["Authentication"])
def reset_password(data: PasswordResetRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == data.email.strip().lower()).first()
    if not user:
        raise HTTPException(status_code=404, detail="No account found with this email.")
    user.hashed_password = auth.get_password_hash(data.new_password)
    db.commit()
    return {"message": "Password reset successfully."}

@app.get("/profile", tags=["Customer"])
def get_profile(current_user: models.User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "full_name": current_user.full_name,
        "email": current_user.email,
        "phone": current_user.phone,
        "address": current_user.address,
        "role": current_user.role,
        "blocked": current_user.blocked
    }

@app.put("/profile", tags=["Customer"])
def update_profile(data: ProfileUpdate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if data.full_name is not None: current_user.full_name = data.full_name
    if data.phone is not None: current_user.phone = data.phone
    if data.address is not None: current_user.address = data.address
    db.commit()
    db.refresh(current_user)
    return {
        "id": current_user.id,
        "full_name": current_user.full_name,
        "email": current_user.email,
        "phone": current_user.phone,
        "address": current_user.address,
        "role": current_user.role
    }

# ================= 2. PUBLIC STOREFRONT & CONTACT =================
@app.get("/categories", tags=["Public Store"])
def get_all_categories(db: Session = Depends(get_db)):
    return db.query(models.Category).all()

@app.get("/brands", tags=["Public Store"])
def get_all_brands(db: Session = Depends(get_db)):
    return db.query(models.Brand).all()

@app.get("/products", tags=["Public Store"])
def get_products(
    category: Optional[str] = None,
    brand: Optional[str] = None,
    gender: Optional[str] = None,
    db: Session = Depends(get_db)
):
    query = db.query(models.Perfume)
    if category:
        query = query.join(models.Category).filter(models.Category.name.ilike(category))
    if brand:
        query = query.join(models.Brand).filter(models.Brand.name.ilike(brand))
    if gender:
        query = query.filter(models.Perfume.gender.ilike(gender))
        
    perfumes = query.all()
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
            "stock": p.stock
        }
        for p in perfumes
    ]

@app.get("/products/men", tags=["Public Store"])
def get_men_perfumes(db: Session = Depends(get_db)):
    return get_products(gender="Men", db=db)

@app.get("/products/women", tags=["Public Store"])
def get_women_perfumes(db: Session = Depends(get_db)):
    return get_products(gender="Women", db=db)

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
        "stock": p.stock
    }

@app.post("/contact", tags=["Public Store"])
def submit_contact_message(data: ContactCreate, db: Session = Depends(get_db)):
    msg = models.ContactMessage(
        name=data.name,
        email=data.email,
        subject=data.subject,
        message=data.message
    )
    db.add(msg)
    db.commit()
    return {"message": "Thank you! Your inquiry has been received."}

# ================= 3. SHOPPING CART, COUPON & CHECKOUT =================
@app.post("/cart", tags=["Cart & Orders"])
def add_to_cart(item: CartAdd, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    perfume = db.query(models.Perfume).filter(models.Perfume.id == item.perfume_id).first()
    if not perfume:
        raise HTTPException(status_code=404, detail="Perfume not found")
    if perfume.stock < item.quantity:
        raise HTTPException(status_code=400, detail="Insufficient stock available")

    existing = db.query(models.CartItem).filter(
        models.CartItem.user_id == current_user.id,
        models.CartItem.perfume_id == item.perfume_id
    ).first()

    if existing:
        existing.quantity += item.quantity
    else:
        new_item = models.CartItem(user_id=current_user.id, perfume_id=item.perfume_id, quantity=item.quantity)
        db.add(new_item)

    db.commit()
    return {"message": "Added to cart successfully"}

@app.get("/cart", tags=["Cart & Orders"])
def view_cart(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    items = db.query(models.CartItem).filter(models.CartItem.user_id == current_user.id).all()
    cart_data = []
    total_price = 0.0
    for c in items:
        subtotal = c.perfume.price * c.quantity
        total_price += subtotal
        cart_data.append({
            "cart_item_id": c.id,
            "perfume_id": c.perfume.id,
            "name": c.perfume.name,
            "price": c.perfume.price,
            "quantity": c.quantity,
            "subtotal": subtotal,
            "image_url": c.perfume.image_url
        })
    return {"items": cart_data, "total_price": total_price}

@app.delete("/cart/{cart_item_id}", tags=["Cart & Orders"])
def remove_from_cart(cart_item_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    cart_item = db.query(models.CartItem).filter(
        models.CartItem.id == cart_item_id,
        models.CartItem.user_id == current_user.id
    ).first()
    if not cart_item:
        raise HTTPException(status_code=404, detail="Cart item not found")
    db.delete(cart_item)
    db.commit()
    return {"message": "Item removed from cart"}

@app.post("/coupons/validate", tags=["Cart & Orders"])
def validate_coupon(data: CouponValidate):
    coupons = {"AURA10": 0.10, "LUXURY15": 0.15, "WELCOME20": 0.20}
    code = data.code.strip().upper()
    if code not in coupons:
        raise HTTPException(status_code=400, detail="Invalid or expired coupon code")
    discount = round(data.subtotal * coupons[code], 2)
    return {"code": code, "discount": discount, "final_total": round(data.subtotal - discount, 2)}

@app.post("/orders/checkout", tags=["Cart & Orders"])
def checkout_order(data: OrderCheckout, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    cart_items = db.query(models.CartItem).filter(models.CartItem.user_id == current_user.id).all()
    if not cart_items:
        raise HTTPException(status_code=400, detail="Your cart is empty")

    total = 0.0
    for c in cart_items:
        if c.perfume.stock < c.quantity:
            raise HTTPException(status_code=400, detail=f"Not enough stock for {c.perfume.name}")
        total += c.perfume.price * c.quantity

    new_order = models.Order(
        user_id=current_user.id,
        total_amount=total,
        shipping_address=data.shipping_address,
        status="Confirmed"
    )
    db.add(new_order)
    db.commit()
    db.refresh(new_order)

    for c in cart_items:
        c.perfume.stock -= c.quantity
        order_item = models.OrderItem(
            order_id=new_order.id,
            perfume_id=c.perfume_id,
            quantity=c.quantity,
            price_at_purchase=c.perfume.price
        )
        db.add(order_item)
        db.delete(c)

    db.commit()
    return {"message": "Order placed successfully", "order_id": new_order.id, "total_amount": total}

@app.get("/orders/my", tags=["Cart & Orders"])
def get_my_orders(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    orders = db.query(models.Order).filter(models.Order.user_id == current_user.id).all()
    return [
        {
            "order_id": o.id,
            "total_amount": o.total_amount,
            "status": o.status,
            "shipping_address": o.shipping_address,
            "created_at": o.created_at
        }
        for o in orders
    ]

# ================= 4. ADMIN PANEL =================
@app.post("/admin/products", tags=["Admin Panel"])
def add_perfume(data: PerfumeCreate, db: Session = Depends(get_db), admin: models.User = Depends(get_admin_user)):
    if data.gender not in ["Men", "Women", "Unisex"]:
        raise HTTPException(status_code=400, detail="Gender must be 'Men', 'Women', or 'Unisex'")

    category = db.query(models.Category).filter(models.Category.name.ilike(data.category_name)).first()
    if not category:
        category = models.Category(name=data.category_name.strip().title())
        db.add(category)
        db.commit()
        db.refresh(category)

    brand = db.query(models.Brand).filter(models.Brand.name.ilike(data.brand_name)).first()
    if not brand:
        brand = models.Brand(name=data.brand_name.strip().title())
        db.add(brand)
        db.commit()
        db.refresh(brand)

    new_perfume = models.Perfume(
        name=data.name,
        gender=data.gender,
        price=data.price,
        size_ml=data.size_ml,
        description=data.description,
        image_url=data.image_url,
        stock=data.stock,
        category_id=category.id,
        brand_id=brand.id
    )
    db.add(new_perfume)
    db.commit()
    db.refresh(new_perfume)
    return {"message": "Perfume added successfully", "id": new_perfume.id, "name": new_perfume.name}

@app.put("/admin/products/{perfume_id}", tags=["Admin Panel"])
def update_perfume(perfume_id: int, data: PerfumeUpdate, db: Session = Depends(get_db), admin: models.User = Depends(get_admin_user)):
    perfume = db.query(models.Perfume).filter(models.Perfume.id == perfume_id).first()
    if not perfume:
        raise HTTPException(status_code=404, detail="Perfume not found")

    if data.name is not None: perfume.name = data.name
    if data.price is not None: perfume.price = data.price
    if data.stock is not None: perfume.stock = data.stock
    if data.description is not None: perfume.description = data.description
    if data.image_url is not None: perfume.image_url = data.image_url

    db.commit()
    return {"message": "Perfume updated successfully", "id": perfume.id}

@app.delete("/admin/products/{perfume_id}", tags=["Admin Panel"])
def delete_perfume(perfume_id: int, db: Session = Depends(get_db), admin: models.User = Depends(get_admin_user)):
    perfume = db.query(models.Perfume).filter(models.Perfume.id == perfume_id).first()
    if not perfume:
        raise HTTPException(status_code=404, detail="Perfume not found")

    db.delete(perfume)
    db.commit()
    return {"message": "Perfume deleted successfully"}

@app.get("/admin/orders", tags=["Admin Panel"])
def get_all_orders(db: Session = Depends(get_db), admin: models.User = Depends(get_admin_user)):
    orders = db.query(models.Order).all()
    return [
        {
            "order_id": o.id,
            "customer_name": o.user.full_name if o.user else None,
            "total_amount": o.total_amount,
            "status": o.status,
            "shipping_address": o.shipping_address,
            "created_at": o.created_at
        }
        for o in orders
    ]

@app.get("/admin/customers", tags=["Admin Panel"])
def all_customers(db: Session = Depends(get_db), admin: models.User = Depends(get_admin_user)):
    customers = db.query(models.User).filter(models.User.role == "customer").all()
    return [
        {
            "id": c.id,
            "full_name": c.full_name,
            "email": c.email,
            "phone": c.phone,
            "address": c.address,
            "blocked": c.blocked
        }
        for c in customers
    ]

@app.put("/admin/customers/{user_id}/block", tags=["Admin Panel"])
def toggle_customer_block(user_id: int, db: Session = Depends(get_db), admin: models.User = Depends(get_admin_user)):
    user = db.query(models.User).filter(models.User.id == user_id, models.User.role == "customer").first()
    if not user:
        raise HTTPException(status_code=404, detail="Customer not found")
    user.blocked = not user.blocked
    db.commit()
    return {"message": "Customer block status updated", "blocked": user.blocked}

@app.get("/admin/inquiries", tags=["Admin Panel"])
def get_contact_inquiries(db: Session = Depends(get_db), admin: models.User = Depends(get_admin_user)):
    return db.query(models.ContactMessage).order_by(models.ContactMessage.created_at.desc()).all()

# ================= 5. GMAIL OTP VERIFICATION =================
import otp_service

class OTPRequest(BaseModel):
    email: str

class OTPVerify(BaseModel):
    email: str
    otp: str

@app.post("/send-otp", tags=["Authentication"])
def send_otp(data: OTPRequest):
    success = otp_service.send_otp_email(data.email)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to send OTP email.")
    return {"message": f"6-digit OTP sent to {data.email}"}

@app.post("/verify-otp", tags=["Authentication"])
def verify_otp(data: OTPVerify):
    is_valid = otp_service.verify_otp_code(data.email, data.otp)
    if not is_valid:
        raise HTTPException(status_code=400, detail="Invalid or expired OTP code")
    return {"message": "OTP verified successfully", "verified": True}

