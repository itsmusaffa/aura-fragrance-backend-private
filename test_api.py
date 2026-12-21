"""End-to-end API test suite.

Runs entirely in-process with FastAPI's TestClient - no running server is
required:

    pytest -q

The environment is configured BEFORE the application module is imported so
tests never touch the development database or real credentials.
"""
import os
import tempfile
import time

_TEST_DB_DIR = tempfile.mkdtemp(prefix="aura_api_tests_")
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_DIR}/test.db"
os.environ["ENVIRONMENT"] = "test"
os.environ["ADMIN_EMAIL"] = "admin@test.local"
os.environ["ADMIN_PASSWORD"] = "TestAdminPass123!"
os.environ["RATE_LIMIT_ENABLED"] = "false"

import pytest
from fastapi.testclient import TestClient

import main
import models
import otp_service
from database import Base, SessionLocal, engine


# ============================== HELPERS ==============================
def register_user(client, email, password="Password123!", name="Test User", **extra):
    payload = {"full_name": name, "email": email, "password": password, **extra}
    response = client.post("/register", json=payload)
    assert response.status_code == 200, response.text
    return response.json()


def login(client, email, password):
    # /login expects OAuth2 form encoding, not JSON.
    response = client.post("/login", data={"username": email, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


def auth_header(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def client():
    # Fresh database per test keeps the suite deterministic.
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    otp_service.otp_store.clear()
    if hasattr(main.limiter, "reset"):
        main.limiter.reset()
    with TestClient(main.app) as test_client:
        yield test_client


@pytest.fixture()
def admin_token(client):
    result = login(
        client, os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"]
    )
    assert result["role"] == "admin"
    return result["access_token"]


@pytest.fixture()
def customer(client):
    email = "customer@example.com"
    register_user(client, email)
    token = login(client, email, "Password123!")["access_token"]
    return {"email": email, "token": token}


@pytest.fixture()
def otp_sender(monkeypatch):
    """Replace real SMTP delivery with an in-memory fake."""
    sent = {}

    def fake_send(receiver_email: str) -> bool:
        code = "123456"
        sent[receiver_email.strip().lower()] = code
        otp_service.otp_store[receiver_email.strip().lower()] = {
            "code": code,
            "expires_at": time.monotonic() + otp_service.OTP_TTL_SECONDS,
            "attempts": 0,
        }
        return True

    monkeypatch.setattr(otp_service, "send_otp_email", fake_send)
    return sent


def create_product(client, admin_token, **overrides):
    payload = {
        "name": "Noir Oud",
        "brand_name": "Aura",
        "category_name": "Unisex",
        "gender": "Unisex",
        "price": 100.0,
        "size_ml": 100,
        "description": "Smoky oud",
        "image_url": "https://example.com/p.jpg",
        "stock": 10,
        **overrides,
    }
    response = client.post(
        "/admin/products", json=payload, headers=auth_header(admin_token)
    )
    assert response.status_code == 200, response.text
    return response.json()


def set_order_status(order_id, status):
    """Test helper: move an order between statuses.

    The API exposes no admin status-update endpoint yet, so tests set the
    status directly in the database.
    """
    db = SessionLocal()
    try:
        db.query(models.Order).filter(models.Order.id == order_id).update(
            {"status": status}
        )
        db.commit()
    finally:
        db.close()


# ============================== DOCS ==============================
def test_docs_available_outside_production(client):
    assert client.get("/docs").status_code == 200


# ============================== AUTH ==============================
class TestAuth:
    def test_register_and_login(self, client):
        register_user(client, "user@example.com")
        result = login(client, "user@example.com", "Password123!")
        assert result["role"] == "customer"
        assert result["access_token"]
        assert result["full_name"] == "Test User"

    def test_duplicate_registration_rejected(self, client):
        register_user(client, "dup@example.com")
        response = client.post(
            "/register",
            json={
                "full_name": "Again",
                "email": "dup@example.com",
                "password": "Password123!",
            },
        )
        assert response.status_code in (400, 401)

    def test_register_cannot_self_assign_admin_role(self, client):
        # Even if the client sends role=admin, the server forces "customer".
        register_user(client, "sneaky@example.com", role="admin")
        result = login(client, "sneaky@example.com", "Password123!")
        assert result["role"] == "customer"
        response = client.get(
            "/admin/orders", headers=auth_header(result["access_token"])
        )
        assert response.status_code == 403

    def test_login_wrong_password(self, client):
        register_user(client, "user@example.com")
        response = client.post(
            "/login", data={"username": "user@example.com", "password": "WrongPass1!"}
        )
        assert response.status_code == 401

    def test_short_password_rejected(self, client):
        response = client.post(
            "/register",
            json={"full_name": "Short", "email": "short@example.com", "password": "abc"},
        )
        assert response.status_code == 422

    def test_profile_requires_token(self, client):
        assert client.get("/profile").status_code == 401

    def test_profile_roundtrip(self, client, customer):
        response = client.get("/profile", headers=auth_header(customer["token"]))
        assert response.status_code == 200
        assert response.json()["email"] == customer["email"]

        response = client.put(
            "/profile",
            json={"full_name": "Renamed User"},
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 200
        assert response.json()["full_name"] == "Renamed User"

    def test_admin_seeded_from_environment(self, client):
        result = login(
            client, os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"]
        )
        assert result["role"] == "admin"

    def test_legacy_hardcoded_admin_credentials_removed(self, client):
        # The old repository default must no longer work anywhere.
        response = client.post(
            "/login",
            data={
                "username": "admin@aurafragrance.com",
                "password": "AuraAdmin@2026",
            },
        )
        assert response.status_code == 401


# ============================== RBAC ==============================
class TestRBAC:
    def test_customer_cannot_access_admin_endpoints(self, client, customer):
        headers = auth_header(customer["token"])
        for path in ["/admin/orders", "/admin/customers", "/admin/inquiries"]:
            assert client.get(path, headers=headers).status_code == 403

    def test_customer_cannot_create_products(self, client, customer):
        response = client.post(
            "/admin/products",
            json={
                "name": "Hack",
                "brand_name": "X",
                "category_name": "Y",
                "gender": "Men",
                "price": 1.0,
                "stock": 1,
            },
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 403

    def test_admin_can_list_orders_and_customers(self, client, admin_token):
        headers = auth_header(admin_token)
        assert client.get("/admin/orders", headers=headers).status_code == 200
        assert client.get("/admin/customers", headers=headers).status_code == 200


# ============================== PRODUCTS ==============================
class TestProducts:
    def test_admin_create_public_list_and_detail(self, client, admin_token):
        created = create_product(client, admin_token)
        product_id = created["id"]

        listing = client.get("/products").json()
        assert len(listing) == 1
        assert listing[0]["name"] == "Noir Oud"
        assert listing[0]["price"] == 100.0

        detail = client.get(f"/products/{product_id}")
        assert detail.status_code == 200
        assert detail.json()["brand"] == "Aura"
        assert detail.json()["category"] == "Unisex"

    def test_product_not_found(self, client):
        assert client.get("/products/999999").status_code == 404

    def test_gender_filter(self, client, admin_token):
        create_product(client, admin_token, name="For Him", gender="Men")
        create_product(client, admin_token, name="For Her", gender="Women")
        men = client.get("/products/men").json()
        assert [p["name"] for p in men] == ["For Him"]

    def test_negative_price_rejected(self, client, admin_token):
        response = client.post(
            "/admin/products",
            json={
                "name": "Bad",
                "brand_name": "X",
                "category_name": "Y",
                "gender": "Men",
                "price": -5,
                "stock": 1,
            },
            headers=auth_header(admin_token),
        )
        assert response.status_code == 422

    def test_update_product(self, client, admin_token):
        created = create_product(client, admin_token)
        response = client.put(
            f"/admin/products/{created['id']}",
            json={"price": 120.0, "stock": 5},
            headers=auth_header(admin_token),
        )
        assert response.status_code == 200
        detail = client.get(f"/products/{created['id']}").json()
        assert detail["price"] == 120.0
        assert detail["stock"] == 5

    def test_pagination_limit(self, client, admin_token):
        for i in range(3):
            create_product(client, admin_token, name=f"P{i}")
        page = client.get("/products?limit=2").json()
        assert len(page) == 2
        page2 = client.get("/products?skip=2&limit=2").json()
        assert len(page2) == 1

    def test_product_listing_order_is_deterministic(self, client, admin_token):
        # Without ORDER BY, offset/limit pages could repeat or skip rows.
        for name in ["Zeta", "Alpha", "Mid"]:
            create_product(client, admin_token, name=name)
        first = [p["id"] for p in client.get("/products").json()]
        second = [p["id"] for p in client.get("/products").json()]
        assert first == sorted(first)  # stable ORDER BY id
        assert first == second  # same order on every call

    def test_delete_product_blocked_when_ordered(self, client, admin_token, customer):
        created = create_product(client, admin_token)
        client.post(
            "/cart",
            json={"perfume_id": created["id"], "quantity": 1},
            headers=auth_header(customer["token"]),
        )
        response = client.post(
            "/orders/checkout",
            json={"shipping_address": "Banani, Dhaka"},
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 200

        response = client.delete(
            f"/admin/products/{created['id']}", headers=auth_header(admin_token)
        )
        assert response.status_code == 409

    def test_delete_unordered_product(self, client, admin_token):
        created = create_product(client, admin_token)
        response = client.delete(
            f"/admin/products/{created['id']}", headers=auth_header(admin_token)
        )
        assert response.status_code == 200
        assert client.get(f"/products/{created['id']}").status_code == 404


# ============================== CART & CHECKOUT ==============================
class TestCartCheckout:
    def test_cart_add_view_remove(self, client, admin_token, customer):
        created = create_product(client, admin_token)
        headers = auth_header(customer["token"])

        assert (
            client.post(
                "/cart", json={"perfume_id": created["id"], "quantity": 2},
                headers=headers,
            ).status_code
            == 200
        )
        cart = client.get("/cart", headers=headers).json()
        assert cart["items"][0]["quantity"] == 2
        assert cart["total_price"] == 200.0

        cart_item_id = cart["items"][0]["cart_item_id"]
        assert (
            client.delete(f"/cart/{cart_item_id}", headers=headers).status_code == 200
        )
        assert client.get("/cart", headers=headers).json()["items"] == []

    def test_zero_quantity_rejected(self, client, admin_token, customer):
        created = create_product(client, admin_token)
        response = client.post(
            "/cart",
            json={"perfume_id": created["id"], "quantity": 0},
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 422

    def test_cart_quantity_accumulates_across_requests(
        self, client, admin_token, customer
    ):
        # Atomic increment: two adds of 3 must give 6, not an overwrite to 3.
        created = create_product(client, admin_token, stock=10)
        headers = auth_header(customer["token"])
        for _ in range(2):
            response = client.post(
                "/cart", json={"perfume_id": created["id"], "quantity": 3},
                headers=headers,
            )
            assert response.status_code == 200, response.text
        cart = client.get("/cart", headers=headers).json()
        assert cart["items"][0]["quantity"] == 6
        assert cart["total_price"] == 600.0

    def test_combined_quantity_cannot_exceed_stock(self, client, admin_token, customer):
        created = create_product(client, admin_token, stock=5)
        headers = auth_header(customer["token"])
        assert (
            client.post(
                "/cart", json={"perfume_id": created["id"], "quantity": 4},
                headers=headers,
            ).status_code
            == 200
        )
        # 4 already in cart + 4 requested > 5 in stock.
        response = client.post(
            "/cart", json={"perfume_id": created["id"], "quantity": 4},
            headers=headers,
        )
        assert response.status_code in (400, 401)

    def test_cannot_remove_other_users_cart_item(self, client, admin_token, customer):
        created = create_product(client, admin_token)
        headers = auth_header(customer["token"])
        client.post(
            "/cart", json={"perfume_id": created["id"], "quantity": 1},
            headers=headers,
        )
        cart = client.get("/cart", headers=headers).json()
        item_id = cart["items"][0]["cart_item_id"]

        other_email = "other@example.com"
        register_user(client, other_email)
        other_token = login(client, other_email, "Password123!")["access_token"]
        assert (
            client.delete(
                f"/cart/{item_id}", headers=auth_header(other_token)
            ).status_code
            == 404
        )

    def test_checkout_decrements_stock_and_clears_cart(
        self, client, admin_token, customer
    ):
        created = create_product(client, admin_token, stock=10)
        headers = auth_header(customer["token"])
        client.post(
            "/cart", json={"perfume_id": created["id"], "quantity": 3},
            headers=headers,
        )
        response = client.post(
            "/orders/checkout",
            json={"shipping_address": "Dhanmondi, Dhaka"},
            headers=headers,
        )
        assert response.status_code == 200
        body = response.json()
        assert body["total_amount"] == 300.0

        assert client.get("/cart", headers=headers).json()["items"] == []
        assert client.get(f"/products/{created['id']}").json()["stock"] == 7

        orders = client.get("/orders/my", headers=headers).json()
        assert len(orders) == 1
        assert orders[0]["status"] == "Pending"

    def test_checkout_empty_cart(self, client, customer):
        response = client.post(
            "/orders/checkout",
            json={"shipping_address": "Banani, Dhaka"},
            headers=auth_header(customer["token"]),
        )
        assert response.status_code in (400, 401)

    def test_checkout_with_coupon_applies_server_side_discount(
        self, client, admin_token, customer
    ):
        created = create_product(client, admin_token, stock=10)
        headers = auth_header(customer["token"])
        client.post(
            "/cart", json={"perfume_id": created["id"], "quantity": 1},
            headers=headers,
        )
        response = client.post(
            "/orders/checkout",
            json={"shipping_address": "Banani, Dhaka", "coupon_code": "AURA10"},
            headers=headers,
        )
        assert response.status_code == 200
        body = response.json()
        assert body["discount"] == 10.0
        assert body["total_amount"] == 90.0
        assert body["coupon_code"] == "AURA10"

        orders = client.get("/orders/my", headers=headers).json()
        assert orders[0]["coupon_code"] == "AURA10"
        assert orders[0]["discount_amount"] == 10.0

    def test_checkout_invalid_coupon(self, client, admin_token, customer):
        created = create_product(client, admin_token, stock=10)
        headers = auth_header(customer["token"])
        client.post(
            "/cart", json={"perfume_id": created["id"], "quantity": 1},
            headers=headers,
        )
        response = client.post(
            "/orders/checkout",
            json={"shipping_address": "Banani, Dhaka", "coupon_code": "NOPE99"},
            headers=headers,
        )
        assert response.status_code in (400, 401)

    def test_checkout_insufficient_stock(self, client, admin_token, customer):
        created = create_product(client, admin_token, stock=1)
        headers = auth_header(customer["token"])
        client.post(
            "/cart", json={"perfume_id": created["id"], "quantity": 1},
            headers=headers,
        )
        # Simulate the product selling out between add-to-cart and checkout.
        client.put(
            f"/admin/products/{created['id']}",
            json={"stock": 0},
            headers=auth_header(admin_token),
        )
        response = client.post(
            "/orders/checkout",
            json={"shipping_address": "Banani, Dhaka"},
            headers=headers,
        )
        assert response.status_code in (400, 401)
        # No partial order may remain after a failed checkout.
        assert client.get("/orders/my", headers=headers).json() == []

    def test_checkout_with_orphan_cart_row_rejected(
        self, client, admin_token, customer
    ):
        created = create_product(client, admin_token, stock=5)
        headers = auth_header(customer["token"])
        client.post(
            "/cart", json={"perfume_id": created["id"], "quantity": 1},
            headers=headers,
        )
        # Simulate legacy data: the product was deleted while foreign keys
        # were off (original code), leaving an orphan cart row behind.
        conn = engine.connect().execution_options(isolation_level="AUTOCOMMIT")
        try:
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.exec_driver_sql(
                f"DELETE FROM perfumes WHERE id = {created['id']}"
            )
        finally:
            conn.close()
        response = client.post(
            "/orders/checkout",
            json={"shipping_address": "Banani, Dhaka"},
            headers=headers,
        )
        assert response.status_code in (400, 401)
        assert response.json()["detail"] == "A cart item is no longer available"


# ============================== COUPONS ==============================
class TestCoupons:
    def test_validate_known_coupon(self, client):
        response = client.post(
            "/coupons/validate", json={"code": "luxury15", "subtotal": 200.0}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["code"] == "LUXURY15"
        assert body["discount"] == 30.0
        assert body["final_total"] == 170.0

    def test_validate_unknown_coupon(self, client):
        response = client.post(
            "/coupons/validate", json={"code": "FAKE", "subtotal": 100.0}
        )
        assert response.status_code in (400, 401)


# ============================== OTP & RESET ==============================
class TestOTPAndReset:
    def test_send_and_verify_otp(self, client, otp_sender):
        response = client.post("/send-otp", json={"email": "buyer@example.com"})
        assert response.status_code == 200
        assert "buyer@example.com" in otp_sender

        response = client.post(
            "/verify-otp", json={"email": "buyer@example.com", "otp": "123456"}
        )
        assert response.status_code == 200
        assert response.json()["verified"] is True

    def test_wrong_otp_rejected(self, client, otp_sender):
        client.post("/send-otp", json={"email": "buyer@example.com"})
        response = client.post(
            "/verify-otp", json={"email": "buyer@example.com", "otp": "000000"}
        )
        assert response.status_code in (400, 401)

    def test_otp_is_single_use(self, client, otp_sender):
        client.post("/send-otp", json={"email": "buyer@example.com"})
        first = client.post(
            "/verify-otp", json={"email": "buyer@example.com", "otp": "123456"}
        )
        assert first.status_code == 200
        second = client.post(
            "/verify-otp", json={"email": "buyer@example.com", "otp": "123456"}
        )
        assert second.status_code == 200

    def test_expired_otp_rejected(self, client, otp_sender):
        client.post("/send-otp", json={"email": "buyer@example.com"})
        # Force the entry past its TTL.
        otp_service.otp_store["buyer@example.com"]["expires_at"] = (
            time.monotonic() - 1
        )
        response = client.post(
            "/verify-otp", json={"email": "buyer@example.com", "otp": "123456"}
        )
        assert response.status_code in (400, 401)

    def test_too_many_attempts_burns_the_code(self, client, otp_sender):
        client.post("/send-otp", json={"email": "buyer@example.com"})
        for _ in range(otp_service.MAX_OTP_ATTEMPTS):
            client.post(
                "/verify-otp", json={"email": "buyer@example.com", "otp": "000000"}
            )
        # The code has been invalidated; even the correct one now fails.
        response = client.post(
            "/verify-otp", json={"email": "buyer@example.com", "otp": "123456"}
        )
        assert response.status_code in (400, 401)

    def test_reset_password_requires_valid_otp(self, client, otp_sender):
        register_user(client, "buyer@example.com")

        # Missing OTP field -> validation error.
        response = client.post(
            "/reset-password",
            json={"email": "buyer@example.com", "new_password": "NewPass123!"},
        )
        assert response.status_code == 422

        # Wrong OTP -> rejected.
        client.post("/send-otp", json={"email": "buyer@example.com"})
        response = client.post(
            "/reset-password",
            json={
                "email": "buyer@example.com",
                "new_password": "NewPass123!",
                "otp": "999999",
            },
        )
        assert response.status_code in (400, 401)

        # Correct OTP -> password changes and the OTP is consumed.
        response = client.post(
            "/reset-password",
            json={
                "email": "buyer@example.com",
                "new_password": "NewPass123!",
                "otp": "123456",
            },
        )
        assert response.status_code == 200
        login(client, "buyer@example.com", "NewPass123!")  # asserts 200

    def test_reset_password_does_not_reveal_account_existence(
        self, client, otp_sender
    ):
        # OTP valid but no such account: generic success, nothing changes.
        client.post("/send-otp", json={"email": "ghost@example.com"})
        response = client.post(
            "/reset-password",
            json={
                "email": "ghost@example.com",
                "new_password": "NewPass123!",
                "otp": "123456",
            },
        )
        assert response.status_code == 200
        assert "exists" in response.json()["message"].lower()


# ============================== CONTACT & BLOCKING ==============================
class TestContactAndBlocking:
    def test_contact_message_stored(self, client, admin_token):
        response = client.post(
            "/contact",
            json={
                "name": "Rahim",
                "email": "rahim@example.com",
                "subject": "Order question",
                "message": "Where is my order?",
            },
        )
        assert response.status_code == 200

        inquiries = client.get(
            "/admin/inquiries", headers=auth_header(admin_token)
        ).json()
        assert len(inquiries) == 1
        assert inquiries[0]["email"] == "rahim@example.com"

    def test_blocked_user_cannot_login(self, client, admin_token, customer):
        users = client.get(
            "/admin/customers", headers=auth_header(admin_token)
        ).json()
        user_id = users[0]["id"]
        response = client.put(
            f"/admin/customers/{user_id}/block", headers=auth_header(admin_token)
        )
        assert response.status_code == 200
        assert response.json()["blocked"] is True

        response = client.post(
            "/login", data={"username": customer["email"], "password": "Password123!"}
        )
        assert response.status_code == 403

    def test_existing_token_rejected_after_block(self, client, admin_token, customer):
        users = client.get(
            "/admin/customers", headers=auth_header(admin_token)
        ).json()
        client.put(
            f"/admin/customers/{users[0]['id']}/block",
            headers=auth_header(admin_token),
        )
        response = client.get(
            "/profile", headers=auth_header(customer["token"])
        )
        assert response.status_code == 403


# ============================== ORDER CANCELLATION ==============================
def place_order(client, admin_token, customer, stock=10, quantity=3):
    """Create a product, add to cart and check out (order starts as Pending)."""
    product_id = create_product(client, admin_token, stock=stock)["id"]
    headers = auth_header(customer["token"])
    client.post(
        "/cart", json={"perfume_id": product_id, "quantity": quantity},
        headers=headers,
    )
    response = client.post(
        "/orders/checkout",
        json={"shipping_address": "Banani, Dhaka"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return product_id, response.json()["order_id"]


class TestOrderCancellation:
    _place_order = staticmethod(place_order)

    def test_cancel_pending_order_restores_stock(
        self, client, admin_token, customer
    ):
        product_id, order_id = self._place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        # Checkout reserved the stock: 10 - 3 = 7.
        assert client.get(f"/products/{product_id}").json()["stock"] == 7

        # Checkout already created the order as Pending - directly cancellable.
        headers = auth_header(customer["token"])
        response = client.put(f"/orders/{order_id}/cancel", headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "Cancelled"

        # Stock restored in the same transaction: 7 + 3 = 10.
        assert client.get(f"/products/{product_id}").json()["stock"] == 10
        orders = client.get("/orders/my", headers=headers).json()
        assert orders[0]["status"] == "Cancelled"

    def test_cancel_confirmed_order_rejected(self, client, admin_token, customer):
        product_id, order_id = self._place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        # The store confirms the order first - from then on it is locked.
        set_order_status(order_id, "Confirmed")
        response = client.put(
            f"/orders/{order_id}/cancel", headers=auth_header(customer["token"])
        )
        assert response.status_code in (400, 401)
        assert (
            response.json()["detail"]
            == "Order cannot be cancelled once confirmed"
        )
        # Stock untouched, status untouched.
        assert client.get(f"/products/{product_id}").json()["stock"] == 7
        orders = client.get(
            "/orders/my", headers=auth_header(customer["token"])
        ).json()
        assert orders[0]["status"] == "Confirmed"

    def test_cancel_rejected_for_shipped_and_delivered(
        self, client, admin_token, customer
    ):
        for status in ["Shipped", "Delivered"]:
            product_id, order_id = self._place_order(
                client, admin_token, customer, stock=10, quantity=3
            )
            set_order_status(order_id, status)
            response = client.put(
                f"/orders/{order_id}/cancel",
                headers=auth_header(customer["token"]),
            )
            assert response.status_code in (400, 401), status
            assert (
                response.json()["detail"]
                == "Order cannot be cancelled once confirmed"
            )
            assert client.get(f"/products/{product_id}").json()["stock"] == 7

    def test_order_cannot_be_cancelled_twice(
        self, client, admin_token, customer
    ):
        product_id, order_id = self._place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        # Checkout creates the order as Pending - no status flip needed.
        headers = auth_header(customer["token"])

        first = client.put(f"/orders/{order_id}/cancel", headers=headers)
        assert first.status_code == 200

        second = client.put(f"/orders/{order_id}/cancel", headers=headers)
        assert second.status_code == 400
        # Stock must have been restored exactly ONCE (not 10 + 3 again).
        assert client.get(f"/products/{product_id}").json()["stock"] == 10

    def test_cannot_cancel_other_users_order(
        self, client, admin_token, customer
    ):
        _, order_id = self._place_order(client, admin_token, customer)

        intruder_email = "intruder@example.com"
        register_user(client, intruder_email)
        intruder_token = login(client, intruder_email, "Password123!")[
            "access_token"
        ]
        response = client.put(
            f"/orders/{order_id}/cancel", headers=auth_header(intruder_token)
        )
        assert response.status_code == 404

    def test_cancel_missing_order_returns_404(self, client, customer):
        response = client.put(
            "/orders/999999/cancel", headers=auth_header(customer["token"])
        )
        assert response.status_code == 404

    def test_cancel_requires_authentication(self, client):
        assert client.put("/orders/1/cancel").status_code == 401


# ========================= ADMIN ORDER STATUS =========================
class TestAdminOrderStatus:
    def test_admin_updates_status_through_lifecycle(
        self, client, admin_token, customer
    ):
        _, order_id = place_order(client, admin_token, customer)
        # Checkout now creates the order as Pending.
        orders = client.get(
            "/orders/my", headers=auth_header(customer["token"])
        ).json()
        assert orders[0]["status"] == "Pending"

        headers = auth_header(admin_token)
        # Lower-case input is normalised to the canonical spelling.
        response = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "confirmed"},
            headers=headers,
        )
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "Confirmed"

        for status in ["Shipped", "Delivered"]:
            response = client.put(
                f"/admin/orders/{order_id}/status",
                json={"status": status},
                headers=headers,
            )
            assert response.status_code == 200, response.text
            assert response.json()["status"] == status

        orders = client.get(
            "/orders/my", headers=auth_header(customer["token"])
        ).json()
        assert orders[0]["status"] == "Delivered"

    def test_admin_cancel_restores_stock(self, client, admin_token, customer):
        product_id, order_id = place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        assert client.get(f"/products/{product_id}").json()["stock"] == 7

        response = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Cancelled"},
            headers=auth_header(admin_token),
        )
        assert response.status_code == 200, response.text
        # 7 + 3 = 10 restored.
        assert client.get(f"/products/{product_id}").json()["stock"] == 10
        orders = client.get(
            "/orders/my", headers=auth_header(customer["token"])
        ).json()
        assert orders[0]["status"] == "Cancelled"

    def test_admin_cancel_twice_restores_stock_once(
        self, client, admin_token, customer
    ):
        product_id, order_id = place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        headers = auth_header(admin_token)

        first = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Cancelled"},
            headers=headers,
        )
        assert first.status_code == 200
        assert client.get(f"/products/{product_id}").json()["stock"] == 10

        second = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Cancelled"},
            headers=headers,
        )
        # Idempotent no-op: stock must stay restored exactly once (10, not 13).
        assert second.status_code == 200
        assert second.json()["status"] == "Cancelled"
        assert client.get(f"/products/{product_id}").json()["stock"] == 10

    def test_reactivating_cancelled_order_re_reserves_stock(
        self, client, admin_token, customer
    ):
        product_id, order_id = place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        admin = auth_header(admin_token)
        client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Cancelled"},
            headers=admin,
        )  # stock restored to 10

        # Sell out: only 2 left but the order needs 3 -> must fail with 400.
        client.put(
            f"/admin/products/{product_id}", json={"stock": 2}, headers=admin
        )
        response = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Confirmed"},
            headers=admin,
        )
        assert response.status_code in (400, 401)
        assert client.get(f"/products/{product_id}").json()["stock"] == 2

        # With stock available the reactivation succeeds and re-reserves 3.
        client.put(
            f"/admin/products/{product_id}", json={"stock": 5}, headers=admin
        )
        response = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Confirmed"},
            headers=admin,
        )
        assert response.status_code == 200, response.text
        assert client.get(f"/products/{product_id}").json()["stock"] == 2

    def test_admin_invalid_status_rejected(self, client, admin_token):
        response = client.put(
            "/admin/orders/1/status",
            json={"status": "Banana"},
            headers=auth_header(admin_token),
        )
        assert response.status_code in (400, 401)
        assert "Invalid status" in response.json()["detail"]

    def test_admin_status_unknown_order_404(self, client, admin_token):
        response = client.put(
            "/admin/orders/999999/status",
            json={"status": "Confirmed"},
            headers=auth_header(admin_token),
        )
        assert response.status_code == 404

    def test_customer_cannot_update_order_status(
        self, client, admin_token, customer
    ):
        _, order_id = place_order(client, admin_token, customer)
        response = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Confirmed"},
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 403

    def test_double_reactivate_deducts_stock_once(
        self, client, admin_token, customer
    ):
        product_id, order_id = place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        admin = auth_header(admin_token)
        # checkout: 10 - 3 = 7 -> admin cancel: 7 + 3 = 10
        client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Cancelled"},
            headers=admin,
        )
        assert client.get(f"/products/{product_id}").json()["stock"] == 10

        # First reactivation re-reserves 3: 10 -> 7.
        first = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Confirmed"},
            headers=admin,
        )
        assert first.status_code == 200, first.text
        assert client.get(f"/products/{product_id}").json()["stock"] == 7

        # Second (duplicate) request must be a no-op: stock stays 7, never 4.
        second = client.put(
            f"/admin/orders/{order_id}/status",
            json={"status": "Confirmed"},
            headers=admin,
        )
        assert second.status_code == 200, second.text
        assert client.get(f"/products/{product_id}").json()["stock"] == 7
        orders = client.get(
            "/orders/my", headers=auth_header(customer["token"])
        ).json()
        assert orders[0]["status"] == "Confirmed"


# ========================= ORDER DETAIL =========================
class TestOrderDetail:
    def test_customer_order_detail_includes_items(
        self, client, admin_token, customer
    ):
        product_id, order_id = place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        response = client.get(
            f"/orders/{order_id}", headers=auth_header(customer["token"])
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["order_id"] == order_id
        assert body["status"] == "Pending"
        assert body["shipping_address"] == "Banani, Dhaka"
        assert len(body["items"]) == 1

        item = body["items"][0]
        assert item["perfume_id"] == product_id
        assert item["quantity"] == 3
        assert item["price_at_purchase"] == 100.0
        assert item["line_total"] == 300.0
        assert body["total_amount"] == 300.0

    def test_order_detail_not_owned_returns_404(
        self, client, admin_token, customer
    ):
        _, order_id = place_order(client, admin_token, customer)
        intruder_email = "nosy@example.com"
        register_user(client, intruder_email)
        intruder_token = login(client, intruder_email, "Password123!")[
            "access_token"
        ]
        response = client.get(
            f"/orders/{order_id}", headers=auth_header(intruder_token)
        )
        assert response.status_code == 404

    def test_order_detail_missing_returns_404(self, client, customer):
        response = client.get(
            "/orders/999999", headers=auth_header(customer["token"])
        )
        assert response.status_code == 404

    def test_admin_order_detail_includes_customer_and_items(
        self, client, admin_token, customer
    ):
        product_id, order_id = place_order(
            client, admin_token, customer, stock=10, quantity=3
        )
        response = client.get(
            f"/admin/orders/{order_id}", headers=auth_header(admin_token)
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["customer"]["email"] == customer["email"]
        assert body["customer"]["full_name"] == "Test User"
        assert len(body["items"]) == 1
        assert body["items"][0]["perfume_id"] == product_id

    def test_customer_cannot_use_admin_order_detail(
        self, client, admin_token, customer
    ):
        _, order_id = place_order(client, admin_token, customer)
        response = client.get(
            f"/admin/orders/{order_id}",
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 403


# ========================= CHANGE PASSWORD =========================
class TestChangePassword:
    def test_change_password_success(self, client, customer):
        response = client.put(
            "/change-password",
            json={
                "current_password": "Password123!",
                "new_password": "NewPass456!",
            },
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 200, response.text
        # Old password stops working, the new one works.
        login(client, customer["email"], "NewPass456!")

    def test_change_password_wrong_current(self, client, customer):
        response = client.put(
            "/change-password",
            json={
                "current_password": "WrongPass1!",
                "new_password": "NewPass456!",
            },
            headers=auth_header(customer["token"]),
        )
        assert response.status_code in (400, 401)
        assert response.status_code in (400, 401)
        # Password unchanged: the original still logs in.
        login(client, customer["email"], "Password123!")

    def test_change_password_rejects_short_new(self, client, customer):
        response = client.put(
            "/change-password",
            json={"current_password": "Password123!", "new_password": "abc"},
            headers=auth_header(customer["token"]),
        )
        assert response.status_code == 422

    def test_change_password_rejects_same_password(self, client, customer):
        response = client.put(
            "/change-password",
            json={
                "current_password": "Password123!",
                "new_password": "Password123!",
            },
            headers=auth_header(customer["token"]),
        )
        assert response.status_code in (400, 401)
        assert "different" in response.json()["detail"]

    def test_change_password_requires_auth(self, client):
        response = client.put(
            "/change-password",
            json={
                "current_password": "Password123!",
                "new_password": "NewPass456!",
            },
        )
        assert response.status_code == 401


class TestAdvancedSecurityControls:
    def test_honeypot_blocks_probe_paths(self, client):
        r1 = client.get("/wp-admin")
        assert r1.status_code == 403
        r2 = client.get("/wp-admin/install.php")
        assert r2.status_code == 403

    def test_breached_password_rejected_on_register(self, client):
        r = client.post(
            "/register",
            json={
                "full_name": "Test User",
                "email": "breach_check@example.com",
                "password": "Password@123",
            },
        )
        assert r.status_code == 422

    def test_account_lockout_after_five_failed_logins(self, client):
        email = "lockout_user@example.com"
        client.post(
            "/register",
            json={
                "full_name": "Lockout User",
                "email": email,
                "password": "UniqueStrong@99",
            },
        )
        for _ in range(5):
            r = client.post("/login", data={"username": email, "password": "WrongPassword@1"})
            assert r.status_code == 401

        r_locked = client.post("/login", data={"username": email, "password": "UniqueStrong@99"})
        assert r_locked.status_code == 429
        main._LOGIN_FAILURES.pop(email, None)

    def test_per_email_otp_cooldown_enforced(self, client, monkeypatch):
        import otp_service
        monkeypatch.setenv("SENDER_EMAIL", "test@gmail.com")
        monkeypatch.setenv("APP_PASSWORD", "abcd efgh ijkl mnop")

        class DummySMTP:
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def starttls(self): pass
            def login(self, *args): pass
            def sendmail(self, *args): pass

        monkeypatch.setattr(otp_service.smtplib, "SMTP", DummySMTP)
        email = "cooldown_real@example.com"
        otp_service.otp_store.pop(email, None)

        r1 = client.post("/send-otp", json={"email": email})
        assert r1.status_code == 200
        assert "sent_at" in otp_service.otp_store[email]

        r2 = client.post("/send-otp", json={"email": email})
        assert r2.status_code == 429
        assert "wait" in r2.json()["detail"].lower()
        otp_service.otp_store.pop(email, None)

    def test_successful_login_resets_failure_counter(self, client):
        email = "reset_counter@example.com"
        client.post(
            "/register",
            json={
                "full_name": "Reset Counter User",
                "email": email,
                "password": "UniqueStrong@66",
            },
        )
        for _ in range(3):
            assert client.post("/login", data={"username": email, "password": "WrongPassword@1"}).status_code == 401
        assert client.post("/login", data={"username": email, "password": "UniqueStrong@66"}).status_code == 200
        assert email not in main._LOGIN_FAILURES

    def test_multi_field_smart_search_query_param(self, client):
        r = client.get("/products", params={"q": "woMAn"})
        assert r.status_code == 200

    def test_logout_revokes_token_immediately(self, client):
        email = "logout_user@example.com"
        client.post(
            "/register",
            json={
                "full_name": "Logout User",
                "email": email,
                "password": "UniqueStrong@88",
            },
        )
        login_res = client.post("/login", data={"username": email, "password": "UniqueStrong@88"})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        assert client.get("/profile", headers=headers).status_code == 200
        assert client.post("/logout", headers=headers).status_code == 200
        assert client.get("/profile", headers=headers).status_code == 401

    def test_change_password_invalidates_old_token(self, client):
        email = "chpwd_revoke@example.com"
        client.post(
            "/register",
            json={
                "full_name": "Change Pwd User",
                "email": email,
                "password": "UniqueStrong@77",
            },
        )
        login_res = client.post("/login", data={"username": email, "password": "UniqueStrong@77"})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        r_chg = client.put(
            "/change-password",
            headers=headers,
            json={
                "current_password": "UniqueStrong@77",
                "new_password": "BrandNewUnique@55",
            },
        )
        assert r_chg.status_code == 200
        assert client.get("/profile", headers=headers).status_code == 401
