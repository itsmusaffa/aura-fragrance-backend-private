import urllib.request
import json

BASE_URL = "http://127.0.0.1:8000"

def test_server_health():
    # FastAPI-এর বিল্ট-ইন Swagger docs চেক করে
    try:
        res = urllib.request.urlopen(f"{BASE_URL}/docs")
        print(f"[PASS] Server is running (Status: {res.status})")
    except Exception as e:
        print(f"[FAIL] Server is not reachable: {e}")

def test_admin_login():
    # তোমার main.py-এর আসল login endpoint চেক করবে
    endpoints = ["/api/auth/login", "/auth/login", "/api/login", "/login"]
    data = json.dumps({
        "email": "admin@aurafragrance.com",
        "password": "AuraAdmin@2026"
    }).encode("utf-8")

    for ep in endpoints:
        url = f"{BASE_URL}{ep}"
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            res = urllib.request.urlopen(req)
            print(f"[PASS] Admin login successful on {ep} (Status: {res.status})")
            return
        except urllib.error.HTTPError as e:
            if e.code != 404:
                print(f"[INFO] Found endpoint {ep}, got HTTP {e.code}")
                return
        except Exception as e:
            print(f"[FAIL] Error connecting to {ep}: {e}")
            return
    print("[FAIL] Login endpoint not found in common paths. Check http://127.0.0.1:8000/docs")

if __name__ == "__main__":
    print("Running Aura Fragrance World API Tests...")
    test_server_health()
    test_admin_login()
