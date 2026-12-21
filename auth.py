"""Authentication helpers: password hashing and ES256 JWT tokens."""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
import jwt
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
PRIVATE_KEY_PATH = BASE_DIR / "private_key.pem"
PUBLIC_KEY_PATH = BASE_DIR / "public_key.pem"

# [1] TOKEN SETTINGS: Modern Elliptic Curve (ES256) algorithm ar token er meyad (120 min) set kora hoyeche. Sir bolle 120 change korbe
ALGORITHM = "ES256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "120"))

# Bcrypt only processes the first 72 bytes of a password; longer passwords are
# truncated consistently at hash time and at verification time.
_BCRYPT_MAX_BYTES = 72


# [2] KEY LOADER: Server chalu hole private_key.pem ar public_key.pem file load kore
def _load_key(env_var: str, file_path: Path) -> str:
    """Load a PEM key from an environment variable, falling back to a file."""
    key = os.getenv(env_var)
    if key:
        return key.replace("\\n", "\n")
    if file_path.exists():
        return file_path.read_text()
    raise RuntimeError(
        f"JWT key not found: set the {env_var} environment variable or create "
        f"{file_path.name} by running 'python generate_keys.py'."
    )


PRIVATE_KEY = _load_key("JWT_PRIVATE_KEY", PRIVATE_KEY_PATH)
PUBLIC_KEY = _load_key("JWT_PUBLIC_KEY", PUBLIC_KEY_PATH)


# [3] PASSWORD HASHING: User er password ke bcrypt + salt diye secret hash code e convert kore
def get_password_hash(password: str) -> str:
    pwd_bytes = password.encode("utf-8")[:_BCRYPT_MAX_BYTES]
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(pwd_bytes, salt).decode("utf-8")


# [4] PASSWORD CHECK: Login er somoy user er password ar DB er hash milaye dekhe
def verify_password(plain_password: str, hashed_password: str) -> bool:
    pwd_bytes = plain_password.encode("utf-8")[:_BCRYPT_MAX_BYTES]
    try:
        return bcrypt.checkpw(pwd_bytes, hashed_password.encode("utf-8"))
    except ValueError:
        # Malformed hash stored in the database.
        return False


# [5] CREATE JWT TOKEN: Login successful hole user er ID, email, role ar expiry time diye digital ID card banay
def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    to_encode.update(
        {
            "iat": now,
            "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        }
    )
    return jwt.encode(to_encode, PRIVATE_KEY, algorithm=ALGORITHM)


# [6] VERIFY JWT TOKEN: Public key diye check kore token ta ashol kina ar meyad ase kina
def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT. Raises ``jwt.PyJWTError`` when invalid."""
    return jwt.decode(token, PUBLIC_KEY, algorithms=[ALGORITHM])
