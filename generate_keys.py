"""Generate the ES256 (P-256) key pair used to sign and verify JWT tokens.

Usage:
    python generate_keys.py

Creates ``private_key.pem`` (signing key, keep secret) and ``public_key.pem``
(verifying key) next to this script. Both files are git-ignored. In production
you can instead provide the keys through the ``JWT_PRIVATE_KEY`` and
``JWT_PUBLIC_KEY`` environment variables.
"""
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    private_path = base_dir / "private_key.pem"
    public_path = base_dir / "public_key.pem"

    if private_path.exists() or public_path.exists():
        print("Key files already exist. Delete them first if you want to regenerate.")
        return

    private_key = ec.generate_private_key(ec.SECP256R1())

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)
    try:
        private_path.chmod(0o600)
    except OSError:
        pass

    print(f"Created {private_path.name} and {public_path.name}")
    print("These files are git-ignored; do NOT commit them.")


if __name__ == "__main__":
    main()
