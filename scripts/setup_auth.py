
import getpass
import secrets
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "backend"))

from app.auth import hash_password


def main():
    env_file = ROOT / ".env"

    if not env_file.exists():
        env_file.write_text(
            (ROOT / ".env.example").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

    print("SentinelSOC Analyst Account Setup")
    print("Username: analyst")

    password = getpass.getpass("Enter password: ")
    confirmation = getpass.getpass("Confirm password: ")

    if len(password) < 12 or len(password) > 256:
        raise SystemExit(
            "Password must contain between 12 and 256 characters."
        )

    if password != confirmation:
        raise SystemExit("Passwords do not match.")

    updates = {
        "SENTINEL_ANALYST_USERNAME": "analyst",
        "SENTINEL_ANALYST_PASSWORD_HASH": hash_password(password),
        "SENTINEL_SESSION_SECRET": secrets.token_hex(48),
    }

    lines = env_file.read_text(encoding="utf-8").splitlines()

    result = [
        line
        for line in lines
        if line.split("=", 1)[0].strip() not in updates
    ]

    for key, value in updates.items():
        result.append(f"{key}={value}")

    env_file.write_text(
        "\n".join(result) + "\n",
        encoding="utf-8",
    )

    print("Analyst credentials configured successfully.")
    print("Restart the backend to apply the configuration.")


if __name__ == "__main__":
    main()
