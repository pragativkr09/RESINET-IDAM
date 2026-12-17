"""
RESINET-IDAM: Controlled Demonstration Account Provisioning Script
Creates clearly labeled [DEMO] test accounts using the existing IAM password hashing
and role-permission schema without hardcoding administrator credentials.

Usage:
  Set DEMO_USER_PASSWORD in environment (or pass --password / enter interactively):
    python -m backend.db.setup_demo_accounts
"""

import argparse
import getpass
import os
import sys
from pathlib import Path
from typing import Dict, List

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from backend.core.security import hash_password
from backend.db.connection import db
from backend.db.seed import initialize_database
from backend.services.iam_service import get_user_by_username, log_audit_event

DEMO_ACCOUNTS: List[Dict[str, object]] = [
    {
        "username": "demo_it_analyst",
        "email": "demo_it_analyst@resinet.demo",
        "full_name": "Demo IT Analyst [DEMO]",
        "role_name": "soc_analyst",
        "department": "IT",
        "clearance_level": "L2_OPERATOR",
        "trust_baseline": 88.0,
    },
    {
        "username": "demo_ot_operator",
        "email": "demo_ot_operator@resinet.demo",
        "full_name": "Demo OT Operator [DEMO]",
        "role_name": "ot_operator",
        "department": "OT",
        "clearance_level": "L2_OPERATOR",
        "trust_baseline": 85.0,
    },
    {
        "username": "demo_low_trust",
        "email": "demo_low_trust@resinet.demo",
        "full_name": "Demo Low-Trust User [DEMO]",
        "role_name": "soc_analyst",
        "department": "IT",
        "clearance_level": "L1_STANDARD",
        "trust_baseline": 40.0,
    },
    {
        "username": "demo_auditor",
        "email": "demo_auditor@resinet.demo",
        "full_name": "Demo Read-Only Auditor [DEMO]",
        "role_name": "auditor",
        "department": "IT",
        "clearance_level": "L1_STANDARD",
        "trust_baseline": 80.0,
    },
]


def provision_demo_accounts(demo_password: str) -> List[str]:
    if len(demo_password) < 8:
        raise ValueError("Demo account password must be at least 8 characters long.")

    initialize_database()
    roles = {r["role_name"]: r["role_id"] for r in db.fetch_all("SELECT role_id, role_name FROM roles")}
    pwd_hash = hash_password(demo_password)
    provisioned: List[str] = []

    for acct in DEMO_ACCOUNTS:
        uname = str(acct["username"])
        role_id = roles[str(acct["role_name"])]
        existing = get_user_by_username(uname)
        if existing:
            db.execute(
                """
                UPDATE users
                SET password_hash = %s, full_name = %s, role_id = %s, department = %s,
                    clearance_level = %s, trust_baseline = %s, is_active = TRUE,
                    failed_login_attempts = 0, locked_until = NULL
                WHERE user_id = %s
                """,
                (
                    pwd_hash,
                    acct["full_name"],
                    role_id,
                    acct["department"],
                    acct["clearance_level"],
                    float(acct["trust_baseline"]),
                    existing["user_id"],
                ),
            )
            action = "Updated"
        else:
            db.execute(
                """
                INSERT INTO users
                    (username, email, password_hash, full_name, role_id, department, clearance_level, trust_baseline)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    uname,
                    acct["email"],
                    pwd_hash,
                    acct["full_name"],
                    role_id,
                    acct["department"],
                    acct["clearance_level"],
                    float(acct["trust_baseline"]),
                ),
            )
            action = "Created"

        log_audit_event(
            "IAM_DEMO_SETUP",
            f"{action} controlled demo user '{uname}' ({acct['role_name']}, baseline={acct['trust_baseline']})",
            "Controlled local academic demonstration account",
            "SUCCESS",
            username="demo_setup_script",
        )
        provisioned.append(uname)

    return provisioned


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision controlled [DEMO] accounts for RESINET-IDAM.")
    parser.add_argument("--password", default="", help="Password for controlled demo accounts (min 8 chars).")
    args = parser.parse_args()

    pwd = args.password.strip() or os.getenv("DEMO_USER_PASSWORD", "").strip()
    if not pwd:
        pwd = getpass.getpass("Enter password to assign to controlled [DEMO] accounts (min 8 chars): ").strip()

    accounts = provision_demo_accounts(pwd)
    print(f"Provisioned {len(accounts)} controlled [DEMO] accounts: {', '.join(accounts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
