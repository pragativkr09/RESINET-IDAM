"""
RESINET-IDAM: Zero-Trust Security Module Verification Tests
Validates IT/OT domain enforcement, RBAC, anti-spoofing, policy governance,
and deterministic stats/decision history persistence in MySQL.
"""

import secrets
import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from backend.core.config import settings
from backend.db.connection import db
from backend.main import app


@pytest.mark.skipif(not db.check_health().get("connected"), reason="MySQL resinet_db not reachable")
def test_zero_trust_security_and_functional_flows():
    admin_user = settings.BOOTSTRAP_ADMIN_USERNAME
    admin_pass = settings.BOOTSTRAP_ADMIN_PASSWORD
    if not admin_pass or admin_pass == "CHANGE_ME_INITIAL_ADMIN_PASSWORD":
        pytest.skip("BOOTSTRAP_ADMIN_PASSWORD not configured")

    suffix = secrets.token_hex(4)
    it_user = f"zt_it_{suffix}"
    aud_user = f"zt_aud_{suffix}"
    pwd = f"ZtTest!{secrets.token_hex(6)}1"
    created_uids = []

    with TestClient(app) as client:
        adm_login = client.post(
            "/api/auth/login",
            json={
                "username": admin_user,
                "password": admin_pass,
                "network_zone": "CORPORATE_IT",
                "device_posture_score": 92.0,
                "mfa_verified": True,
            },
        )
        assert adm_login.status_code == 200
        adm_headers = {"Authorization": f"Bearer {adm_login.json()['access_token']}"}

        try:
            # Provision temporary IT analyst and read-only auditor
            r_it = client.post(
                "/api/iam/users",
                headers=adm_headers,
                json={
                    "username": it_user,
                    "email": f"{it_user}@resinet.local",
                    "password": pwd,
                    "full_name": "ZT IT Analyst",
                    "account_type": "IT_USER",
                    "role_name": "soc_analyst",
                    "department": "IT",
                    "clearance_level": "L2_OPERATOR",
                    "trust_baseline": 85.0,
                },
            )
            assert r_it.status_code == 200, r_it.text
            created_uids.append(r_it.json()["user_id"])

            r_aud = client.post(
                "/api/iam/users",
                headers=adm_headers,
                json={
                    "username": aud_user,
                    "email": f"{aud_user}@resinet.local",
                    "password": pwd,
                    "full_name": "ZT Auditor",
                    "account_type": "IT_USER",
                    "role_name": "auditor",
                    "department": "IT",
                    "clearance_level": "L1_STANDARD",
                    "trust_baseline": 80.0,
                },
            )
            assert r_aud.status_code == 200, r_aud.text
            created_uids.append(r_aud.json()["user_id"])

            it_login = client.post(
                "/api/auth/login",
                json={
                    "username": it_user,
                    "password": pwd,
                    "network_zone": "CORPORATE_IT",
                    "device_posture_score": 90.0,
                    "mfa_verified": True,
                },
            )
            assert it_login.status_code == 200
            it_headers = {"Authorization": f"Bearer {it_login.json()['access_token']}"}

            # Low-posture session to verify server-side anti-spoofing clamp
            it_low_login = client.post(
                "/api/auth/login",
                json={
                    "username": it_user,
                    "password": pwd,
                    "network_zone": "CORPORATE_IT",
                    "device_posture_score": 30.0,
                    "mfa_verified": True,
                },
            )
            assert it_low_login.status_code == 200
            it_low_headers = {"Authorization": f"Bearer {it_low_login.json()['access_token']}"}

            aud_login = client.post(
                "/api/auth/login",
                json={
                    "username": aud_user,
                    "password": pwd,
                    "network_zone": "CORPORATE_IT",
                    "device_posture_score": 90.0,
                    "mfa_verified": True,
                },
            )
            assert aud_login.status_code == 200
            aud_headers = {"Authorization": f"Bearer {aud_login.json()['access_token']}"}

            # 1. Authorized IT user accessing authorized IT resource -> ALLOW
            ok_it = client.post(
                "/api/zero-trust/evaluate",
                headers=it_headers,
                json={
                    "resource_name": "security_audit_log",
                    "action_name": "read_audit",
                    "network_zone": "CORPORATE_IT",
                    "device_trust_status": "TRUSTED",
                    "mfa_verified": True,
                    "access_purpose": "Routine SOC audit review",
                },
            )
            assert ok_it.status_code == 200, ok_it.text
            assert ok_it.json()["decision"] == "ALLOW"
            assert ok_it.json()["user_domain"] == "IT"
            assert ok_it.json()["risk_score"] < 50.0
            assert len(ok_it.json()["risk_factors"]) == 6

            # 2. IT user attempting restricted OT resource -> DENY
            cross_ot = client.post(
                "/api/zero-trust/evaluate",
                headers=it_headers,
                json={
                    "resource_name": "ot_telemetry_stream",
                    "action_name": "run_monitoring",
                    "network_zone": "CORPORATE_IT",
                    "device_trust_status": "TRUSTED",
                    "mfa_verified": True,
                },
            )
            assert cross_ot.status_code == 200, cross_ot.text
            assert cross_ot.json()["decision"] == "DENY"
            assert cross_ot.json()["risk_score"] >= 65.0
            assert "OT" in cross_ot.json()["reason"]

            # 3. Unauthorized role (auditor lacking zero_trust:evaluate) -> 403
            unauth_eval = client.post(
                "/api/zero-trust/evaluate",
                headers=aud_headers,
                json={
                    "resource_name": "iam_directory",
                    "action_name": "manage_users",
                    "network_zone": "CORPORATE_IT",
                },
            )
            assert unauth_eval.status_code == 403

            # 4. Impersonation blocked -> 403
            imp = client.post(
                "/api/zero-trust/evaluate",
                headers=it_headers,
                json={
                    "resource_name": "it_ot_ids_engine",
                    "action_name": "analyze_traffic",
                    "claimed_username": admin_user,
                },
            )
            assert imp.status_code == 403

            # 5. Client device posture spoofing clamped by server session posture
            spoof = client.post(
                "/api/zero-trust/evaluate",
                headers=it_low_headers,
                json={
                    "resource_name": "it_ot_ids_engine",
                    "action_name": "analyze_traffic",
                    "network_zone": "CORPORATE_IT",
                    "device_trust_status": "TRUSTED",
                    "mfa_verified": True,
                },
            )
            assert spoof.status_code == 200
            assert spoof.json()["decision"] != "ALLOW"

            # 6. Non-admin cannot modify Zero-Trust policy -> 403
            pols = client.get("/api/zero-trust/policies", headers=adm_headers).json()
            target_pol = pols[0]
            non_adm_patch = client.patch(
                f"/api/zero-trust/policies/{target_pol['policy_id']}",
                headers=it_headers,
                json={"min_trust_score": 10.0},
            )
            assert non_adm_patch.status_code == 403

            # 7. Admin policy management persists and restores cleanly
            orig_min = float(target_pol["min_trust_score"])
            new_min = 68.0 if orig_min != 68.0 else 66.0
            adm_patch = client.patch(
                f"/api/zero-trust/policies/{target_pol['policy_id']}",
                headers=adm_headers,
                json={"min_trust_score": new_min},
            )
            assert adm_patch.status_code == 200
            assert float(adm_patch.json()["min_trust_score"]) == new_min
            restore_patch = client.patch(
                f"/api/zero-trust/policies/{target_pol['policy_id']}",
                headers=adm_headers,
                json={"min_trust_score": orig_min},
            )
            assert restore_patch.status_code == 200

            # 8. Unverified MFA session triggers STEP_UP_REQUIRED when policy requires MFA
            it_nomfa_login = client.post(
                "/api/auth/login",
                json={
                    "username": it_user,
                    "password": pwd,
                    "network_zone": "CORPORATE_IT",
                    "device_posture_score": 90.0,
                    "mfa_verified": False,
                },
            )
            assert it_nomfa_login.status_code == 200
            it_nomfa_headers = {"Authorization": f"Bearer {it_nomfa_login.json()['access_token']}"}

            ctx_res = client.get("/api/zero-trust/context", headers=it_nomfa_headers)
            assert ctx_res.status_code == 200
            assert ctx_res.json()["username"] == it_user
            assert ctx_res.json()["mfa_verified"] is False
            assert ctx_res.json()["device_posture_score"] == 90.0

            stepup_res = client.post(
                "/api/zero-trust/evaluate",
                headers=it_nomfa_headers,
                json={
                    "resource_name": "it_ot_ids_engine",
                    "action_name": "analyze_traffic",
                    "network_zone": "CORPORATE_IT",
                    "access_purpose": "Scenario C MFA check",
                },
            )
            assert stepup_res.status_code == 200
            assert stepup_res.json()["decision"] == "STEP_UP_REQUIRED"
            assert stepup_res.json()["effective_mfa"] is False

            # 9. Policy update genuinely affects subsequent access decisions
            # Remove VPN_REMOTE from IT_OT_TRAFFIC_INSPECTION -> VPN_REMOTE request becomes DENY -> restore -> ALLOW
            it_vpn_login = client.post(
                "/api/auth/login",
                json={
                    "username": it_user,
                    "password": pwd,
                    "network_zone": "VPN_REMOTE",
                    "device_posture_score": 90.0,
                    "mfa_verified": True,
                },
            )
            assert it_vpn_login.status_code == 200
            it_vpn_headers = {"Authorization": f"Bearer {it_vpn_login.json()['access_token']}"}

            pols = client.get("/api/zero-trust/policies", headers=adm_headers).json()
            ids_pol = next(p for p in pols if p["policy_name"] == "IT_OT_TRAFFIC_INSPECTION")
            orig_zones = ids_pol["allowed_zones"]
            try:
                patch_restrict = client.patch(
                    f"/api/zero-trust/policies/{ids_pol['policy_id']}",
                    headers=adm_headers,
                    json={"allowed_zones": "CORPORATE_IT,OT_CONTROL_NET"},
                )
                assert patch_restrict.status_code == 200
                denied_vpn = client.post(
                    "/api/zero-trust/evaluate",
                    headers=it_vpn_headers,
                    json={
                        "resource_name": "it_ot_ids_engine",
                        "action_name": "analyze_traffic",
                        "network_zone": "VPN_REMOTE",
                        "access_purpose": "Scenario E restricted policy test",
                    },
                )
                assert denied_vpn.status_code == 200
                assert denied_vpn.json()["decision"] == "DENY"
                assert denied_vpn.json()["risk_score"] >= 65.0
            finally:
                restore_zones = client.patch(
                    f"/api/zero-trust/policies/{ids_pol['policy_id']}",
                    headers=adm_headers,
                    json={"allowed_zones": orig_zones},
                )
                assert restore_zones.status_code == 200

            allowed_vpn = client.post(
                "/api/zero-trust/evaluate",
                headers=it_vpn_headers,
                json={
                    "resource_name": "it_ot_ids_engine",
                    "action_name": "analyze_traffic",
                    "network_zone": "VPN_REMOTE",
                    "access_purpose": "Scenario E restored policy test",
                },
            )
            assert allowed_vpn.status_code == 200
            assert allowed_vpn.json()["decision"] == "ALLOW"

            # 10. Dashboard stats match actual database counts & mutually exclusive decision total
            stats = client.get("/api/zero-trust/stats", headers=adm_headers).json()
            sql_row = db.fetch_one(
                """
                SELECT COUNT(*) AS total_requests,
                       COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS access_granted,
                       COALESCE(SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END), 0) AS access_denied,
                       COALESCE(SUM(CASE WHEN decision = 'STEP_UP_REQUIRED' THEN 1 ELSE 0 END), 0) AS additional_verification_required,
                       COALESCE(SUM(CASE WHEN computed_trust_score <= 50.0 OR decision = 'DENY' THEN 1 ELSE 0 END), 0) AS high_risk_requests
                FROM access_decisions
                """
            )
            assert stats["total_requests"] == int(sql_row["total_requests"])
            assert stats["access_granted"] == int(sql_row["access_granted"])
            assert stats["access_denied"] == int(sql_row["access_denied"])
            assert stats["additional_verification_required"] == int(sql_row["additional_verification_required"])
            assert stats["high_risk_requests"] == int(sql_row["high_risk_requests"])
            assert (
                stats["total_requests"]
                == stats["access_granted"] + stats["access_denied"] + stats["additional_verification_required"]
            )

            # 11. History filters, search, pagination, and exact risk score match
            allow_hist = client.get("/api/zero-trust/decisions?decision_filter=ALLOW&limit=20", headers=adm_headers).json()
            deny_hist = client.get("/api/zero-trust/decisions?decision_filter=DENY&limit=20", headers=adm_headers).json()
            hr_hist = client.get("/api/zero-trust/decisions?high_risk_only=true&limit=20", headers=adm_headers).json()
            search_hist = client.get(
                f"/api/zero-trust/decisions?search={allowed_vpn.json()['decision_id']}&limit=10",
                headers=adm_headers,
            ).json()
            assert all(r["decision"] == "ALLOW" for r in allow_hist)
            assert all(r["decision"] == "DENY" for r in deny_hist)
            assert all(r["risk_score"] >= 50.0 or r["decision"] == "DENY" for r in hr_hist)
            assert len(search_hist) >= 1
            matched = next(r for r in search_hist if r["decision_id"] == allowed_vpn.json()["decision_id"])
            assert matched["risk_score"] == allowed_vpn.json()["risk_score"]
            assert matched["policy_name"] == "IT_OT_TRAFFIC_INSPECTION"
        finally:
            for uid in created_uids:
                client.patch(f"/api/iam/users/{uid}", headers=adm_headers, json={"is_active": False})
