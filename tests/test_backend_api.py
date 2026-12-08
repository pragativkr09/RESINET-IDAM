"""
RESINET-IDAM: End-to-End Backend API, Security, ML/DL & Adaptive Monitoring Test Suite
Runs against FastAPI TestClient and live MySQL resinet_db.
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
from backend.core.security import create_access_token, decode_access_token, hash_password, verify_password
from backend.db.connection import db
from backend.main import app
from backend.services.ml_registry import ml_registry


def test_bcrypt_password_hashing_and_verification():
    raw = "ResiNet#Secure2026!"
    hashed = hash_password(raw)
    assert hashed != raw
    assert hashed.startswith("$2")
    assert verify_password(raw, hashed) is True
    assert verify_password("WrongPassword!", hashed) is False


def test_jwt_session_token_roundtrip():
    bundle = create_access_token(
        subject="analyst_test",
        user_id=1,
        role="soc_analyst",
        session_id="sess-1234",
    )
    claims = decode_access_token(bundle["access_token"])
    assert claims["sub"] == "analyst_test"
    assert claims["uid"] == 1
    assert claims["role"] == "soc_analyst"
    assert claims["sid"] == "sess-1234"
    assert "jti" in claims


def test_ml_and_dl_artifacts_load_and_infer():
    status = ml_registry.status_summary()
    assert status["unsw_resnet_dl"] is True
    assert status["unsw_zeroday_autoencoder"] is True
    assert status["cicids2017_rf_pretrained"] is True
    assert status["ot_ics_rf"] is True
    assert status["ton_iot_modbus_autoencoder"] is True

    import torch
    import numpy as np
    from src.data.loaders import UNSWLoader

    resnet, res_preproc, _ = ml_registry.get_unsw_resnet()
    ae, ae_preproc, ae_meta = ml_registry.get_unsw_autoencoder()
    _, _, df_dec = ml_registry.get_unsw_data()
    fcols = UNSWLoader.get_feature_columns(df_dec)
    X_sample = df_dec[fcols].iloc[:25].to_numpy(dtype=np.float64)

    probs = torch.sigmoid(resnet(torch.from_numpy(res_preproc.transform(X_sample)))).detach().numpy()
    mse, _ = ae.reconstruction_error(torch.from_numpy(ae_preproc.transform(X_sample)))
    assert probs.shape == (25,)
    assert np.all((probs >= 0.0) & (probs <= 1.0))
    assert mse.shape == (25,)
    assert "tau_95" in ae_meta["calibrated_thresholds"]


def test_public_system_endpoints():
    with TestClient(app) as client:
        r_health = client.get("/api/system/health")
        assert r_health.status_code == 200
        data = r_health.json()
        assert data["app_name"] == "RESINET-IDAM"
        assert data["loaded_models"]["unsw_resnet_dl"] is True

        r_about = client.get("/api/system/about")
        assert r_about.status_code == 200
        about = r_about.json()
        assert len(about["objectives"]) == 4

        # Unauthenticated requests to protected endpoints MUST fail with 401
        assert client.get("/api/iam/users").status_code == 401
        assert client.post("/api/detection/analyze", json={"dataset": "unsw_nb15"}).status_code == 401
        assert client.post("/api/zero-trust/evaluate", json={"resource_name": "x", "action_name": "y"}).status_code == 401


@pytest.mark.skipif(not db.check_health().get("connected"), reason="MySQL resinet_db not yet initialized/configured in .env")
def test_authenticated_end_to_end_flows():
    admin_user = settings.BOOTSTRAP_ADMIN_USERNAME
    admin_pass = settings.BOOTSTRAP_ADMIN_PASSWORD
    if not admin_pass or admin_pass == "CHANGE_ME_INITIAL_ADMIN_PASSWORD":
        pytest.skip("BOOTSTRAP_ADMIN_PASSWORD not set in .env for live auth test.")

    with TestClient(app) as client:
        # Wrong password must fail with 401
        bad_login = client.post(
            "/api/auth/login",
            json={"username": admin_user, "password": "InvalidWrongPassword!99"},
        )
        assert bad_login.status_code == 401

        # Valid admin login
        login_res = client.post(
            "/api/auth/login",
            json={
                "username": admin_user,
                "password": admin_pass,
                "network_zone": "CORPORATE_IT",
                "device_posture_score": 92.0,
                "mfa_verified": True,
            },
        )
        assert login_res.status_code == 200, login_res.text
        login_json = login_res.json()
        assert "password_hash" not in str(login_json)
        token = login_json["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # ------------------------------------------------------------------
        # Section 1: IT-OT Hybrid Infrastructure Protection
        # ------------------------------------------------------------------
        for ds in ["unsw_nb15", "cicids2017_sample", "ot_ics", "ton_iot_modbus", "ton_iot_weather"]:
            res = client.post(
                "/api/detection/analyze",
                headers=headers,
                json={"dataset": ds, "sample_size": 20, "anomaly_threshold_percentile": "tau_95"},
            )
            assert res.status_code == 200, res.text
            body = res.json()
            assert body["total_flows"] > 0
            assert body["benign_count"] + body["known_attack_count"] + body["unknown_anomaly_count"] == body["total_flows"]

        # CSV Upload inference test using sample_traffic_cicids2017.csv
        sample_csv = WORKSPACE_ROOT / "artifacts" / "sample_traffic_cicids2017.csv"
        with open(sample_csv, "rb") as f:
            up_res = client.post(
                "/api/detection/upload-csv",
                headers=headers,
                files={"file": ("sample_traffic_cicids2017.csv", f, "text/csv")},
                data={"dataset_type": "cicids2017", "threshold_percentile": "tau_95"},
            )
        assert up_res.status_code == 200, up_res.text
        assert up_res.json()["total_flows"] == 60

        assert client.get("/api/detection/alerts?limit=20", headers=headers).status_code == 200
        stats_res = client.get("/api/detection/stats", headers=headers)
        assert stats_res.status_code == 200
        assert stats_res.json()["alert_summary"]["total_alerts"] > 0

        bench_res = client.get("/api/detection/benchmarks", headers=headers)
        assert bench_res.status_code == 200
        assert len(bench_res.json()["database_records"]) >= 10

        # ------------------------------------------------------------------
        # Section 2: Adaptive Monitoring & Anti-Poisoning Safeguards
        # ------------------------------------------------------------------
        mon_it = client.post(
            "/api/monitoring/simulate-stream",
            headers=headers,
            json={"domain": "IT", "dataset": "unsw_nb15", "batch_size": 100, "batch_index": 0},
        )
        assert mon_it.status_code == 200, mon_it.text
        assert len(mon_it.json()["timeline_points"]) > 0

        mon_drift = client.post(
            "/api/monitoring/simulate-stream",
            headers=headers,
            json={
                "domain": "OT",
                "dataset": "ton_iot_modbus",
                "batch_size": 100,
                "batch_index": 1,
                "inject_synthetic_drift_test": True,
            },
        )
        assert mon_drift.status_code == 200, mon_drift.text
        assert mon_drift.json()["drift_psi"] > 0.0

        clean_upd = client.post(
            "/api/monitoring/adaptive-update",
            headers=headers,
            json={"dataset": "unsw_nb15", "candidate_batch_size": 200, "simulate_poisoning_attack": False},
        )
        assert clean_upd.status_code == 200, clean_upd.text
        assert clean_upd.json()["safeguard_status"] in ("APPROVED", "REJECTED_REGRESSION")

        poison_res = client.post(
            "/api/monitoring/adaptive-update",
            headers=headers,
            json={"dataset": "unsw_nb15", "candidate_batch_size": 200, "simulate_poisoning_attack": True},
        )
        assert poison_res.status_code == 200, poison_res.text
        assert poison_res.json()["safeguard_status"] == "REJECTED_POISONING"

        rb_res = client.post(
            "/api/monitoring/rollback",
            headers=headers,
            json={"dataset": "unsw_nb15", "reason": "E2E automated rollback verification"},
        )
        assert rb_res.status_code == 200, rb_res.text
        assert rb_res.json()["safeguard_status"] == "ROLLED_BACK"

        hist_res = client.get("/api/monitoring/history", headers=headers)
        assert hist_res.status_code == 200
        assert len(hist_res.json()["monitoring_runs"]) >= 2

        # ------------------------------------------------------------------
        # Section 3: Zero-Trust Security (Never Trust, Always Verify)
        # ------------------------------------------------------------------
        assert client.get("/api/zero-trust/policies", headers=headers).status_code == 200

        zt_allow = client.post(
            "/api/zero-trust/evaluate",
            headers=headers,
            json={
                "resource_name": "adaptive_monitoring_engine",
                "action_name": "apply_model_update",
                "network_zone": "CORPORATE_IT",
                "device_posture_score": 95.0,
                "mfa_verified": True,
                "recent_anomalies_count": 0,
            },
        )
        assert zt_allow.status_code == 200
        assert zt_allow.json()["decision"] == "ALLOW"

        zt_stepup = client.post(
            "/api/zero-trust/evaluate",
            headers=headers,
            json={
                "resource_name": "adaptive_monitoring_engine",
                "action_name": "apply_model_update",
                "network_zone": "CORPORATE_IT",
                "device_posture_score": 95.0,
                "mfa_verified": False,
                "recent_anomalies_count": 0,
            },
        )
        assert zt_stepup.status_code == 200
        assert zt_stepup.json()["decision"] == "STEP_UP_REQUIRED"

        zt_deny = client.post(
            "/api/zero-trust/evaluate",
            headers=headers,
            json={
                "resource_name": "adaptive_monitoring_engine",
                "action_name": "apply_model_update",
                "network_zone": "UNTRUSTED_EXTERNAL",
                "device_posture_score": 95.0,
                "mfa_verified": True,
                "recent_anomalies_count": 0,
            },
        )
        assert zt_deny.status_code == 200
        assert zt_deny.json()["decision"] == "DENY"
        assert len(client.get("/api/zero-trust/decisions", headers=headers).json()) >= 3

        # ------------------------------------------------------------------
        # Section 4: IAM (Users, RBAC Authorization, Sessions, Audit Logs)
        # ------------------------------------------------------------------
        users_res = client.get("/api/iam/users", headers=headers)
        assert users_res.status_code == 200
        assert "password_hash" not in str(users_res.json())
        assert len(client.get("/api/iam/roles", headers=headers).json()) == 4
        assert len(client.get("/api/iam/permissions", headers=headers).json()) == 11
        assert len(client.get("/api/iam/sessions", headers=headers).json()) >= 1
        assert len(client.get("/api/iam/audit-logs", headers=headers).json()) >= 1

        # Create temporary non-privileged auditor user to verify RBAC enforcement (403)
        probe_username = f"auditor_e2e_{secrets.token_hex(3)}"
        probe_pwd = f"Audit#{secrets.token_hex(6)}!"
        cr_res = client.post(
            "/api/iam/users",
            headers=headers,
            json={
                "username": probe_username,
                "email": f"{probe_username}@resinet.local",
                "password": probe_pwd,
                "full_name": "E2E Read-Only Auditor",
                "role_name": "auditor",
                "clearance_level": "L1_STANDARD",
            },
        )
        assert cr_res.status_code == 200, cr_res.text
        probe_uid = cr_res.json()["user_id"]

        aud_login = client.post(
            "/api/auth/login",
            json={"username": probe_username, "password": probe_pwd},
        )
        assert aud_login.status_code == 200
        aud_headers = {"Authorization": f"Bearer {aud_login.json()['access_token']}"}

        # Auditor can read detection/about, but MUST receive 403 Forbidden on write/admin endpoints
        assert client.get("/api/detection/alerts", headers=aud_headers).status_code == 200
        assert client.post("/api/detection/analyze", headers=aud_headers, json={"dataset": "unsw_nb15"}).status_code == 403
        assert client.post("/api/monitoring/adaptive-update", headers=aud_headers, json={"dataset": "unsw_nb15"}).status_code == 403
        assert client.post("/api/iam/users", headers=aud_headers, json={"username": "x", "email": "x@x.com", "password": "Password123!", "full_name": "x"}).status_code == 403

        # Deactivating the auditor revokes their active session immediately
        deact = client.patch(f"/api/iam/users/{probe_uid}", headers=headers, json={"is_active": False})
        assert deact.status_code == 200
        assert client.get("/api/auth/me", headers=aud_headers).status_code == 401

        # Admin logout revokes admin session
        assert client.post("/api/auth/logout", headers=headers).status_code == 200
        assert client.get("/api/auth/me", headers=headers).status_code == 401


@pytest.mark.skipif(not db.check_health().get("connected"), reason="MySQL resinet_db not yet initialized/configured in .env")
def test_it_ot_login_separation_and_admin_access_management():
    admin_user = settings.BOOTSTRAP_ADMIN_USERNAME
    admin_pass = settings.BOOTSTRAP_ADMIN_PASSWORD
    if not admin_pass or admin_pass == "CHANGE_ME_INITIAL_ADMIN_PASSWORD":
        pytest.skip("BOOTSTRAP_ADMIN_PASSWORD not set in .env for live auth test.")

    with TestClient(app) as client:
        # 1. Administrator can authenticate via BOTH IT Login and OT Login
        admin_ot = client.post(
            "/api/auth/login",
            json={"username": admin_user, "password": admin_pass, "network_zone": "OT_CONTROL_NET"},
        )
        assert admin_ot.status_code == 200, admin_ot.text
        assert client.post("/api/auth/logout", headers={"Authorization": f"Bearer {admin_ot.json()['access_token']}"}).status_code == 200

        admin_it = client.post(
            "/api/auth/login",
            json={"username": admin_user, "password": admin_pass, "network_zone": "CORPORATE_IT"},
        )
        assert admin_it.status_code == 200, admin_it.text
        admin_headers = {"Authorization": f"Bearer {admin_it.json()['access_token']}"}

        # 2. Backend validates account_type -> department/role mappings strictly
        bad_it_map = client.post(
            "/api/iam/users",
            headers=admin_headers,
            json={
                "username": f"bad_it_{secrets.token_hex(3)}",
                "email": f"bad_it_{secrets.token_hex(3)}@resinet.local",
                "password": "StrongPassword!9",
                "full_name": "Invalid IT User",
                "account_type": "IT_USER",
                "role_name": "ot_operator",
            },
        )
        assert bad_it_map.status_code == 400

        bad_ot_map = client.post(
            "/api/iam/users",
            headers=admin_headers,
            json={
                "username": f"bad_ot_{secrets.token_hex(3)}",
                "email": f"bad_ot_{secrets.token_hex(3)}@resinet.local",
                "password": "StrongPassword!9",
                "full_name": "Invalid OT User",
                "account_type": "OT_USER",
                "role_name": "soc_analyst",
            },
        )
        assert bad_ot_map.status_code == 400

        # 3. Admin creates IT_USER, OT_USER, and ADMINISTRATOR accounts
        it_uname = f"it_user_{secrets.token_hex(3)}"
        ot_uname = f"ot_user_{secrets.token_hex(3)}"
        adm2_uname = f"adm_user_{secrets.token_hex(3)}"
        pwd = f"ResiNet#{secrets.token_hex(5)}!"

        it_create = client.post(
            "/api/iam/users",
            headers=admin_headers,
            json={
                "username": it_uname,
                "email": f"{it_uname}@resinet.local",
                "password": pwd,
                "full_name": "Test IT Analyst",
                "account_type": "IT_USER",
                "role_name": "soc_analyst",
            },
        )
        assert it_create.status_code == 200, it_create.text
        assert it_create.json()["department"] == "IT"
        it_uid = it_create.json()["user_id"]

        ot_create = client.post(
            "/api/iam/users",
            headers=admin_headers,
            json={
                "username": ot_uname,
                "email": f"{ot_uname}@resinet.local",
                "password": pwd,
                "full_name": "Test OT Operator",
                "account_type": "OT_USER",
                "role_name": "ot_operator",
            },
        )
        assert ot_create.status_code == 200, ot_create.text
        assert ot_create.json()["department"] == "OT"
        ot_uid = ot_create.json()["user_id"]

        adm2_create = client.post(
            "/api/iam/users",
            headers=admin_headers,
            json={
                "username": adm2_uname,
                "email": f"{adm2_uname}@resinet.local",
                "password": pwd,
                "full_name": "Test Secondary Admin",
                "account_type": "ADMINISTRATOR",
                "role_name": "admin",
            },
        )
        assert adm2_create.status_code == 200, adm2_create.text
        assert adm2_create.json()["department"] == "Administration"
        assert adm2_create.json()["role_name"] == "admin"
        adm2_uid = adm2_create.json()["user_id"]

        # 4. Cross-domain login rejection & single-portal login enforcement
        assert client.post(
            "/api/auth/login",
            json={"username": it_uname, "password": pwd, "network_zone": "OT_CONTROL_NET"},
        ).status_code == 403

        assert client.post(
            "/api/auth/login",
            json={"username": ot_uname, "password": pwd, "network_zone": "CORPORATE_IT"},
        ).status_code == 403

        it_login = client.post(
            "/api/auth/login",
            json={"username": it_uname, "password": pwd, "network_zone": "CORPORATE_IT"},
        )
        assert it_login.status_code == 200, it_login.text
        it_headers = {"Authorization": f"Bearer {it_login.json()['access_token']}"}

        ot_login = client.post(
            "/api/auth/login",
            json={"username": ot_uname, "password": pwd, "network_zone": "OT_CONTROL_NET"},
        )
        assert ot_login.status_code == 200, ot_login.text
        ot_headers = {"Authorization": f"Bearer {ot_login.json()['access_token']}"}

        # 5. Ordinary users (IT Analyst and OT Operator) CANNOT create admin accounts or view/manage IAM
        for non_admin_headers in (it_headers, ot_headers):
            esc_res = client.post(
                "/api/iam/users",
                headers=non_admin_headers,
                json={
                    "username": f"esc_{secrets.token_hex(3)}",
                    "email": f"esc_{secrets.token_hex(3)}@resinet.local",
                    "password": pwd,
                    "full_name": "Unauthorized Admin",
                    "account_type": "ADMINISTRATOR",
                    "role_name": "admin",
                },
            )
            assert esc_res.status_code == 403

        # OT Operator cannot view IAM directory or modify Zero-Trust policies
        assert client.get("/api/iam/users", headers=ot_headers).status_code == 403
        assert client.post("/api/monitoring/adaptive-update", headers=ot_headers, json={"dataset": "ton_iot_modbus"}).status_code == 403

        # 6. Audit logs record login domain & creations
        audits = client.get("/api/iam/audit-logs?limit=30", headers=admin_headers).json()
        assert any("OT Login" in (a.get("user_action") or "") or "IT Login" in (a.get("user_action") or "") for a in audits)

        # Clean up test accounts cleanly (deactivate rather than destructive delete)
        for uid in (it_uid, ot_uid, adm2_uid):
            assert client.patch(f"/api/iam/users/{uid}", headers=admin_headers, json={"is_active": False}).status_code == 200
        assert client.post("/api/auth/logout", headers=admin_headers).status_code == 200
