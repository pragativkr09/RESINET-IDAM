"""
RESINET-IDAM: Idempotent Database Schema & Seed Runner
Applies backend/db/schema.sql, seeds RBAC roles/permissions, Zero-Trust policies,
existing verified Phase B benchmark summaries, and an initial admin user (if configured).
"""

import json
from pathlib import Path
from typing import Dict, List, Tuple

from backend.core.config import settings
from backend.core.logging_config import get_logger
from backend.core.security import hash_password
from backend.db.connection import db

logger = get_logger(__name__)

ROLES: List[Tuple[str, str, int]] = [
    ("admin", "Platform Administrator with full IAM, Zero-Trust, and ML governance control", 4),
    ("soc_analyst", "Security Operations Analyst authorized for IT-OT detection and triage", 3),
    ("ot_operator", "Industrial OT Operator authorized for OT telemetry inspection and monitoring", 2),
    ("auditor", "Read-only Compliance Auditor for alerts, decisions, and audit trails", 1),
]

PERMISSIONS: List[Tuple[str, str, str]] = [
    ("ids:view", "detection", "View IT-OT intrusion detection results, alerts, and benchmarks"),
    ("ids:analyze", "detection", "Run traffic analysis and upload flow batches for inference"),
    ("monitoring:view", "monitoring", "View adaptive monitoring history and drift metrics"),
    ("monitoring:simulate", "monitoring", "Execute simulated monitoring batches and drift audits"),
    ("monitoring:update_model", "monitoring", "Trigger safeguarded adaptive threshold/model updates or rollbacks"),
    ("zero_trust:view", "zero_trust", "View Zero-Trust policies and access decision logs"),
    ("zero_trust:evaluate", "zero_trust", "Submit Zero-Trust access verification requests"),
    ("zero_trust:manage_policy", "zero_trust", "Create, toggle, and update Zero-Trust security policies"),
    ("iam:view", "iam", "View users, roles, sessions, and authentication history"),
    ("iam:manage_users", "iam", "Create, activate/deactivate, and assign roles to users"),
    ("iam:manage_roles", "iam", "Modify role-permission mappings"),
]

ROLE_PERMISSION_MAP: Dict[str, List[str]] = {
    "admin": [p[0] for p in PERMISSIONS],
    "soc_analyst": [
        "ids:view",
        "ids:analyze",
        "monitoring:view",
        "monitoring:simulate",
        "monitoring:update_model",
        "zero_trust:view",
        "zero_trust:evaluate",
        "iam:view",
    ],
    "ot_operator": [
        "ids:view",
        "ids:analyze",
        "monitoring:view",
        "monitoring:simulate",
        "zero_trust:view",
        "zero_trust:evaluate",
    ],
    "auditor": [
        "ids:view",
        "monitoring:view",
        "zero_trust:view",
        "iam:view",
    ],
}

DEFAULT_POLICIES: List[Tuple[str, str, str, str, float, str, bool, str]] = [
    (
        "IT_OT_TRAFFIC_INSPECTION",
        "it_ot_ids_engine",
        "analyze_traffic",
        "ids:analyze",
        65.0,
        "CORPORATE_IT,OT_CONTROL_NET,VPN_REMOTE",
        True,
        "Verify analyst identity, clearance, and session trust before running IT-OT classification.",
    ),
    (
        "ADAPTIVE_MODEL_GOVERNANCE",
        "adaptive_monitoring_engine",
        "apply_model_update",
        "monitoring:update_model",
        85.0,
        "CORPORATE_IT,OT_CONTROL_NET",
        True,
        "Strict high-trust requirement for adaptive threshold recalibration or model rollback.",
    ),
    (
        "OT_TELEMETRY_MONITORING",
        "ot_telemetry_stream",
        "run_monitoring",
        "monitoring:simulate",
        70.0,
        "CORPORATE_IT,OT_CONTROL_NET",
        True,
        "Restrict OT telemetry monitoring operations to trusted IT/OT zones (denies untrusted external).",
    ),
    (
        "IAM_USER_PROVISIONING",
        "iam_directory",
        "manage_users",
        "iam:manage_users",
        80.0,
        "CORPORATE_IT",
        True,
        "Require corporate IT network origin, MFA, and elevated trust to provision or alter accounts.",
    ),
    (
        "ZERO_TRUST_POLICY_ADMIN",
        "zero_trust_pdp",
        "modify_policy",
        "zero_trust:manage_policy",
        90.0,
        "CORPORATE_IT",
        True,
        "Highest trust threshold required to alter Zero-Trust policy enforcement rules.",
    ),
    (
        "AUDIT_LOG_INSPECTION",
        "security_audit_log",
        "read_audit",
        "iam:view",
        50.0,
        "CORPORATE_IT,OT_CONTROL_NET,VPN_REMOTE",
        False,
        "Baseline trust check for reviewing IAM and security audit trails.",
    ),
]


def apply_schema() -> None:
    schema_path = Path(__file__).resolve().parent / "schema.sql"
    raw_lines = schema_path.read_text(encoding="utf-8").splitlines()
    clean_sql = "\n".join(line for line in raw_lines if not line.strip().startswith("--"))
    statements = [
        s.strip()
        for s in clean_sql.split(";")
        if s.strip()
        and not s.strip().upper().startswith("CREATE DATABASE")
        and not s.strip().upper().startswith("USE ")
    ]
    with db.connection() as conn:
        cursor = conn.cursor()
        try:
            for stmt in statements:
                cursor.execute(stmt)
        finally:
            cursor.close()
    logger.info("Applied MySQL schema successfully (%d statements).", len(statements))


def seed_rbac_and_policies() -> None:
    for role_name, desc, tier in ROLES:
        db.execute(
            """
            INSERT INTO roles (role_name, description, privilege_tier)
            VALUES (%s, %s, %s)
            ON DUPLICATE KEY UPDATE description = VALUES(description), privilege_tier = VALUES(privilege_tier)
            """,
            (role_name, desc, tier),
        )

    for perm_code, scope, desc in PERMISSIONS:
        db.execute(
            """
            INSERT INTO permissions (permission_code, resource_scope, description)
            VALUES (%s, %s, %s)
            ON DUPLICATE KEY UPDATE resource_scope = VALUES(resource_scope), description = VALUES(description)
            """,
            (perm_code, scope, desc),
        )

    role_rows = db.fetch_all("SELECT role_id, role_name FROM roles")
    perm_rows = db.fetch_all("SELECT permission_id, permission_code FROM permissions")
    role_map = {r["role_name"]: r["role_id"] for r in role_rows}
    perm_map = {p["permission_code"]: p["permission_id"] for p in perm_rows}

    for role_name, perm_codes in ROLE_PERMISSION_MAP.items():
        rid = role_map[role_name]
        for code in perm_codes:
            pid = perm_map[code]
            db.execute(
                "INSERT IGNORE INTO role_permissions (role_id, permission_id) VALUES (%s, %s)",
                (rid, pid),
            )

    for pname, res, act, req_perm, min_trust, zones, mfa, desc in DEFAULT_POLICIES:
        db.execute(
            """
            INSERT INTO zero_trust_policies
                (policy_name, resource_name, action_name, required_permission, min_trust_score, allowed_zones, require_mfa, description)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                required_permission = VALUES(required_permission),
                min_trust_score = VALUES(min_trust_score),
                allowed_zones = VALUES(allowed_zones),
                require_mfa = VALUES(require_mfa),
                description = VALUES(description)
            """,
            (pname, res, act, req_perm, min_trust, zones, mfa, desc),
        )
    logger.info("Seeded RBAC roles, permissions, and Zero-Trust policies.")


def seed_bootstrap_admin() -> None:
    count_row = db.fetch_one("SELECT COUNT(*) AS cnt FROM users")
    if count_row and count_row["cnt"] > 0:
        return
    pwd = settings.BOOTSTRAP_ADMIN_PASSWORD
    if not pwd or pwd == "CHANGE_ME_INITIAL_ADMIN_PASSWORD":
        logger.warning(
            "Users table is empty and BOOTSTRAP_ADMIN_PASSWORD is not configured in .env. "
            "Set BOOTSTRAP_ADMIN_PASSWORD or register an initial admin via CLI."
        )
        return
    admin_role = db.fetch_one("SELECT role_id FROM roles WHERE role_name = 'admin'")
    if not admin_role:
        return
    pwd_hash = hash_password(pwd)
    db.execute(
        """
        INSERT INTO users (username, email, password_hash, full_name, role_id, department, clearance_level, trust_baseline)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            settings.BOOTSTRAP_ADMIN_USERNAME,
            settings.BOOTSTRAP_ADMIN_EMAIL,
            pwd_hash,
            "System Administrator",
            admin_role["role_id"],
            "Cyber Defense Operations",
            "L4_CRITICAL",
            95.0,
        ),
    )
    logger.info("Bootstrapped initial admin user '%s'.", settings.BOOTSTRAP_ADMIN_USERNAME)


def seed_verified_benchmarks() -> None:
    existing = db.fetch_one("SELECT COUNT(*) AS cnt FROM resinet_model_benchmarks")
    if existing and existing["cnt"] > 0:
        return

    rows_to_insert = []
    # 1. Existing CIC-IDS2017 benchmark (Pretrained reuse)
    cic_path = settings.BENCHMARKS_DIR / "cicids2017_evaluation_benchmark.json"
    if cic_path.exists():
        cic = json.loads(cic_path.read_text(encoding="utf-8"))
        t1 = cic.get("track_1_closed_set_multiclass", {})
        tm = t1.get("test_metrics", {})
        t2 = cic.get("track_2_open_set_streaming", {}).get("campaign_evaluations", {}).get("Combined (All Campaigns A-F)", {})
        sha = cic.get("metadata", {}).get("sha256", "unknown")
        rows_to_insert.append((
            "CIC-IDS2017",
            "Clean Core Test (15-Class)",
            t1.get("model_name", "RandomForestClassifier"),
            "TREE_ENSEMBLE",
            True,
            tm.get("accuracy"),
            None,
            None,
            tm.get("macro_f1"),
            tm.get("weighted_f1"),
            None,
            None,
            None,
            None,
            float(t1.get("train_duration_seconds", 0.0)),
            "Pretrained Phase B artifact reused; full 2.5M parquet excluded from git.",
            sha,
        ))
        tau95 = t2.get("threshold_evaluations", {}).get("tau_95", {})
        rows_to_insert.append((
            "CIC-IDS2017",
            "Withheld Campaigns A-F (Open-Set)",
            "IsolationForest (Monday Benign)",
            "UNSUPERVISED_ANOMALY",
            True,
            None,
            tau95.get("precision"),
            tau95.get("detection_rate"),
            None,
            None,
            t2.get("roc_auc"),
            None,
            tau95.get("false_positive_rate"),
            None,
            float(cic.get("track_2_open_set_streaming", {}).get("baseline_training", {}).get("fit_duration_seconds", 0.0)),
            "Pretrained Monday-baseline open-set detector evaluated on 1,597,630 withheld campaign flows.",
            sha,
        ))

    # 2. Existing UNSW-NB15 baseline models
    unsw_path = settings.BENCHMARKS_DIR / "unsw_nb15_dual_evaluation_benchmark.json"
    if unsw_path.exists():
        unsw = json.loads(unsw_path.read_text(encoding="utf-8"))
        for m_name, m_data in unsw.get("models", {}).items():
            dec = m_data.get("track_2_decontaminated_d8", {})
            fam = "LINEAR" if "SGD" in m_name else "TREE_ENSEMBLE"
            rows_to_insert.append((
                "UNSW-NB15",
                "Decontaminated D8 (73,791 rows)",
                m_name,
                fam,
                True,
                dec.get("accuracy"),
                dec.get("precision"),
                dec.get("recall"),
                dec.get("macro_f1"),
                dec.get("f1"),
                dec.get("roc_auc"),
                dec.get("pr_auc"),
                dec.get("fpr"),
                dec.get("fnr"),
                float(m_data.get("fit_time_seconds", 0.0)),
                "Pretrained Phase B baseline trained on D5 (175,341 rows) and evaluated on Decontaminated D8.",
                "unsw_d5_d8_parquet",
            ))

    # 2b. New UNSW-NB15 Deep Learning models (ResNetTabular + ZeroDay Autoencoder)
    unsw_dl_path = settings.BENCHMARKS_DIR / "unsw_nb15_dl_benchmark.json"
    if unsw_dl_path.exists():
        udl = json.loads(unsw_dl_path.read_text(encoding="utf-8"))
        resnet_data = udl.get("models", {}).get("ResNetTabularClassifier", {})
        if resnet_data:
            dec = resnet_data.get("track_2_decontaminated_d8", {})
            rows_to_insert.append((
                "UNSW-NB15",
                "Decontaminated D8 (73,791 rows)",
                "ResNetTabularClassifier (PyTorch)",
                "DEEP_LEARNING",
                False,
                dec.get("accuracy"),
                dec.get("precision"),
                dec.get("recall"),
                dec.get("macro_f1"),
                dec.get("f1"),
                dec.get("roc_auc"),
                dec.get("pr_auc"),
                dec.get("fpr"),
                dec.get("fnr"),
                float(resnet_data.get("fit_time_seconds", 0.0)),
                "Newly trained PyTorch residual tabular neural network on D5; evaluated on Decontaminated D8.",
                "unsw_d5_d8_parquet",
            ))
        ae_data = udl.get("models", {}).get("ZeroDayTabularAutoencoder", {})
        if ae_data:
            t95 = ae_data.get("decontaminated_d8_threshold_evaluations", {}).get("tau_95", {})
            rows_to_insert.append((
                "UNSW-NB15",
                "Zero-Day Holdout Decontam D8 (tau_95)",
                "ZeroDayTabularAutoencoder (PyTorch)",
                "DEEP_LEARNING",
                False,
                t95.get("accuracy"),
                t95.get("precision"),
                t95.get("recall"),
                t95.get("macro_f1"),
                t95.get("f1"),
                t95.get("roc_auc"),
                t95.get("pr_auc"),
                t95.get("fpr"),
                t95.get("fnr"),
                float(ae_data.get("fit_time_seconds", 0.0)),
                "Trained strictly on D5 Normal flows (100% of attacks held out); evaluated via MSE reconstruction error.",
                "unsw_d5_d8_parquet",
            ))

    # 3. Existing OT-ICS session-grouped models
    ics_path = settings.BENCHMARKS_DIR / "ot_ics_session_grouped_benchmark.json"
    if ics_path.exists():
        ics = json.loads(ics_path.read_text(encoding="utf-8"))
        for m_name, m_data in ics.get("models", {}).items():
            oof = m_data.get("out_of_fold_pooled", {})
            fam = "LINEAR" if "SGD" in m_name else "TREE_ENSEMBLE"
            rows_to_insert.append((
                "OT-ICS (D1-D4)",
                "5-Fold GroupKFold OOF (4,159 rows)",
                m_name,
                fam,
                True,
                oof.get("accuracy"),
                oof.get("precision"),
                oof.get("recall"),
                oof.get("macro_f1"),
                oof.get("f1"),
                oof.get("roc_auc"),
                oof.get("pr_auc"),
                oof.get("fpr"),
                oof.get("fnr"),
                float(m_data.get("total_cross_val_fit_time_s", 0.0)),
                "Pretrained Phase B baseline; D1-D3 attack vs D4 benign source confound documented.",
                "ot_ics_d1_d4_parquet",
            ))

    if rows_to_insert:
        db.execute_many(
            """
            INSERT INTO resinet_model_benchmarks (
                dataset_name, dataset_partition, model_name, model_family, is_pretrained_reuse,
                accuracy, precision_score, recall_score, macro_f1, weighted_f1,
                roc_auc, pr_auc, fpr, fnr, execution_time_seconds, notes, sha256_provenance
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            rows_to_insert,
        )
        logger.info("Seeded %d existing benchmark records into resinet_model_benchmarks.", len(rows_to_insert))


def initialize_database() -> None:
    apply_schema()
    seed_rbac_and_policies()
    seed_verified_benchmarks()
    seed_bootstrap_admin()


if __name__ == "__main__":
    initialize_database()
