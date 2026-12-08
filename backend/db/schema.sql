-- RESINET-IDAM: Complete Relational MySQL Database Schema
-- Database: resinet_db
-- Covers: IAM (Users, Roles, Permissions, Sessions), Zero-Trust Policies & Access Decisions,
--         IT-OT Intrusion Detection, Adaptive Monitoring & Safeguarded Model Updates,
--         Model Evaluation Benchmarks, and Security Audit Logs.

CREATE DATABASE IF NOT EXISTS resinet_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE resinet_db;

-- 1. Roles Table
CREATE TABLE IF NOT EXISTS roles (
    role_id INT AUTO_INCREMENT PRIMARY KEY,
    role_name VARCHAR(64) NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL,
    privilege_tier TINYINT NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Permissions Table
CREATE TABLE IF NOT EXISTS permissions (
    permission_id INT AUTO_INCREMENT PRIMARY KEY,
    permission_code VARCHAR(100) NOT NULL UNIQUE,
    resource_scope VARCHAR(64) NOT NULL,
    description VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Role-Permissions Mapping Table
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INT NOT NULL,
    permission_id INT NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_rp_role FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE,
    CONSTRAINT fk_rp_perm FOREIGN KEY (permission_id) REFERENCES permissions(permission_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Users Table (No plaintext passwords; bcrypt hashes only)
CREATE TABLE IF NOT EXISTS users (
    user_id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(128) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(128) NOT NULL,
    role_id INT NOT NULL,
    department VARCHAR(64) NOT NULL DEFAULT 'SOC',
    clearance_level ENUM('L1_STANDARD', 'L2_OPERATOR', 'L3_ELEVATED', 'L4_CRITICAL') NOT NULL DEFAULT 'L1_STANDARD',
    trust_baseline DOUBLE NOT NULL DEFAULT 80.0,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    last_login_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_users_role FOREIGN KEY (role_id) REFERENCES roles(role_id),
    INDEX idx_users_role (role_id),
    INDEX idx_users_active (is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. User Sessions Table (JWT JTI & Continuous Trust Tracking)
CREATE TABLE IF NOT EXISTS user_sessions (
    session_id CHAR(36) PRIMARY KEY,
    user_id INT NOT NULL,
    token_jti VARCHAR(64) NOT NULL UNIQUE,
    ip_address VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
    user_agent VARCHAR(255) NOT NULL DEFAULT 'unknown',
    network_zone ENUM('CORPORATE_IT', 'OT_CONTROL_NET', 'VPN_REMOTE', 'UNTRUSTED_EXTERNAL') NOT NULL DEFAULT 'CORPORATE_IT',
    device_posture_score DOUBLE NOT NULL DEFAULT 85.0,
    mfa_verified BOOLEAN NOT NULL DEFAULT TRUE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    issued_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    last_verified_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at DATETIME NULL,
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
    INDEX idx_sessions_user_active (user_id, is_active),
    INDEX idx_sessions_jti (token_jti)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Zero-Trust Policies Table
CREATE TABLE IF NOT EXISTS zero_trust_policies (
    policy_id INT AUTO_INCREMENT PRIMARY KEY,
    policy_name VARCHAR(100) NOT NULL UNIQUE,
    resource_name VARCHAR(64) NOT NULL,
    action_name VARCHAR(64) NOT NULL,
    required_permission VARCHAR(100) NOT NULL,
    min_trust_score DOUBLE NOT NULL DEFAULT 60.0,
    allowed_zones VARCHAR(255) NOT NULL DEFAULT 'CORPORATE_IT,OT_CONTROL_NET,VPN_REMOTE',
    require_mfa BOOLEAN NOT NULL DEFAULT TRUE,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    description VARCHAR(255) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_ztp_resource_action (resource_name, action_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Zero-Trust Access Decisions Table
CREATE TABLE IF NOT EXISTS access_decisions (
    decision_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    session_id CHAR(36) NULL,
    policy_id INT NULL,
    resource_name VARCHAR(64) NOT NULL,
    action_name VARCHAR(64) NOT NULL,
    network_zone VARCHAR(32) NOT NULL,
    device_posture_score DOUBLE NOT NULL DEFAULT 0.0,
    behavior_risk_penalty DOUBLE NOT NULL DEFAULT 0.0,
    computed_trust_score DOUBLE NOT NULL DEFAULT 0.0,
    decision ENUM('ALLOW', 'STEP_UP_REQUIRED', 'DENY') NOT NULL,
    reason VARCHAR(255) NOT NULL,
    ip_source VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
    evaluated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ad_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL,
    CONSTRAINT fk_ad_session FOREIGN KEY (session_id) REFERENCES user_sessions(session_id) ON DELETE SET NULL,
    CONSTRAINT fk_ad_policy FOREIGN KEY (policy_id) REFERENCES zero_trust_policies(policy_id) ON DELETE SET NULL,
    INDEX idx_ad_evaluated (evaluated_at),
    INDEX idx_ad_decision (decision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Security Audit Logs Table
CREATE TABLE IF NOT EXISTS resinet_audit_logs (
    log_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    user_id INT NULL,
    username VARCHAR(64) NOT NULL DEFAULT 'system',
    event_type VARCHAR(64) NOT NULL,
    user_action VARCHAR(255) NOT NULL,
    details TEXT,
    status ENUM('SUCCESS', 'DENIED', 'WARNING', 'ERROR') NOT NULL DEFAULT 'SUCCESS',
    ip_source VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL,
    INDEX idx_audit_timestamp (timestamp),
    INDEX idx_audit_event (event_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Intrusion Detection Results & Alerts Table
CREATE TABLE IF NOT EXISTS resinet_detection_alerts (
    alert_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    flow_id VARCHAR(64) NOT NULL,
    domain ENUM('IT', 'OT') NOT NULL DEFAULT 'IT',
    dataset_source VARCHAR(64) NOT NULL DEFAULT 'UNSW-NB15',
    detection_engine VARCHAR(64) NOT NULL,
    detection_category ENUM('KNOWN_ATTACK', 'UNKNOWN_ANOMALY', 'BENIGN') NOT NULL,
    predicted_class VARCHAR(64) NOT NULL,
    confidence_score DOUBLE NOT NULL DEFAULT 0.0,
    anomaly_score DOUBLE NOT NULL DEFAULT 0.0,
    anomaly_threshold DOUBLE NOT NULL DEFAULT 0.0,
    is_potential_zero_day BOOLEAN NOT NULL DEFAULT FALSE,
    threat_severity ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'BENIGN') NOT NULL,
    source_ip VARCHAR(64) NOT NULL DEFAULT 'N/A',
    dest_ip VARCHAR(64) NOT NULL DEFAULT 'N/A',
    dest_port INT NOT NULL DEFAULT 0,
    initiated_by INT NULL,
    CONSTRAINT fk_alerts_user FOREIGN KEY (initiated_by) REFERENCES users(user_id) ON DELETE SET NULL,
    INDEX idx_alerts_timestamp (timestamp),
    INDEX idx_alerts_domain_sev (domain, threat_severity),
    INDEX idx_alerts_category (detection_category)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. Adaptive Monitoring Runs Table
CREATE TABLE IF NOT EXISTS monitoring_runs (
    run_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    run_mode ENUM('SIMULATED_STREAM', 'UPLOADED_BATCH') NOT NULL DEFAULT 'SIMULATED_STREAM',
    domain ENUM('IT', 'OT') NOT NULL,
    dataset_name VARCHAR(64) NOT NULL,
    batch_size INT NOT NULL,
    records_processed INT NOT NULL,
    known_attacks_count INT NOT NULL DEFAULT 0,
    unknown_anomalies_count INT NOT NULL DEFAULT 0,
    mean_anomaly_score DOUBLE NOT NULL DEFAULT 0.0,
    drift_psi DOUBLE NOT NULL DEFAULT 0.0,
    drift_status ENUM('NORMAL', 'MODERATE_SHIFT', 'HIGH_DRIFT_ALERT') NOT NULL DEFAULT 'NORMAL',
    summary_notes TEXT,
    executed_by INT NULL,
    CONSTRAINT fk_mr_user FOREIGN KEY (executed_by) REFERENCES users(user_id) ON DELETE SET NULL,
    INDEX idx_mr_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. Adaptive Model Updates & Anti-Poisoning Governance Table
CREATE TABLE IF NOT EXISTS adaptive_model_updates (
    update_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    model_name VARCHAR(64) NOT NULL,
    dataset_name VARCHAR(64) NOT NULL,
    update_type ENUM('THRESHOLD_RECALIBRATION', 'INCREMENTAL_ADAPTATION', 'ROLLBACK') NOT NULL,
    candidate_samples INT NOT NULL DEFAULT 0,
    accepted_samples INT NOT NULL DEFAULT 0,
    rejected_poison_samples INT NOT NULL DEFAULT 0,
    threshold_before DOUBLE NOT NULL DEFAULT 0.0,
    threshold_after DOUBLE NOT NULL DEFAULT 0.0,
    val_metric_before DOUBLE NOT NULL DEFAULT 0.0,
    val_metric_after DOUBLE NOT NULL DEFAULT 0.0,
    fpr_before DOUBLE NOT NULL DEFAULT 0.0,
    fpr_after DOUBLE NOT NULL DEFAULT 0.0,
    safeguard_status ENUM('APPROVED', 'REJECTED_POISONING', 'REJECTED_REGRESSION', 'ROLLED_BACK') NOT NULL,
    rationale VARCHAR(500) NOT NULL,
    initiated_by INT NULL,
    CONSTRAINT fk_amu_user FOREIGN KEY (initiated_by) REFERENCES users(user_id) ON DELETE SET NULL,
    INDEX idx_amu_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 12. Model Evaluation Benchmarks Table
CREATE TABLE IF NOT EXISTS resinet_model_benchmarks (
    benchmark_id INT AUTO_INCREMENT PRIMARY KEY,
    recorded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    dataset_name VARCHAR(64) NOT NULL,
    dataset_partition VARCHAR(64) NOT NULL,
    model_name VARCHAR(64) NOT NULL,
    model_family ENUM('DEEP_LEARNING', 'TREE_ENSEMBLE', 'LINEAR', 'UNSUPERVISED_ANOMALY') NOT NULL,
    is_pretrained_reuse BOOLEAN NOT NULL DEFAULT FALSE,
    accuracy DOUBLE NULL,
    precision_score DOUBLE NULL,
    recall_score DOUBLE NULL,
    macro_f1 DOUBLE NULL,
    weighted_f1 DOUBLE NULL,
    roc_auc DOUBLE NULL,
    pr_auc DOUBLE NULL,
    fpr DOUBLE NULL,
    fnr DOUBLE NULL,
    execution_time_seconds DOUBLE NOT NULL DEFAULT 0.0,
    notes VARCHAR(500) NULL,
    sha256_provenance VARCHAR(64) NOT NULL,
    INDEX idx_bench_dataset (dataset_name, model_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
