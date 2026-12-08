from fastapi import APIRouter

from backend.core.config import settings
from backend.db.connection import db
from backend.schemas.system import AboutResponse, HealthResponse
from backend.services.ml_registry import ml_registry

router = APIRouter(prefix="/api/system", tags=["System & About"])


@router.get("/health", response_model=HealthResponse)
def health_check():
    db_health = db.check_health()
    return {
        "status": "healthy" if db_health.get("connected") else "degraded_db",
        "app_name": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "database": db_health,
        "loaded_models": ml_registry.status_summary(),
        "datasets_available": ml_registry.datasets_summary(),
    }


@router.get("/about", response_model=AboutResponse)
def about_project():
    return {
        "project_title": "ResiNet-IDAM: An Adaptive Deep Learning and Zero-Trust Framework for Detecting Zero-Day Intrusions in IT-OT Hybrid Critical Infrastructures",
        "acronym_meaning": {
            "ResiNet": "Resilient Network",
            "IDAM": "Intrusion Detection and Adaptive Monitoring",
        },
        "overview": (
            "ResiNet-IDAM is a research-oriented cybersecurity framework designed to safeguard converged "
            "Information Technology (IT) and Operational Technology (OT) critical infrastructures. It integrates "
            "dual-track deep learning and machine learning detection, safeguarded behavioral drift monitoring, "
            "Zero-Trust continuous access verification, and cryptographically backed Identity and Access Management (IAM)."
        ),
        "problem_statement": (
            "Modern critical infrastructures bridge enterprise IT networks with industrial OT/SCADA control systems. "
            "Legacy signature-based intrusion detection fails against zero-day exploits and behavioral shifts, while "
            "implicit network trust allows compromised identities to pivot laterally between IT and OT zones."
        ),
        "objectives": [
            "To protect IT-OT hybrid infrastructure by detecting known attacks and previously unseen behavioral anomalies across domain-isolated IT and OT telemetry pipelines.",
            "To perform adaptive monitoring using Population Stability Index (PSI) drift tracking and validation-gated threshold updates with anti-poisoning safeguards.",
            "To implement Zero-Trust security ('Never Trust, Always Verify') through continuous trust scoring, micro-segmented zone enforcement, MFA checks, and default-deny access decisions.",
            "To provide secure Identity and Access Management using bcrypt password hashing, session-bound JWT authentication, RBAC, lockout protection, and persistent MySQL audit trails.",
        ],
        "proposed_system": (
            "A decoupled full-stack cybersecurity platform combining a Next.js TypeScript control plane, a modular "
            "Python FastAPI analytical engine, PyTorch Deep Learning + Scikit-Learn detection pipelines, and a "
            "relational MySQL persistence store."
        ),
        "architecture_layers": [
            {
                "layer": "Presentation Layer (Next.js + React + TypeScript + Tailwind CSS)",
                "responsibility": "Five-section SOC dashboard covering IT-OT Protection, Adaptive Monitoring, Zero-Trust Security, IAM, and Project Architecture.",
            },
            {
                "layer": "API & Security Control Plane (Python FastAPI)",
                "responsibility": "JWT session verification, RBAC permission guards, Zero-Trust Policy Decision Point (PDP), and REST endpoints with Pydantic validation.",
            },
            {
                "layer": "Adaptive ML & Deep Learning Engine (PyTorch + Scikit-Learn)",
                "responsibility": "Dual-track known-attack classification (ResNetTabular, RandomForest, HistGradientBoosting) and unseen-pattern anomaly detection (Normal-Only Autoencoders, IsolationForest).",
            },
            {
                "layer": "Persistence & Audit Layer (MySQL resinet_db)",
                "responsibility": "Stores users, roles, permissions, sessions, Zero-Trust policies/decisions, detection alerts, monitoring runs, adaptive model updates, and benchmarks.",
            },
        ],
        "technology_stack": {
            "Frontend": ["Next.js (App Router)", "React", "TypeScript", "Tailwind CSS"],
            "Backend": ["Python 3.13", "FastAPI", "Uvicorn", "Pydantic v2", "PyJWT & bcrypt"],
            "Machine Learning & Deep Learning": ["PyTorch (ResNetTabularClassifier, TabularAutoencoder)", "Scikit-Learn (RandomForest, HistGradientBoosting, IsolationForest)", "PyArrow / Pandas / NumPy"],
            "Database": ["MySQL (mysql-connector-python with dedicated least-privilege app user)"],
        },
        "methodology": [
            {
                "step": "1. Leak-Free Domain-Isolated Preprocessing",
                "detail": "IT (UNSW-NB15, CIC-IDS2017) and OT (CERTH/ITI OT-ICS, ToN_IoT) datasets are never merged. Scalers and log1p transforms fit strictly on training partitions; UNSW D8 is decontaminated of 8,541 D5 overlaps; OT-ICS uses GroupKFold by global_session_id.",
            },
            {
                "step": "2. Dual-Track Known & Zero-Day Evaluation",
                "detail": "Supervised models (ResNetTabular, RF, HGB) classify known attacks, while Autoencoders trained exclusively on Normal flows (holding out 100% of attacks) and Monday-baseline IsolationForest detect potential unknown anomalies.",
            },
            {
                "step": "3. Safeguarded Adaptive Monitoring",
                "detail": "Simulated stream replays and uploaded CSV batches compute PSI drift. Threshold updates reject candidate batches with >25% outlier contamination and roll back if holdout FPR/recall regresses.",
            },
            {
                "step": "4. Continuous Zero-Trust & IAM Enforcement",
                "detail": "Every authenticated action is evaluated against RBAC permissions, network micro-segmentation zones, MFA state, device posture, and recent anomaly penalties before logging the decision in MySQL.",
            },
        ],
        "roles_of_pillars": {
            "Deep Learning": "ResNetTabularClassifier captures non-linear feature interactions in UNSW-NB15 flow data, while symmetric TabularAutoencoders model normal IT and OT sensor manifolds to flag out-of-distribution zero-day candidates via reconstruction MSE.",
            "Adaptive Monitoring": "Detects distribution shift (PSI) across sequential batches and enables controlled recalibration of anomaly thresholds with explicit anti-poisoning and validation gates.",
            "Zero Trust": "Eliminates implicit trust by scoring user baseline, device posture, network zone, MFA, and anomaly risk on every access request, defaulting to DENY when no policy matches.",
            "Identity & Access Management": "Enforces bcrypt hashing, account lockout, active session tracking (JTI revocation), fine-grained RBAC roles/permissions, and immutable audit logging.",
        },
        "dataset_scope_and_limitations": [
            "Full UNSW-NB15 (D5 train 175,341 rows; Original D8 82,332; Decontaminated D8 73,791), full CERTH/ITI OT-ICS (4,159 rows), and full ToN_IoT 7-device telemetry (1,694,092 active rows) are evaluated locally.",
            "CIC-IDS2017 full 2.5M-row Parquets are excluded from the repository (.gitignore); the platform reuses verified Phase B pretrained models, benchmark reports, and the 60-flow sample corpus without fabricating missing data.",
            "ToN_IoT contains no row-level ground-truth attack labels and is restricted strictly to unsupervised anomaly profiling.",
            "OT-ICS exhibits a D1-D3 (attack) vs D4 (benign) source confound; high scores reflect protocol/trace separation rather than generalized zero-day OT detection.",
            "Unknown anomalies flagged by Autoencoders or IsolationForest represent potential zero-day candidates for SOC triage, not confirmed zero-day exploits.",
        ],
    }
