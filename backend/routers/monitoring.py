import json
from typing import Any, Dict, List
from fastapi import APIRouter, Depends

from backend.db.connection import db
from backend.schemas.monitoring import (
    AdaptiveUpdateRecord,
    AdaptiveUpdateRequest,
    MonitoringRunResponse,
    RollbackRequest,
    SimulateStreamRequest,
)
from backend.services.detection_service import get_effective_threshold
from backend.services.iam_service import require_permission
from backend.services.ml_registry import ml_registry
from backend.services.monitoring_service import (
    evaluate_and_apply_adaptive_update,
    rollback_adaptive_threshold,
    run_simulated_monitoring_stream,
)

router = APIRouter(prefix="/api/monitoring", tags=["Adaptive Monitoring"])


@router.post("/simulate-stream", response_model=MonitoringRunResponse)
def simulate_stream(
    payload: SimulateStreamRequest,
    auth_ctx: Dict[str, Any] = Depends(require_permission("monitoring:simulate")),
):
    return run_simulated_monitoring_stream(
        domain=payload.domain,
        dataset=payload.dataset,
        batch_size=payload.batch_size,
        batch_index=payload.batch_index,
        inject_synthetic_drift_test=payload.inject_synthetic_drift_test,
        user_id=auth_ctx["user"]["user_id"],
        username=auth_ctx["user"]["username"],
        ip_source=auth_ctx["ip_address"],
    )


def _unpack_run_row(row: Dict[str, Any]) -> Dict[str, Any]:
    raw_notes = row.get("summary_notes") or ""
    clean_note = raw_notes
    feat_top: List[Dict[str, Any]] = []
    timeline_pts: List[Dict[str, Any]] = []
    if isinstance(raw_notes, str) and raw_notes.lstrip().startswith("{"):
        try:
            parsed = json.loads(raw_notes)
            if isinstance(parsed, dict):
                clean_note = str(parsed.get("note") or "")
                feat_top = list(parsed.get("feature_drift_top") or [])
                timeline_pts = list(parsed.get("timeline_points") or [])
        except Exception:
            pass
    return {
        **row,
        "summary_notes": clean_note,
        "feature_drift_top": feat_top,
        "timeline_points": timeline_pts,
    }


@router.get("/history")
def get_monitoring_history(limit: int = 30, auth_ctx: Dict[str, Any] = Depends(require_permission("monitoring:view"))):
    raw_runs = db.fetch_all(
        "SELECT * FROM monitoring_runs ORDER BY run_id DESC LIMIT %s",
        (max(1, min(100, limit)),),
    )
    unpacked_runs = [_unpack_run_row(r) for r in raw_runs]
    runs_summary = [
        {k: v for k, v in r.items() if k not in ("feature_drift_top", "timeline_points")}
        for r in unpacked_runs
    ]
    latest_detail = unpacked_runs[0] if unpacked_runs else None

    updates = db.fetch_all(
        "SELECT * FROM adaptive_model_updates ORDER BY update_id DESC LIMIT %s",
        (max(1, min(100, limit)),),
    )
    run_totals = db.fetch_one("SELECT COUNT(*) AS cnt FROM monitoring_runs") or {}
    upd_totals = db.fetch_one(
        """
        SELECT
            COUNT(*) AS total_updates,
            SUM(CASE WHEN safeguard_status = 'APPROVED' THEN 1 ELSE 0 END) AS approved_updates,
            SUM(CASE WHEN safeguard_status IN ('REJECTED_POISONING', 'REJECTED_REGRESSION') THEN 1 ELSE 0 END) AS blocked_updates
        FROM adaptive_model_updates
        """
    ) or {}

    unsw_ae = ml_registry.get_unsw_autoencoder()
    modbus_models = ml_registry.get_ton_iot_models("modbus")

    unsw_base = float(unsw_ae[2]["calibrated_thresholds"]["tau_95"]) if unsw_ae else 0.0
    modbus_base = (
        float(modbus_models["autoencoder_bundle"][2]["calibrated_thresholds"]["tau_95"])
        if modbus_models.get("autoencoder_bundle")
        else 0.0
    )

    return {
        "monitoring_runs": runs_summary,
        "latest_run_detail": latest_detail,
        "adaptive_updates": updates,
        "total_runs_count": int(run_totals.get("cnt") or 0),
        "total_updates_count": int(upd_totals.get("total_updates") or 0),
        "approved_updates_count": int(upd_totals.get("approved_updates") or 0),
        "blocked_updates_count": int(upd_totals.get("blocked_updates") or 0),
        "active_thresholds": {
            "unsw_nb15_tau95": {
                "baseline": round(unsw_base, 6),
                "effective": round(get_effective_threshold("unsw_ae:tau_95", unsw_base), 6),
            },
            "ton_iot_modbus_tau95": {
                "baseline": round(modbus_base, 6),
                "effective": round(get_effective_threshold("ton_iot_modbus_ae:tau_95", modbus_base), 6),
            },
        },
        "demarcation_notice": (
            "Monitoring streams replay frozen, hash-verified IT/OT benchmark partitions and user-uploaded CSV batches. "
            "It does not perform raw NIC packet capture or automated ICS firewall actuation."
        ),
    }


@router.post("/adaptive-update", response_model=AdaptiveUpdateRecord)
def trigger_adaptive_update(
    payload: AdaptiveUpdateRequest,
    auth_ctx: Dict[str, Any] = Depends(require_permission("monitoring:update_model")),
):
    return evaluate_and_apply_adaptive_update(
        dataset=payload.dataset,
        candidate_batch_size=payload.candidate_batch_size,
        target_quantile=payload.target_quantile,
        simulate_poisoning_attack=payload.simulate_poisoning_attack,
        user_id=auth_ctx["user"]["user_id"],
        username=auth_ctx["user"]["username"],
        ip_source=auth_ctx["ip_address"],
    )


@router.post("/rollback", response_model=AdaptiveUpdateRecord)
def trigger_rollback(
    payload: RollbackRequest,
    auth_ctx: Dict[str, Any] = Depends(require_permission("monitoring:update_model")),
):
    return rollback_adaptive_threshold(
        dataset=payload.dataset,
        reason=payload.reason,
        user_id=auth_ctx["user"]["user_id"],
        username=auth_ctx["user"]["username"],
        ip_source=auth_ctx["ip_address"],
    )
