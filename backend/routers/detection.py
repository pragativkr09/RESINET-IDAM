import io
from typing import Any, Dict, List
import pandas as pd
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile

from backend.db.connection import db
from backend.schemas.detection import AlertRecord, DetectionBatchResponse, SampleAnalysisRequest
from backend.services.detection_service import (
    analyze_cicids_sample,
    analyze_ot_ics_sample,
    analyze_ton_iot_sample,
    analyze_unsw_sample,
    analyze_uploaded_csv,
)
from backend.services.iam_service import require_permission
from backend.services.ml_registry import ml_registry

router = APIRouter(prefix="/api/detection", tags=["IT-OT Intrusion Detection"])


@router.post("/analyze", response_model=DetectionBatchResponse)
def run_detection_analysis(
    payload: SampleAnalysisRequest,
    auth_ctx: Dict[str, Any] = Depends(require_permission("ids:analyze")),
):
    uid = auth_ctx["user"]["user_id"]
    uname = auth_ctx["user"]["username"]
    ip = auth_ctx["ip_address"]

    if payload.dataset == "unsw_nb15":
        return analyze_unsw_sample(payload.sample_size, payload.anomaly_threshold_percentile, payload.partition, uid, uname, ip)
    elif payload.dataset == "cicids2017_sample":
        return analyze_cicids_sample(None, payload.sample_size, payload.anomaly_threshold_percentile, uid, uname, ip)
    elif payload.dataset == "ot_ics":
        return analyze_ot_ics_sample(payload.sample_size, uid, uname, ip)
    elif payload.dataset.startswith("ton_iot_"):
        device = payload.dataset.replace("ton_iot_", "")
        return analyze_ton_iot_sample(device, payload.sample_size, payload.anomaly_threshold_percentile, uid, uname, ip)
    raise HTTPException(status_code=400, detail="Unsupported dataset identifier.")


@router.post("/upload-csv", response_model=DetectionBatchResponse)
async def upload_and_analyze_csv(
    file: UploadFile = File(...),
    dataset_type: str = Form("auto"),
    threshold_percentile: str = Form("tau_95"),
    auth_ctx: Dict[str, Any] = Depends(require_permission("ids:analyze")),
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a valid .csv file.")
    if threshold_percentile not in ("tau_90", "tau_95", "tau_99"):
        raise HTTPException(status_code=400, detail="Invalid threshold percentile; choose tau_90, tau_95, or tau_99.")
    content = await file.read()
    if not content or not content.strip():
        raise HTTPException(status_code=400, detail="The uploaded CSV file is empty.")
    if len(content) > 15 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="CSV exceeds 15 MB upload limit.")
    try:
        df = pd.read_csv(io.BytesIO(content))
    except pd.errors.EmptyDataError:
        raise HTTPException(status_code=400, detail="The uploaded CSV file contains no readable rows or columns.")
    except (pd.errors.ParserError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid CSV file format: {exc}")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Unable to read CSV file: {exc}")

    return analyze_uploaded_csv(
        df_upload=df,
        dataset_type=dataset_type,
        threshold_key=threshold_percentile,
        user_id=auth_ctx["user"]["user_id"],
        username=auth_ctx["user"]["username"],
        ip_source=auth_ctx["ip_address"],
        filename=file.filename,
        file_size_bytes=len(content),
    )


@router.get("/alerts", response_model=List[AlertRecord])
def get_detection_alerts(
    limit: int = 80,
    domain: str = "ALL",
    auth_ctx: Dict[str, Any] = Depends(require_permission("ids:view")),
):
    safe_limit = max(1, min(300, limit))
    if domain in ("IT", "OT"):
        return db.fetch_all(
            "SELECT * FROM resinet_detection_alerts WHERE domain = %s ORDER BY alert_id DESC LIMIT %s",
            (domain, safe_limit),
        )
    return db.fetch_all(
        "SELECT * FROM resinet_detection_alerts ORDER BY alert_id DESC LIMIT %s",
        (safe_limit,),
    )


@router.get("/stats")
def get_detection_stats(auth_ctx: Dict[str, Any] = Depends(require_permission("ids:view"))):
    totals = db.fetch_one(
        """
        SELECT
            COUNT(*) AS total_alerts,
            SUM(CASE WHEN domain = 'IT' THEN 1 ELSE 0 END) AS it_alerts,
            SUM(CASE WHEN domain = 'OT' THEN 1 ELSE 0 END) AS ot_alerts,
            SUM(CASE WHEN detection_category = 'KNOWN_ATTACK' THEN 1 ELSE 0 END) AS known_attacks,
            SUM(CASE WHEN detection_category = 'UNKNOWN_ANOMALY' THEN 1 ELSE 0 END) AS unknown_anomalies,
            SUM(CASE WHEN is_potential_zero_day = TRUE THEN 1 ELSE 0 END) AS zero_day_candidates,
            SUM(CASE WHEN threat_severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count
        FROM resinet_detection_alerts
        """
    )
    return {
        "alert_summary": {k: int(v or 0) for k, v in (totals or {}).items()},
        "model_status": ml_registry.status_summary(),
    }


@router.get("/benchmarks")
def get_model_benchmarks(auth_ctx: Dict[str, Any] = Depends(require_permission("ids:view"))):
    db_rows = db.fetch_all("SELECT * FROM resinet_model_benchmarks ORDER BY benchmark_id ASC")
    json_benchmarks = ml_registry.get_all_benchmarks()
    return {
        "database_records": db_rows,
        "detailed_reports": json_benchmarks,
    }
