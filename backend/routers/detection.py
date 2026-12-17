import io
from typing import Any, Dict, List
import pandas as pd
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool

from backend.db.connection import db
from backend.schemas.detection import AlertRecord, DetectionBatchResponse, SampleAnalysisRequest
from backend.services.detection_service import (
    analyze_cicids_sample,
    analyze_ot_ics_sample,
    analyze_ton_iot_sample,
    analyze_unsw_sample,
    analyze_uploaded_csv,
    get_detection_report_by_id,
    get_latest_detection_state,
    record_failed_upload_history,
    save_latest_detection_state,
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
        res = analyze_unsw_sample(payload.sample_size, payload.anomaly_threshold_percentile, payload.partition, uid, uname, ip)
        save_latest_detection_state("it_benchmark", res)
        return res
    elif payload.dataset == "cicids2017_sample":
        res = analyze_cicids_sample(None, payload.sample_size, payload.anomaly_threshold_percentile, uid, uname, ip)
        save_latest_detection_state("it_benchmark", res)
        return res
    elif payload.dataset == "ot_ics":
        res = analyze_ot_ics_sample(payload.sample_size, uid, uname, ip)
        save_latest_detection_state("ot_benchmark", res)
        return res
    elif payload.dataset.startswith("ton_iot_"):
        device = payload.dataset.replace("ton_iot_", "")
        res = analyze_ton_iot_sample(device, payload.sample_size, payload.anomaly_threshold_percentile, uid, uname, ip)
        save_latest_detection_state("ot_benchmark", res)
        return res
    raise HTTPException(status_code=400, detail="Unsupported dataset identifier.")


@router.post("/upload-csv", response_model=DetectionBatchResponse)
async def upload_and_analyze_csv(
    file: UploadFile = File(...),
    dataset_type: str = Form("auto"),
    threshold_percentile: str = Form("tau_95"),
    auth_ctx: Dict[str, Any] = Depends(require_permission("ids:analyze")),
):
    fname = file.filename or "uploaded.csv"
    if not file.filename or not file.filename.lower().endswith(".csv"):
        record_failed_upload_history(fname, "Please upload a valid .csv file.")
        raise HTTPException(status_code=400, detail="Please upload a valid .csv file.")
    if threshold_percentile not in ("tau_90", "tau_95", "tau_99"):
        raise HTTPException(status_code=400, detail="Invalid threshold percentile; choose tau_90, tau_95, or tau_99.")
    content = await file.read()
    if not content or not content.strip():
        record_failed_upload_history(fname, "The uploaded CSV file is empty.")
        raise HTTPException(status_code=400, detail="The uploaded CSV file is empty.")
    if len(content) > 50 * 1024 * 1024:
        record_failed_upload_history(fname, "CSV exceeds 50 MB upload limit.")
        raise HTTPException(status_code=413, detail="CSV exceeds 50 MB upload limit.")
    try:
        df = await run_in_threadpool(pd.read_csv, io.BytesIO(content))
    except pd.errors.EmptyDataError:
        await run_in_threadpool(record_failed_upload_history, fname, "The uploaded CSV file contains no readable rows or columns.")
        raise HTTPException(status_code=400, detail="The uploaded CSV file contains no readable rows or columns.")
    except (pd.errors.ParserError, UnicodeDecodeError) as exc:
        await run_in_threadpool(record_failed_upload_history, fname, f"Invalid CSV file format: {exc}")
        raise HTTPException(status_code=400, detail=f"Invalid CSV file format: {exc}")
    except Exception as exc:
        await run_in_threadpool(record_failed_upload_history, fname, f"Unable to read CSV file: {exc}")
        raise HTTPException(status_code=400, detail=f"Unable to read CSV file: {exc}")

    try:
        res = await run_in_threadpool(
            analyze_uploaded_csv,
            df_upload=df,
            dataset_type=dataset_type,
            threshold_key=threshold_percentile,
            user_id=auth_ctx["user"]["user_id"],
            username=auth_ctx["user"]["username"],
            ip_source=auth_ctx["ip_address"],
            filename=fname,
            file_size_bytes=len(content),
        )
    except HTTPException as exc:
        await run_in_threadpool(record_failed_upload_history, fname, str(exc.detail))
        raise
    await run_in_threadpool(save_latest_detection_state, "upload", res)
    return res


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
    # For ALL: guarantee balanced visibility across both IT and OT domains
    half = max(1, safe_limit // 2)
    it_rows = db.fetch_all(
        "SELECT * FROM resinet_detection_alerts WHERE domain = 'IT' ORDER BY alert_id DESC LIMIT %s",
        (safe_limit,),
    )
    ot_rows = db.fetch_all(
        "SELECT * FROM resinet_detection_alerts WHERE domain = 'OT' ORDER BY alert_id DESC LIMIT %s",
        (safe_limit,),
    )
    if len(it_rows) >= half and len(ot_rows) >= (safe_limit - half):
        selected = it_rows[:half] + ot_rows[: safe_limit - half]
    elif len(ot_rows) < (safe_limit - half):
        selected = ot_rows + it_rows[: safe_limit - len(ot_rows)]
    else:
        selected = it_rows + ot_rows[: safe_limit - len(it_rows)]
    return sorted(selected, key=lambda r: int(r["alert_id"]), reverse=True)


@router.get("/stats")
def get_detection_stats(auth_ctx: Dict[str, Any] = Depends(require_permission("ids:view"))):
    totals = db.fetch_one(
        """
        SELECT
            COUNT(*) AS total_alerts,
            SUM(CASE WHEN domain = 'IT' THEN 1 ELSE 0 END) AS it_alerts,
            SUM(CASE WHEN domain = 'OT' THEN 1 ELSE 0 END) AS ot_alerts,
            SUM(CASE WHEN domain = 'IT' AND threat_severity = 'CRITICAL' THEN 1 ELSE 0 END) AS it_critical_count,
            SUM(CASE WHEN domain = 'OT' AND threat_severity = 'CRITICAL' THEN 1 ELSE 0 END) AS ot_critical_count,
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


@router.get("/latest")
def get_latest_results(
    compact: bool = False,
    auth_ctx: Dict[str, Any] = Depends(require_permission("ids:view")),
):
    return get_latest_detection_state(compact=compact)


@router.get("/reports/{report_id}", response_model=DetectionBatchResponse)
def get_detection_report(report_id: str, auth_ctx: Dict[str, Any] = Depends(require_permission("ids:view"))):
    report = get_detection_report_by_id(report_id)
    if not report:
        raise HTTPException(
            status_code=404,
            detail="Analysis report is not available or no longer stored on the server.",
        )
    return report


@router.get("/benchmarks")
def get_model_benchmarks(auth_ctx: Dict[str, Any] = Depends(require_permission("ids:view"))):
    db_rows = db.fetch_all("SELECT * FROM resinet_model_benchmarks ORDER BY benchmark_id ASC")
    json_benchmarks = ml_registry.get_all_benchmarks()
    return {
        "database_records": db_rows,
        "detailed_reports": json_benchmarks,
    }
