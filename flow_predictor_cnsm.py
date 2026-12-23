#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
FlowPredictor (CNSM) — Flow Prediction + Anomaly Detection + Autonomous Mitigation
======================================================================================

Architecture (consistent with testbed CNSM):
  - Collection:    Ryu ofctl_rest (OF 1.0)  -> /stats/switches, /stats/port/{dpid}, /stats/flow/{dpid}
  - Prediction:    Holt calibrated offline (level + trend) via time series
  - Anomaly:       Robust z-score using offline-calibrated residuals + flow burst heuristic
  - Mitigation:     FlowBlocker  -> POST /flowblocker/service  {"src_ip": ..., "dst_ip": ...}
  - State:          ETCD (optional) -> flowpredictor/state/<cid>  (multi-domain visibility)
  - Feedback:       POST /predictor/feedback adjusts sensitivity (adaptive threshold)

Topology-agnostic: DPIDs are discovered dynamically via /stats/switches;
port-by-port and flow-by-flow series (nw_src -> nw_dst) are created on demand.

ENV (same pattern as other services):
  RYU_BASE_URL          http://192.168.10.10:8080
  FLOWBLOCKER_URL       http://192.168.10.30:7070   (base, no path)
  PORT                  6060
  CONTROLLER_ID         192.168.10.10
  ETCD_ENDPOINTS        192.168.253.11:2379,...     (optional)
  POLL_INTERVAL_S       2.0
  HISTORY_WINDOW        120        # samples retained per series
  Z_THRESHOLD           4.0        # initial sensitivity (adaptive via feedback)
  MIN_RATE_BPS          50000      # ignores series below this (noise)
  FLOW_IDLE_RESET_SAMPLES 2        # consecutive zeros before restarting a flow
  AUTO_MITIGATE         true|false
  DRY_RUN               true|false (logs mitigation without executing)
  MITIGATION_COOLDOWN_S 60
  ANOMALY_EVENT_COOLDOWN_S 60      # groups repeated alerts from same series/type
  WHITELIST_IPS         10.0.0.254,...  (never block)
  WARMUP_SAMPLES        15         # adaptive fallback when no offline model exists
  OFFLINE_MODEL_PATH               # artifact JSON created by train_offline_model.py
  OFFLINE_MODEL_REQUIRED false      # startup failure if artifact cannot be loaded
  ONLINE_MODEL_ADAPTATION false     # allows adapting offline calibration per series

  # Multi-domain consensus (opt-in; requires shared ETCD):
  COLLABORATION_ENABLED  false
  COLLAB_EXPECTED_DOMAINS 2
  COLLAB_MIN_DOMAINS     2
  COLLAB_WINDOW_S        4
  COLLAB_EVIDENCE_TTL_S  12
  COLLAB_CLAIM_TTL_S     60

  # Per-domain deliberative agent:
  AGENTIC_ENABLED        false
  AGENTIC_SHADOW         true
  AGENTIC_MODE           shadow|authority-dry-run|authority-live
  AGENTIC_LIVE_ACTUATION true|false (additional opt-in for authority-live)
  AGENT_REQUIRED_VOTES   2
  AGENT_PROPOSAL_TTL_S   12
  AGENT_NEGOTIATION_WINDOW_S 4
  AGENT_CLAIM_TTL_S      60

  # Offline history persistence (dataset for LSTM/GRU, RMSE/MAE, charts):
  EXPORT_ENABLED        true|false (default true)
  EXPORT_DIR            prediction_history
  EXPORT_PREFIXES       flow:      # csv; use "flow:,port:" to include ports
  EXPORT_FLUSH_EVERY    10         # flush every N lines per series

  # QoS dataset for SLA risk prediction (observation only):
  QOS_TELEMETRY_ENABLED false
  QOS_PORT_CAPACITIES_JSON '{}'    # directional capacity: {"dpid:port": bps}
  QOS_DATASET_DIR       qos_history
  QOS_DATASET_FLUSH_EVERY 10
  QOS_MAX_GAP_FACTOR    2.5        # gap > polling * factor is marked invalid
"""

import os
import json
import math
import time
import uuid
import hashlib
import atexit
import logging
import threading
from collections import deque
from typing import Any, Dict, List, Optional, Tuple

import requests
from flask import Flask, jsonify, request

from comas.detection import ResidualAnomalyDetector
from comas.forecasting import HoltPredictor
from comas.telemetry import PredictionHistoryExporter
from agent_protocol import agent_flow_hash
from agent_authority import (
    claim_agentic_mitigation,
    evaluate_agentic_authority,
)
from collaborative_decision import (
    canonical_flow_key,
    clip01,
    load_collaboration_weights,
    score_collaborative_evidence,
)
from domain_agent import DomainAgent, domain_role
from offline_model import (
    OfflineModel,
    inverse_transform_value,
    load_offline_model,
    transform_value,
)
from qos_telemetry import (
    PortCapacityRegistry,
    QosDatasetExporter,
    QosTelemetryManager,
)

# ---------------- Configuration via ENV ----------------
RYU_BASE_URL      = os.environ.get("RYU_BASE_URL", "http://127.0.0.1:8080").rstrip("/")
FLOWBLOCKER_URL   = os.environ.get("FLOWBLOCKER_URL", "http://127.0.0.1:7070").rstrip("/")
PORT              = int(os.environ.get("PORT", "6060"))
CONTROLLER_ID     = os.environ.get("CONTROLLER_ID", "unset_cid")
ETCD_ENDPOINTS    = os.environ.get("ETCD_ENDPOINTS", "").strip()
POLL_INTERVAL_S   = float(os.environ.get("POLL_INTERVAL_S", "2.0"))
HISTORY_WINDOW    = int(os.environ.get("HISTORY_WINDOW", "120"))
Z_THRESHOLD       = float(os.environ.get("Z_THRESHOLD", "4.0"))
MIN_RATE_BPS      = float(os.environ.get("MIN_RATE_BPS", "50000"))
FLOW_IDLE_RESET_SAMPLES = int(os.environ.get("FLOW_IDLE_RESET_SAMPLES", "2"))
AUTO_MITIGATE     = os.environ.get("AUTO_MITIGATE", "true").lower() == "true"
DRY_RUN           = os.environ.get("DRY_RUN", "false").lower() == "true"
COOLDOWN_S        = float(os.environ.get("MITIGATION_COOLDOWN_S", "60"))
EVENT_COOLDOWN_S  = float(os.environ.get("ANOMALY_EVENT_COOLDOWN_S", "60"))
WHITELIST_IPS     = {ip.strip() for ip in os.environ.get("WHITELIST_IPS", "").split(",") if ip.strip()}
WARMUP_SAMPLES    = int(os.environ.get("WARMUP_SAMPLES", "15"))
FLOW_SURGE_WARMUP = int(os.environ.get("FLOW_SURGE_WARMUP_SAMPLES", str(WARMUP_SAMPLES)))
REQUEST_TIMEOUT_S = float(os.environ.get("REQUEST_TIMEOUT_S", "5.0"))
OFFLINE_MODEL_PATH = os.environ.get("OFFLINE_MODEL_PATH", "").strip()
OFFLINE_MODEL_REQUIRED = os.environ.get("OFFLINE_MODEL_REQUIRED", "false").lower() == "true"
ONLINE_MODEL_ADAPTATION = os.environ.get("ONLINE_MODEL_ADAPTATION", "false").lower() == "true"

# --- Multi-domain collaborative fusion (disabled by default) ---
COLLABORATION_ENABLED = os.environ.get("COLLABORATION_ENABLED", "false").lower() == "true"
COLLAB_WINDOW_S = float(os.environ.get("COLLAB_WINDOW_S", "4.0"))
COLLAB_EVIDENCE_TTL_S = float(os.environ.get("COLLAB_EVIDENCE_TTL_S", "12.0"))
COLLAB_CLAIM_TTL_S = float(os.environ.get("COLLAB_CLAIM_TTL_S", "60.0"))
COLLAB_EVALUATION_INTERVAL_S = float(
    os.environ.get("COLLAB_EVALUATION_INTERVAL_S", "0.5")
)
COLLAB_EXPECTED_DOMAINS = int(os.environ.get("COLLAB_EXPECTED_DOMAINS", "2"))
COLLAB_MIN_DOMAINS = int(os.environ.get("COLLAB_MIN_DOMAINS", "2"))
COLLAB_PERSISTENCE_WINDOWS = int(os.environ.get("COLLAB_PERSISTENCE_WINDOWS", "3"))
COLLAB_SUSPECT_THRESHOLD = float(os.environ.get("COLLAB_SUSPECT_THRESHOLD", "0.40"))
COLLAB_ALERT_THRESHOLD = float(os.environ.get("COLLAB_ALERT_THRESHOLD", "0.60"))
COLLAB_DECISION_THRESHOLD = float(os.environ.get("COLLAB_DECISION_THRESHOLD", "0.80"))
COLLAB_RATE_RATIO_MAX = float(os.environ.get("COLLAB_RATE_RATIO_MAX", "10.0"))

COLLAB_WEIGHTS = load_collaboration_weights(os.environ.get("COLLAB_WEIGHTS_JSON", ""))

# --- Per-domain deliberative agent ---
AGENTIC_ENABLED = os.environ.get("AGENTIC_ENABLED", "false").lower() == "true"
_AGENTIC_SHADOW_ENV = os.environ.get("AGENTIC_SHADOW", "true").lower() == "true"
AGENTIC_MODE = os.environ.get(
    "AGENTIC_MODE", "shadow" if _AGENTIC_SHADOW_ENV else "unsupported"
).strip().lower()
AGENTIC_SHADOW = AGENTIC_MODE == "shadow"
AGENT_REQUIRED_VOTES = int(os.environ.get("AGENT_REQUIRED_VOTES", "2"))
AGENT_PROPOSAL_TTL_S = float(os.environ.get("AGENT_PROPOSAL_TTL_S", "12.0"))
AGENT_NEGOTIATION_WINDOW_S = float(
    os.environ.get("AGENT_NEGOTIATION_WINDOW_S", "4.0")
)
AGENT_PROPOSAL_THRESHOLD = float(
    os.environ.get("AGENT_PROPOSAL_THRESHOLD", "0.65")
)
AGENT_TOPOLOGY_CACHE_S = float(os.environ.get("AGENT_TOPOLOGY_CACHE_S", "5.0"))
AGENT_CLAIM_TTL_S = float(os.environ.get("AGENT_CLAIM_TTL_S", "60.0"))
AGENTIC_LIVE_ACTUATION = (
    os.environ.get("AGENTIC_LIVE_ACTUATION", "false").lower() == "true"
)

if not math.isfinite(EVENT_COOLDOWN_S) or EVENT_COOLDOWN_S < 0.0:
    raise ValueError("ANOMALY_EVENT_COOLDOWN_S must be non-negative and finite")
if FLOW_IDLE_RESET_SAMPLES < 1:
    raise ValueError("FLOW_IDLE_RESET_SAMPLES must be a positive integer")
if (not math.isfinite(COLLAB_WINDOW_S) or COLLAB_WINDOW_S <= 0.0
        or not math.isfinite(COLLAB_EVIDENCE_TTL_S)
        or COLLAB_EVIDENCE_TTL_S < COLLAB_WINDOW_S
        or not math.isfinite(COLLAB_CLAIM_TTL_S) or COLLAB_CLAIM_TTL_S <= 0.0
        or not math.isfinite(COLLAB_EVALUATION_INTERVAL_S)
        or COLLAB_EVALUATION_INTERVAL_S <= 0.0):
    raise ValueError("collaborative windows/TTLs must be positive and TTL must cover the window")
if (COLLAB_EXPECTED_DOMAINS < 1 or COLLAB_MIN_DOMAINS < 1
        or COLLAB_PERSISTENCE_WINDOWS < 1
        or (COLLABORATION_ENABLED
            and COLLAB_MIN_DOMAINS > COLLAB_EXPECTED_DOMAINS)):
    raise ValueError("collaborative domain quantities/persistence are invalid")
if not (0.0 <= COLLAB_SUSPECT_THRESHOLD <= COLLAB_ALERT_THRESHOLD
        <= COLLAB_DECISION_THRESHOLD <= 1.0):
    raise ValueError("thresholds MCDA must be ordered within [0, 1]")
if not math.isfinite(COLLAB_RATE_RATIO_MAX) or COLLAB_RATE_RATIO_MAX <= 1.0:
    raise ValueError("COLLAB_RATE_RATIO_MAX must be finite and greater than one")
if (not math.isfinite(AGENT_PROPOSAL_TTL_S) or AGENT_PROPOSAL_TTL_S <= 0.0
        or not math.isfinite(AGENT_NEGOTIATION_WINDOW_S)
        or AGENT_NEGOTIATION_WINDOW_S <= 0.0
        or AGENT_PROPOSAL_TTL_S < AGENT_NEGOTIATION_WINDOW_S
        or not math.isfinite(AGENT_TOPOLOGY_CACHE_S)
        or AGENT_TOPOLOGY_CACHE_S <= 0.0
        or not math.isfinite(AGENT_CLAIM_TTL_S) or AGENT_CLAIM_TTL_S <= 0.0):
    raise ValueError("agent windows/TTLs are invalid")
if not 0.0 <= AGENT_PROPOSAL_THRESHOLD <= 1.0:
    raise ValueError("AGENT_PROPOSAL_THRESHOLD must be in [0, 1]")
if AGENT_REQUIRED_VOTES < 1:
    raise ValueError("AGENT_REQUIRED_VOTES must be positive")
if AGENTIC_ENABLED and not COLLABORATION_ENABLED:
    raise ValueError("AGENTIC_ENABLED requires COLLABORATION_ENABLED=true")
if AGENTIC_MODE == "authority-live" and not AGENTIC_ENABLED:
    raise ValueError("authority-live requires AGENTIC_ENABLED=true")
if AGENTIC_ENABLED and AGENT_REQUIRED_VOTES > COLLAB_EXPECTED_DOMAINS:
    raise ValueError("AGENT_REQUIRED_VOTES cannot exceed expected domains")
if AGENTIC_ENABLED and AGENTIC_MODE not in {
        "shadow", "authority-dry-run", "authority-live"}:
    raise ValueError(
        "AGENTIC_MODE must be shadow, authority-dry-run or authority-live"
    )
if AGENTIC_ENABLED and AGENTIC_MODE == "authority-dry-run" and not DRY_RUN:
    raise ValueError("authority-dry-run requires DRY_RUN=true")
if AGENTIC_ENABLED and AGENTIC_LIVE_ACTUATION and AGENTIC_MODE != "authority-live":
    raise ValueError("AGENTIC_LIVE_ACTUATION is only valid in authority-live")
if AGENTIC_ENABLED and AGENTIC_MODE == "authority-live":
    if not AGENTIC_LIVE_ACTUATION:
        raise ValueError("authority-live requires AGENTIC_LIVE_ACTUATION=true")
    if DRY_RUN:
        raise ValueError("authority-live requires DRY_RUN=false")
    if not AUTO_MITIGATE:
        raise ValueError("authority-live requires AUTO_MITIGATE=true")
    if (not OFFLINE_MODEL_REQUIRED or not OFFLINE_MODEL_PATH
            or ONLINE_MODEL_ADAPTATION):
        raise ValueError(
            "authority-live requires mandatory offline model and no online adaptation"
        )

# --- Prediction history persistence (additive; does not affect online logic) ---
EXPORT_ENABLED     = os.environ.get("EXPORT_ENABLED", "true").lower() == "true"
EXPORT_DIR         = os.environ.get("EXPORT_DIR", "prediction_history")
EXPORT_PREFIXES    = tuple(p.strip() for p in
                           os.environ.get("EXPORT_PREFIXES", "flow:").split(",") if p.strip())
EXPORT_FLUSH_EVERY = int(os.environ.get("EXPORT_FLUSH_EVERY", "10"))  # flush every N lines/series

# --- Port utilization calibration dataset SLA (opt-in) ---
QOS_TELEMETRY_ENABLED = (
    os.environ.get("QOS_TELEMETRY_ENABLED", "false").lower() == "true"
)
QOS_PORT_CAPACITIES_JSON = os.environ.get("QOS_PORT_CAPACITIES_JSON", "{}").strip()
QOS_DATASET_DIR = os.environ.get("QOS_DATASET_DIR", "qos_history")
QOS_DATASET_FLUSH_EVERY = int(os.environ.get("QOS_DATASET_FLUSH_EVERY", "10"))
QOS_MAX_GAP_FACTOR = float(os.environ.get("QOS_MAX_GAP_FACTOR", "2.5"))
if (not math.isfinite(QOS_MAX_GAP_FACTOR) or QOS_MAX_GAP_FACTOR <= 1.0):
    raise ValueError("QOS_MAX_GAP_FACTOR must be finite and greater than 1")
if QOS_DATASET_FLUSH_EVERY < 1:
    raise ValueError("QOS_DATASET_FLUSH_EVERY must be positive")

# ---------------- Logging (project default [METRICS]) ----------------
logging.basicConfig(level=logging.INFO,
                    format="%(levelname)s:FlowPredictor:%(asctime)s - %(message)s")
logger = logging.getLogger("FlowPredictor")


def _load_runtime_model() -> Tuple[Optional[OfflineModel], Optional[str]]:
    if not OFFLINE_MODEL_PATH:
        if OFFLINE_MODEL_REQUIRED:
            raise RuntimeError("OFFLINE_MODEL_REQUIRED=true, but OFFLINE_MODEL_PATH is empty")
        logger.warning("Offline model not configured; using adaptive detector with warmup")
        return None, None
    try:
        model = load_offline_model(OFFLINE_MODEL_PATH)
        logger.info(
            "Offline model loaded: path=%s alpha=%s beta=%s "
            "spike_threshold=%s drop_threshold=%s priming_samples=%s",
            OFFLINE_MODEL_PATH, model.alpha, model.beta,
            model.spike_z_threshold, model.effective_drop_z_threshold,
            model.series_priming_samples,
        )
        input_config = model.training.get("input", {})
        trained_interval = (input_config.get("sample_interval_s")
                            if isinstance(input_config, dict) else None)
        if trained_interval is not None:
            try:
                relative_error = (abs(float(trained_interval) - POLL_INTERVAL_S)
                                  / max(POLL_INTERVAL_S, 1e-9))
                if relative_error > 0.25:
                    logger.warning(
                        "Model interval (%ss) differs from online polling (%ss); "
                        "Resample the dataset or adjust POLL_INTERVAL_S",
                        trained_interval, POLL_INTERVAL_S,
                    )
            except (TypeError, ValueError):
                logger.warning("sample_interval_s invalid in model provenance")
        return model, None
    except ValueError as exc:
        if OFFLINE_MODEL_REQUIRED:
            raise RuntimeError(f"mandatory offline model invalid: {exc}") from exc
        logger.error("Failed to load offline model: %s. Using adaptive fallback.", exc)
        return None, str(exc)


_offline_model, _offline_model_error = _load_runtime_model()


def now_ns() -> int:
    return time.time_ns()


def _metric(tag: str, msg: str) -> None:
    logger.info(f"[METRICS][{tag}] {msg}")


def blocked_flow_pairs(flows: List[Dict[str, Any]]) -> set:
    """Identifies pairs covered by an DROP OpenFlow 1.0 rule.

    The Ryu represents DROP as a list of empty actions. The integer pair is
    excluded from collection so that the mitigation rule itself is not treated
    as forwarded traffic and does not feed back into the detector.
    """
    blocked = set()
    for flow in flows:
        if flow.get("actions") != []:
            continue
        match = flow.get("match", {})
        src, dst = match.get("nw_src"), match.get("nw_dst")
        if src and dst:
            blocked.add((src, dst))
    return blocked


# ---------------- ETCD optional (same graceful degradation as FlowBlocker) ----------------
_etcd = None
if ETCD_ENDPOINTS:
    try:
        import etcd3

        def _parse_hp(url: str) -> Tuple[str, int]:
            u = url.strip()
            if "://" in u:
                u = u.split("://", 1)[1]
            if ":" in u:
                h, p = u.split(":", 1)
                return h, int(p)
            return u, 2379

        _h, _p = _parse_hp(ETCD_ENDPOINTS.split(",")[0])
        _etcd = etcd3.client(host=_h, port=_p, timeout=5)
        # Client construction is lazy; the status confirms that collaboration will not
        # remain active on an endpoint merely configured but inaccessible.
        _etcd.status()
        logger.info(f"ETCD client initialized in {_h}:{_p}")
    except Exception as e:
        logger.error(f"Failed to start etcd3: {e}. Operating only in memory.")
        _etcd = None


# Prediction and residual scoring are imported from the passive comas package.
# Series processing and service composition retain their existing runtime configuration.


# =====================================================================
# 2.5) PERSISTENCE — exports each sample to CSV (offline dataset)
# =====================================================================
# CSV persistence is implemented in comas.telemetry.history.


# Single module instance (None when disabled)
_exporter: Optional[PredictionHistoryExporter] = (
    PredictionHistoryExporter(EXPORT_DIR, EXPORT_PREFIXES,
                              EXPORT_FLUSH_EVERY, EXPORT_ENABLED)
    if EXPORT_ENABLED else None
)
if _exporter:
    atexit.register(_exporter.close)


_qos_telemetry: Optional[QosTelemetryManager] = None
if QOS_TELEMETRY_ENABLED:
    _qos_capacities = PortCapacityRegistry.from_json(QOS_PORT_CAPACITIES_JSON)
    _qos_telemetry = QosTelemetryManager(
        cid=CONTROLLER_ID,
        capacities=_qos_capacities,
        max_gap_s=POLL_INTERVAL_S * QOS_MAX_GAP_FACTOR,
        exporter=QosDatasetExporter(
            QOS_DATASET_DIR,
            flush_every=QOS_DATASET_FLUSH_EVERY,
        ),
    )
    atexit.register(_qos_telemetry.close)


# =====================================================================
# 3) TIME SERIES — encapsulates counters, rate, predictor, and detector
# =====================================================================
class SeriesState:
    """A series per key (port or flow). Converts cumulative counters to rate (bps)."""

    def __init__(self, key: str, meta: Dict[str, Any],
                 offline_model: Optional[OfflineModel] = None):
        self.key = key
        self.meta = meta                          # {"type": "flow"/"port", "dpid":.., "nw_src":.., ...}
        self.last_bytes: Optional[int] = None
        self.last_packets: Optional[int] = None
        self.last_ts: Optional[float] = None
        self.rate_bps: float = 0.0
        self.rate_pps: float = 0.0
        self.avg_packet_bytes: float = 0.0
        self.predicted_bps: float = 0.0
        self.model_residual: float = 0.0
        self.idle_samples: int = 0
        self.detection_mode = "offline" if offline_model else "adaptive"
        self.series_priming_samples = (
            offline_model.series_priming_samples if offline_model else 0
        )
        if offline_model:
            self.predictor = HoltPredictor(
                offline_model.alpha,
                offline_model.beta,
                offline_model.transform,
            )
            self.detector = ResidualAnomalyDetector(
                HISTORY_WINDOW,
                offline_model.z_threshold,
                warmup=WARMUP_SAMPLES,
                fixed_center=offline_model.residual_center,
                fixed_scale=offline_model.residual_scale,
                online_adaptation=ONLINE_MODEL_ADAPTATION,
                drop_z_threshold=offline_model.effective_drop_z_threshold,
            )
        else:
            self.predictor = HoltPredictor()
            self.detector = ResidualAnomalyDetector(
                HISTORY_WINDOW, Z_THRESHOLD, WARMUP_SAMPLES
            )
        self.history: deque = deque(maxlen=HISTORY_WINDOW)   # (timestamp, observed, predicted)

    def _record_unscored_sample(self, ts: float) -> None:
        """Persist idle/priming samples without duplicating their CSV contract."""
        self.history.append((ts, self.rate_bps, self.predicted_bps))
        if _exporter:
            _exporter.record(
                self.key, self.meta, ts,
                self.rate_bps, self.predicted_bps, 0.0,
                None, False,
            )

    def ingest(self, byte_count: int, ts: float,
               packet_count: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """
        Pre-processing + prediction + detection in one step.
        Returns anomaly dict (or None).
        """
        # --- Preprocessing: counter delta, tolerant to reset/rollover ---
        if self.last_bytes is None:
            self.last_bytes, self.last_ts = byte_count, ts
            self.last_packets = packet_count
            return None

        dt = ts - self.last_ts
        if dt <= 0:
            return None
        delta = byte_count - self.last_bytes
        if delta < 0:                             # counter reset (flow reinstalled, switch restarted)
            delta = byte_count
        self.last_bytes, self.last_ts = byte_count, ts

        self.rate_bps = (delta * 8.0) / dt
        if packet_count is not None:
            if self.last_packets is not None:
                delta_pkts = packet_count - self.last_packets
                if delta_pkts < 0:
                    delta_pkts = packet_count
                self.rate_pps = delta_pkts / dt
                self.avg_packet_bytes = (delta / delta_pkts) if delta_pkts > 0 else 0.0
            self.last_packets = packet_count

        # Zero rate is not an anomalous drop. A single empty sample may simply be the
        # boundary between two bursts observed in different phases by multi-domain
        # collectors; the level is preserved during a small grace period and only then
        # is the flow considered closed.
        if (self.detection_mode == "offline"
                and self.meta.get("type") == "flow"
                and self.rate_bps <= 0.0):
            self.idle_samples += 1
            if self.idle_samples >= FLOW_IDLE_RESET_SAMPLES:
                self.predictor.level = None
                self.predictor.trend = 0.0
                self.predictor.n = 0
            self.predicted_bps = 0.0
            self.model_residual = 0.0
            self._record_unscored_sample(ts)
            return None
        self.idle_samples = 0

        # The threshold and residual distribution remain entirely offline. Observations
        # declared by the artifact merely align the Holt level of the series; partial
        # intervals below the floor cannot participate in this alignment.
        if (self.detection_mode == "offline"
                and self.predictor.n < self.series_priming_samples
                and self.rate_bps < MIN_RATE_BPS):
            self.predicted_bps = 0.0
            self.model_residual = 0.0
            self._record_unscored_sample(ts)
            return None

        if (self.detection_mode == "offline"
                and self.predictor.n < self.series_priming_samples):
            self.predicted_bps = self.rate_bps
            self.predictor.update(self.rate_bps)
            self._record_unscored_sample(ts)
            return None

        # --- One-step forecast before the update ---
        self.predicted_bps = self.predictor.predict(horizon=1)
        residual = self.rate_bps - self.predicted_bps
        self.model_residual = self.predictor.residual(self.rate_bps, self.predicted_bps)
        self.history.append((ts, self.rate_bps, self.predicted_bps))

        # --- Detection ---
        # Unique call to score(): the window feed is identical to the previous flow
        # stream (the decision to include the residue is internal to the detector); what
        # changes is only that z becomes available for persistence in all cases.
        detector_ready = self.detector.ready
        z, is_anom_stat = self.detector.score(self.model_residual)

        # Anomaly is only REPORTADA above the noise floor (original behavior)
        below_floor = max(self.rate_bps, self.predicted_bps) < MIN_RATE_BPS
        is_anomaly = is_anom_stat and not below_floor

        # Detected attacks do not update Holt in offline mode: this prevents a prolonged
        # DDoS from being absorbed as the new normal level. The fallback preserves
        # previous adaptive behavior.
        if self.detection_mode == "adaptive" or not is_anomaly:
            self.predictor.update(self.rate_bps)

        # --- Persistence (additive; synchronized with history.append above) ---
        if _exporter:
            _exporter.record(self.key, self.meta, ts,
                             self.rate_bps, self.predicted_bps, residual,
                             (z if detector_ready else None), is_anomaly)

        if not is_anomaly:
            return None

        kind = "THROUGHPUT_SPIKE" if z > 0 else "THROUGHPUT_DROP"
        return {
            "anomaly_id": uuid.uuid4().hex[:12],
            "kind": kind,
            "key": self.key,
            "meta": self.meta,
            "observed_bps": round(self.rate_bps, 1),
            "observed_pps": round(self.rate_pps, 1),
            "avg_packet_bytes": round(self.avg_packet_bytes, 1),
            "predicted_bps": round(self.predicted_bps, 1),
            "z_score": round(z, 2),
            "threshold": self.detector.threshold_for(z),
            "spike_z_threshold": self.detector.z_threshold,
            "drop_z_threshold": self.detector.drop_z_threshold,
            "model_residual": round(self.model_residual, 8),
            "detection_mode": self.detection_mode,
            "ts_detect_ns": now_ns(),
            "cid": CONTROLLER_ID,
        }


# =====================================================================
# 4) COLETOR — discovers DPIDs and ingests Ryu stats periodically
# =====================================================================
class Collector:
    def __init__(self, engine: "PredictorEngine"):
        self.engine = engine
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.flow_count_hist: Dict[int, deque] = {}   # by dpid: number of distinct flows

    def start(self):
        self.thread.start()

    def stop(self):
        self._stop.set()

    # -------- HTTP helpers --------
    def _get(self, path: str) -> Optional[Any]:
        try:
            r = requests.get(f"{RYU_BASE_URL}{path}", timeout=REQUEST_TIMEOUT_S)
            if r.status_code == 200:
                return r.json()
            logger.warning(f"GET {path} -> {r.status_code}")
        except requests.exceptions.RequestException as e:
            logger.warning(f"GET {path} failed: {e}")
        return None

    # -------- Main loop --------
    def _loop(self):
        logger.info(f"Collector started (interval={POLL_INTERVAL_S}s, Ryu={RYU_BASE_URL})")
        while not self._stop.is_set():
            t0 = time.time()
            try:
                self._collect_once()
            except Exception as e:
                logger.error(f"Collection cycle error: {e}")
            elapsed = time.time() - t0
            _metric("COLLECT_CYCLE", f"cid={CONTROLLER_ID} elapsed_ms={elapsed*1000:.1f} "
                                     f"series={len(self.engine.series)} ts_ns={now_ns()}")
            self._stop.wait(max(0.1, POLL_INTERVAL_S - elapsed))

    def _collect_once(self):
        dpids = self._get("/stats/switches") or []
        collection_ns = time.time_ns()
        ts = collection_ns / 1e9

        for dpid in dpids:
            # --- Ports (aggregated view per link) ---
            pstats = self._get(f"/stats/port/{dpid}") or {}
            for p in pstats.get(str(dpid), []):
                port_no = p.get("port_no")
                if port_no in (None, "LOCAL", 65534):
                    continue
                port_no = int(port_no)
                key = f"port:{dpid}:{port_no}"
                meta = {"type": "port", "dpid": dpid, "port_no": port_no}
                rx_bytes = int(p.get("rx_bytes", 0))
                tx_bytes = int(p.get("tx_bytes", 0))
                total = rx_bytes + tx_bytes
                self.engine.ingest(key, meta, total, ts)
                if _qos_telemetry is not None:
                    try:
                        _qos_telemetry.ingest(
                            dpid=dpid,
                            port_no=port_no,
                            rx_bytes=rx_bytes,
                            tx_bytes=tx_bytes,
                            ts_ns=collection_ns,
                        )
                    except Exception as exc:
                        # The predictive dataset is observational and can never
                        # interrupt the existing DDoS detector/mitigator.
                        logger.error(
                            "Isolated QoS telemetry failure for %s: %s",
                            key, exc,
                        )

            # --- IPv4 Flows (fine-grained src->dst; basis for mitigation) ---
            fstats = self._get(f"/stats/flow/{dpid}") or {}
            flows = fstats.get(str(dpid), [])
            blocked_pairs = blocked_flow_pairs(flows)
            for f in flows:
                m = f.get("match", {})
                nw_src, nw_dst = m.get("nw_src"), m.get("nw_dst")
                if not nw_src or not nw_dst or (nw_src, nw_dst) in blocked_pairs:
                    continue
                key = f"flow:{dpid}:{nw_src}->{nw_dst}"
                meta = {"type": "flow", "dpid": dpid, "nw_src": nw_src, "nw_dst": nw_dst}
                self.engine.ingest(
                    key, meta, int(f.get("byte_count", 0)), ts,
                    packet_count=int(f.get("packet_count", 0)),
                )

            # --- Flow burst heuristic (indicator of scan/DDoS) ---
            forwarding_rules = sum(1 for flow in flows if flow.get("actions") != [])
            self._check_flow_surge(dpid, forwarding_rules)

    def _check_flow_surge(self, dpid: int, n_flows: int):
        hist = self.flow_count_hist.setdefault(dpid, deque(maxlen=HISTORY_WINDOW))
        if len(hist) >= FLOW_SURGE_WARMUP:
            baseline = sorted(hist)[len(hist) // 2]
            if baseline >= 1 and n_flows > max(baseline * 3, baseline + 20):
                self.engine.register_anomaly({
                    "anomaly_id": uuid.uuid4().hex[:12],
                    "kind": "NEW_FLOW_SURGE",
                    "key": f"dpid:{dpid}",
                    "meta": {"type": "dpid", "dpid": dpid},
                    "observed_flows": n_flows,
                    "baseline_flows": baseline,
                    "ts_detect_ns": now_ns(),
                    "cid": CONTROLLER_ID,
                }, mitigable=False)  # burst requires investigation; no blind blocking
        hist.append(n_flows)


# =====================================================================
# 5) MITIGATOR — submits authorized requests to FlowBlocker
# =====================================================================
class Mitigator:
    """
    Security guard-rails before any autonomous block:
    1. AUTO_MITIGATE must be enabled;
    2. Only mitigates THROUGHPUT_SPIKE anomalies in flow series
       (there exists a unique src/dst pair — never blocks entire port);
    3 respects whitelist (infra, gateways, DNS...);
    4 has cooldown per pair (src,dst) — avoids POST storm;
    5. DRY_RUN allows validating behavior without real impact.
    """

    def __init__(self):
        self.last_action: Dict[str, float] = {}
        self.lock = threading.Lock()

    def maybe_mitigate(self, anomaly: Dict[str, Any]) -> Dict[str, Any]:
        result = {"attempted": False, "executed": False, "reason": ""}

        if not AUTO_MITIGATE:
            result["reason"] = "AUTO_MITIGATE is disabled"
            return result
        if anomaly.get("kind") != "THROUGHPUT_SPIKE":
            result["reason"] = f"kind={anomaly.get('kind')} not automatically mitigable"
            return result

        meta = anomaly.get("meta", {})
        if meta.get("type") != "flow":
            result["reason"] = "port/aggregate anomaly: no src/dst pair to block"
            return result

        src_ip, dst_ip = meta.get("nw_src"), meta.get("nw_dst")
        if not src_ip or not dst_ip:
            result["reason"] = "src/dst absent"
            return result
        if src_ip in WHITELIST_IPS or dst_ip in WHITELIST_IPS:
            result["reason"] = "IP in whitelist"
            return result

        pair = f"{src_ip}->{dst_ip}"
        with self.lock:
            last = self.last_action.get(pair, 0.0)
            if time.time() - last < COOLDOWN_S:
                result["reason"] = f"cooldown active ({COOLDOWN_S}s) for {pair}"
                return result
            self.last_action[pair] = time.time()

        result["attempted"] = True
        payload = {"src_ip": src_ip, "dst_ip": dst_ip,
                   "policy_id": f"auto-{anomaly['anomaly_id']}"}
        url = f"{FLOWBLOCKER_URL}/flowblocker/service"

        if DRY_RUN:
            _metric("MITIGATION_DRYRUN", f"anomaly={anomaly['anomaly_id']} "
                                         f"would_block={pair} url={url} ts_ns={now_ns()}")
            result["executed"] = False
            result["reason"] = "DRY_RUN"
            return result

        try:
            ts_send = now_ns()
            r = requests.post(url, json=payload, timeout=REQUEST_TIMEOUT_S)
            _metric("MITIGATION_APPLY", f"anomaly={anomaly['anomaly_id']} pair={pair} "
                                        f"status={r.status_code} ts_send_ns={ts_send} "
                                        f"latency_ms={(now_ns()-ts_send)/1e6:.1f}")
            result["executed"] = (r.status_code == 200)
            result["reason"] = f"FlowBlocker HTTP {r.status_code}"
            result["flowblocker_response"] = (r.json() if r.status_code == 200 else r.text)
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to trigger FlowBlocker: {e}")
            result["reason"] = f"exception: {e}"
        return result


class AgenticShadowManager:
    """Executes an agent per domain in shadow or authoritative mode.

    The input is exactly the local evidence already aggregated by path MCDA. The
    agent publishes ephemeral proposals and negotiates with peers. In shadow, it
    only observes. In authoritative modes, it revalidates AGREED and disputes a
    dedicated claim. Only authority-live, with additional opt-in, connects the winner
    to the engine's protected mitigation method.
    """

    def __init__(self, engine: Any):
        self.engine = engine
        self.agent = DomainAgent(
            CONTROLLER_ID,
            proposal_threshold=AGENT_PROPOSAL_THRESHOLD,
            persistence_windows=COLLAB_PERSISTENCE_WINDOWS,
            rate_ratio_max=COLLAB_RATE_RATIO_MAX,
            proposal_ttl_s=AGENT_PROPOSAL_TTL_S,
            required_votes=AGENT_REQUIRED_VOTES,
            negotiation_window_s=AGENT_NEGOTIATION_WINDOW_S,
        )
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.local_evidence: Dict[str, Dict[str, Any]] = {}
        self.local_proposals: Dict[str, Dict[str, Any]] = {}
        self.dirty_flows = set()
        self.decisions: Dict[str, Dict[str, Any]] = {}
        # Immutable history of transitions. The benchmark monitor queries the API at
        # intervals and cannot depend on observing an ephemeral state exactly in the
        # cycle where it occurred.
        self.decision_events = deque(maxlen=200)
        self.last_event_key: Dict[str, Tuple[Any, ...]] = {}
        self.last_logged_state: Dict[str, str] = {}
        self.domain_hosts: Dict[str, Dict[str, Any]] = {}
        self.topology_cached_at = 0.0
        self.topology_retry_at: Dict[str, float] = {}
        self.errors = 0
        self.topology_errors = 0
        self.proposals_published = 0
        self.agreements = 0
        self.disagreements = 0
        self.waiting_events = 0
        self.expired_proposals = 0
        self.authority_evaluations = 0
        self.authorizations = 0
        self.authority_denials = 0
        self.claims_won = 0
        self.claims_lost = 0
        self.live_attempts = 0
        self.live_executions = 0
        self.live_failures = 0
        self.started_ns = now_ns()
        self.thread = threading.Thread(
            target=self._run,
            name=f"domain-agent-{AGENTIC_MODE}-{CONTROLLER_ID}",
            daemon=True,
        )
        self.thread.start()

    def submit_evidence(self, evidence: Dict[str, Any]) -> bool:
        flow = str(evidence.get("flow", ""))
        if "->" not in flow:
            return False
        # The JSON copy also ensures that only serializable types cross the boundary
        # between the detector and the agent.
        row = json.loads(json.dumps(evidence, sort_keys=True))
        submission_ns = now_ns()
        forget_previous = False
        with self.lock:
            previous = self.local_evidence.get(flow)
            if previous is not None:
                old_window = int(previous.get("window_id", -1))
                new_window = int(row.get("window_id", -1))
                if new_window < old_window:
                    return False
                if (new_window == old_window
                        and float(row.get("z_score", 0.0))
                        < float(previous.get("z_score", 0.0))):
                    return False
            previous_proposal = self.local_proposals.get(flow)
            if (previous_proposal is not None
                    and (int(previous_proposal.get("expires_ns", 0)) <= submission_ns
                         or int(previous_proposal.get("observation_ns", 0))
                         + int(AGENT_PROPOSAL_TTL_S * 1e9) <= submission_ns)):
                self.local_proposals.pop(flow, None)
                self.expired_proposals += 1
                self.decisions.pop(flow, None)
                self.last_event_key.pop(flow, None)
                self.last_logged_state.pop(flow, None)
                self.topology_retry_at.pop(flow, None)
                forget_previous = True
            self.local_evidence[flow] = row
            self.dirty_flows.add(flow)
            self.topology_retry_at.pop(flow, None)
        if forget_previous:
            self.agent.forget(flow)
        self.wake.set()
        return True

    def _run(self):
        while True:
            self.wake.wait(COLLAB_EVALUATION_INTERVAL_S)
            self.wake.clear()
            try:
                self._publish_dirty_proposals()
                self._evaluate_negotiations()
            except Exception as exc:  # agent must survive transient failures
                self.record_error("ciclo agentic", exc)

    def record_error(self, context: str, exc: Exception) -> None:
        """Records an observational failure without propagating it to path MCDA."""
        with self.lock:
            self.errors += 1
        logger.error("Agent %s of %s (%s) failed: %s",
                     AGENTIC_MODE, CONTROLLER_ID, context, exc)

    def _load_domain_hosts(self) -> Dict[str, Dict[str, Any]]:
        monotonic_now = time.monotonic()
        with self.lock:
            if (self.topology_cached_at > 0.0
                    and monotonic_now - self.topology_cached_at < AGENT_TOPOLOGY_CACHE_S):
                return dict(self.domain_hosts)
        url = f"{FLOWBLOCKER_URL}/flowblocker/domain_table"
        try:
            response = requests.get(url, timeout=min(REQUEST_TIMEOUT_S, 2.0))
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict):
                raise ValueError("domain_table must be a JSON object")
            hosts = payload.get("hosts", {})
            if not isinstance(hosts, dict):
                raise ValueError("domain_table without hosts object")
            normalized = {
                str(ip): dict(row) for ip, row in hosts.items()
                if isinstance(row, dict)
            }
            with self.lock:
                self.domain_hosts = normalized
                self.topology_cached_at = monotonic_now
            return dict(normalized)
        except (requests.exceptions.RequestException, ValueError) as exc:
            self.topology_errors += 1
            with self.lock:
                self.domain_hosts = {}
                self.topology_cached_at = monotonic_now
            logger.warning("Agent failed to resolve topology in %s: %s", url, exc)
            # An expired cache cannot assign roles SOURCE/DESTINATION: in case of
            # mobility or remapping this would authorize a belief using obsolete
            # topology. Closed failure as UNKNOWN/WAIT.
            return {}

    def _topology_context(
        self, evidence: Dict[str, Any]
    ) -> Tuple[str, List[str], Optional[str], Optional[str]]:
        hosts = self._load_domain_hosts()
        source = hosts.get(str(evidence.get("src_ip", "")), {})
        destination = hosts.get(str(evidence.get("dst_ip", "")), {})
        source_cid = source.get("cid") if isinstance(source, dict) else None
        destination_cid = (destination.get("cid")
                           if isinstance(destination, dict) else None)
        normalized_source = None if source_cid is None else str(source_cid)
        normalized_destination = (
            None if destination_cid is None else str(destination_cid)
        )
        role, relevant = domain_role(
            CONTROLLER_ID,
            normalized_source,
            normalized_destination,
        )
        return role, relevant, normalized_source, normalized_destination

    def _publish_dirty_proposals(self):
        monotonic_now = time.monotonic()
        current_ns = now_ns()
        forgotten_flows = []
        with self.lock:
            for flow, evidence in list(self.local_evidence.items()):
                observation_ns = int(evidence.get("ts_ns", 0))
                if (observation_ns <= 0
                        or observation_ns + int(AGENT_PROPOSAL_TTL_S * 1e9)
                        <= current_ns):
                    self.local_evidence.pop(flow, None)
                    if self.local_proposals.pop(flow, None) is not None:
                        self.expired_proposals += 1
                    self.dirty_flows.discard(flow)
                    self.topology_retry_at.pop(flow, None)
                    self.decisions.pop(flow, None)
                    self.last_event_key.pop(flow, None)
                    self.last_logged_state.pop(flow, None)
                    forgotten_flows.append(flow)
            for flow, retry_at in list(self.topology_retry_at.items()):
                evidence = self.local_evidence.get(flow)
                observation_ns = int((evidence or {}).get("ts_ns", 0))
                evidence_valid = (
                    evidence is not None
                    and observation_ns + int(AGENT_PROPOSAL_TTL_S * 1e9) > current_ns
                )
                if not evidence_valid:
                    self.topology_retry_at.pop(flow, None)
                elif retry_at <= monotonic_now:
                    self.dirty_flows.add(flow)
                    self.topology_retry_at.pop(flow, None)
            flows = list(self.dirty_flows)
            self.dirty_flows.clear()
            evidence_rows = [
                (flow, dict(self.local_evidence[flow]))
                for flow in flows if flow in self.local_evidence
            ]
        for flow in forgotten_flows:
            self.agent.forget(flow)
        for index, (flow, evidence) in enumerate(evidence_rows):
            try:
                (role, relevant_domains, source_cid,
                 destination_cid) = self._topology_context(evidence)
                veto_reason = None
                if (evidence.get("src_ip") in WHITELIST_IPS
                        or evidence.get("dst_ip") in WHITELIST_IPS):
                    veto_reason = "source or destination belongs to whitelist"
                proposal = self.agent.build_proposal(
                    evidence,
                    role=role,
                    relevant_domains=relevant_domains,
                    source_cid=source_cid,
                    destination_cid=destination_cid,
                    created_ns=now_ns(),
                    veto_reason=veto_reason,
                )
                lease = _etcd.lease(max(1, int(math.ceil(AGENT_PROPOSAL_TTL_S))))
                key = (f"flowpredictor/agent-proposal/{agent_flow_hash(flow)}/"
                       f"{proposal['window_id']}/{CONTROLLER_ID}")
                _etcd.put(key, json.dumps(proposal, sort_keys=True), lease=lease)
                with self.lock:
                    self.local_proposals[flow] = proposal
                    current = self.local_evidence.get(flow)
                    same_evidence = (
                        current is not None
                        and int(current.get("window_id", -1))
                        == int(evidence.get("window_id", -2))
                    )
                    if role == "UNKNOWN" and same_evidence:
                        self.topology_retry_at[flow] = (
                            time.monotonic() + AGENT_TOPOLOGY_CACHE_S
                        )
                    elif role != "UNKNOWN":
                        self.topology_retry_at.pop(flow, None)
                self.proposals_published += 1
                _metric(
                    "AGENT_PROPOSAL",
                    f"agent={self.agent.agent_id} flow={flow} role={role} "
                    f"proposal={proposal['proposal']} confidence={proposal['confidence']:.3f}",
                )
            except Exception:
                with self.lock:
                    self.dirty_flows.update(row[0] for row in evidence_rows[index:])
                raise

    def _read_proposals(self, flow: str) -> List[Dict[str, Any]]:
        prefix = f"flowpredictor/agent-proposal/{agent_flow_hash(flow)}/"
        rows = []
        for raw, metadata in _etcd.get_prefix(prefix):
            try:
                item = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
                key_raw = getattr(metadata, "key")
                key = (key_raw.decode("utf-8")
                       if isinstance(key_raw, bytes) else str(key_raw))
                if not key.startswith(prefix):
                    raise ValueError("unexpected prefix ETCD")
                key_parts = key[len(prefix):].split("/")
                if len(key_parts) != 2:
                    raise ValueError("ETCD agent key invalid")
                key_window, key_cid = key_parts
                if (item.get("flow") != flow
                        or int(item.get("window_id", -1)) != int(key_window)
                        or str(item.get("cid", "")) != key_cid):
                    raise ValueError("key ETCD diverges from agent payload")
                rows.append(item)
            except (AttributeError, TypeError, UnicodeError, ValueError):
                logger.warning("Invalid agent proposal under %s", prefix)
        return rows

    def _legacy_comparison(self, flow: str,
                           agent_decision: Dict[str, Any]) -> Dict[str, Any]:
        collaboration = getattr(self.engine, "collaboration", None)
        if collaboration is None:
            return {"available": False, "matches": None}
        with collaboration.lock:
            current = collaboration.decisions.get(flow)
            history = list(getattr(collaboration, "decision_events", []))
            candidates = ([current] if isinstance(current, dict) else []) + [
                row for row in history
                if isinstance(row, dict) and row.get("flow") == flow
            ]
            legacy_rows = [{
                "decision": row.get("decision"),
                "score": row.get("score"),
                "confirming_domains": list(row.get("confirming_domains", [])),
                "evaluated_ns": row.get("evaluated_ns"),
                "published_ns": row.get("published_ns"),
                "window_ids": list(row.get("window_ids", [])),
            } for row in candidates]
        if not legacy_rows:
            return {"available": False, "matches": None}
        agent_windows = {
            int(value) for value in agent_decision.get("window_ids", [])
        }
        matching_rows = []
        for row in legacy_rows:
            legacy_windows = {
                int(value) for value in row.get("window_ids", [])
            }
            overlap = agent_windows & legacy_windows
            if overlap:
                matching_rows.append((row, sorted(overlap)))
        if not agent_windows or not matching_rows:
            latest = max(
                legacy_rows,
                key=lambda row: int(row.get("evaluated_ns", 0) or 0),
            )
            return {
                "available": False,
                "matches": None,
                "reason": "decision MCDA belongs to another episode",
                "mcda": latest,
            }
        legacy_copy, matched_windows = max(
            matching_rows,
            key=lambda item: int(item[0].get("evaluated_ns", 0) or 0),
        )
        matches = ((agent_decision.get("decision") == "AGREED")
                   == (legacy_copy["decision"] == "MITIGATE"))
        return {
            "available": True,
            "matches": matches,
            "matched_window_ids": matched_windows,
            "mcda": legacy_copy,
        }

    def _evaluate_authority(self, decision: Dict[str, Any]) -> None:
        """Revalidates, selects, and optionally executes the winning agent."""
        if decision.get("decision") != "AGREED":
            decision["authority"] = {
                "evaluated": False,
                "authorized": False,
                "code": "decision_not_agreed",
                "claim": None,
            }
            decision["execution"] = {
                "attempted": False,
                "executed": False,
                "would_execute": False,
                "reason": "agent decision has not yet reached AGREED",
            }
            return

        evaluation_ns = now_ns()
        # Comparison with the MCDA is experimental evidence, not a requirement of the
        # agentic gate. It must, however, represent the instant when authority was
        # evaluated. The current state of the MCDA may change after the DROP and should
        # not retroactively rewrite this observation.
        authority_mcda_comparison = json.loads(json.dumps(
            decision.get("legacy_comparison")
            if isinstance(decision.get("legacy_comparison"), dict)
            else {"available": False, "matches": None}
        ))
        authority_mcda_comparison.update({
            "captured_ns": evaluation_ns,
            "basis": "authority_evaluation",
        })
        authorization = evaluate_agentic_authority(
            decision,
            now_ns_value=evaluation_ns,
            expected_flow=decision.get("flow"),
            expected_window_ids=decision.get("window_ids", []),
            max_proposal_age_ns=int(AGENT_PROPOSAL_TTL_S * 1e9),
        )
        claim = None
        if authorization.get("authorized"):
            claim = claim_agentic_mitigation(
                _etcd,
                authorization,
                coordinator=CONTROLLER_ID,
                now_ns_value=now_ns(),
                ttl_s=AGENT_CLAIM_TTL_S,
            )
        won = bool((claim or {}).get("won"))
        degraded = bool((claim or {}).get("degraded"))
        decision["authority"] = {
            "evaluated": True,
            "evaluated_ns": evaluation_ns,
            "authorized": bool(authorization.get("authorized")),
            "code": authorization.get("code"),
            "reason": authorization.get("reason"),
            "authorization": authorization,
            "claim": claim,
            "mcda_comparison": authority_mcda_comparison,
        }
        if (AGENTIC_MODE == "authority-live" and won and not degraded
                and AGENTIC_LIVE_ACTUATION and not DRY_RUN and AUTO_MITIGATE):
            try:
                result = self.engine.mitigate_agentic(decision["flow"], decision)
            except Exception as exc:
                self.record_error("mitigation authority-live", exc)
                result = {
                    "attempted": False,
                    "executed": False,
                    "reason": f"authority-live failed closed: {exc}",
                }
            decision["execution"] = {
                **result,
                "would_execute": True,
                "owner": "agentic",
            }
            with self.lock:
                if result.get("attempted"):
                    self.live_attempts += 1
                if result.get("executed"):
                    self.live_executions += 1
                else:
                    self.live_failures += 1
        else:
            decision["execution"] = {
                "attempted": False,
                "executed": False,
                "would_execute": won,
                "owner": "agentic",
                "reason": (
                    "authority-dry-run: claim adquirido; FlowBlocker desconectado"
                    if AGENTIC_MODE == "authority-dry-run" and won else
                    "authority-live: action kill-switch disabled"
                    if AGENTIC_MODE == "authority-live" and won else
                    f"{AGENTIC_MODE}: authorized decision, but another agent coordinates"
                    if authorization.get("authorized") and not degraded else
                    f"{AGENTIC_MODE}: claim failed closed"
                    if degraded else
                    f"{AGENTIC_MODE}: gate denied authority"
                ),
            }

    def _evaluate_negotiations(self):
        current_ns = now_ns()
        with self.lock:
            stale = [
                flow for flow, proposal in self.local_proposals.items()
                if (int(proposal.get("expires_ns", 0)) <= current_ns
                    or int(proposal.get("observation_ns", 0))
                    + int(AGENT_PROPOSAL_TTL_S * 1e9) <= current_ns)
            ]
            for flow in stale:
                expired = self.local_proposals.pop(flow, None) or {}
                self.expired_proposals += 1
                evidence = self.local_evidence.get(flow)
                has_new_evidence = (
                    evidence is not None
                    and (flow in self.dirty_flows
                         or int(evidence.get("window_id", -1))
                         > int(expired.get("window_id", -1)))
                )
                if has_new_evidence:
                    # submit_evidence may have arrived between publication and cleanup.
                    # Keeps the new observation for the next cycle.
                    self.dirty_flows.add(flow)
                    self.decisions.pop(flow, None)
                    self.last_event_key.pop(flow, None)
                    self.last_logged_state.pop(flow, None)
                    self.agent.forget(flow)
                else:
                    self.local_evidence.pop(flow, None)
                    self.dirty_flows.discard(flow)
                    self.topology_retry_at.pop(flow, None)
                    self.decisions.pop(flow, None)
                    self.last_event_key.pop(flow, None)
                    self.last_logged_state.pop(flow, None)
                    self.agent.forget(flow)
            flows = list(self.local_proposals)

        for flow in flows:
            decision = self.agent.decide(
                self._read_proposals(flow), flow=flow, now_ns_value=now_ns()
            )
            decision.update({
                "mode": AGENTIC_MODE,
                "authoritative": AGENTIC_MODE in {
                    "authority-dry-run", "authority-live"
                },
                "actuation_enabled": (
                    AGENTIC_MODE == "authority-live"
                    and AGENTIC_LIVE_ACTUATION and not DRY_RUN and AUTO_MITIGATE
                ),
            })
            decision["legacy_comparison"] = self._legacy_comparison(flow, decision)
            with self.lock:
                event_key = (
                    decision["decision"],
                    tuple(decision.get("window_ids", [])),
                    decision.get("source_cid"),
                    decision.get("destination_cid"),
                )
                previous_event_key = self.last_event_key.get(flow)
                if event_key == previous_event_key:
                    prior_decision = self.decisions.get(flow, {})
                    decision["state_entered_ns"] = int(
                        prior_decision.get("state_entered_ns", decision["evaluated_ns"])
                    )
                    decision["event_id"] = prior_decision.get("event_id")
                    if "authority" in prior_decision:
                        decision["authority"] = prior_decision["authority"]
                    if "execution" in prior_decision:
                        decision["execution"] = prior_decision["execution"]
                    new_event = False
                else:
                    decision["state_entered_ns"] = int(decision["evaluated_ns"])
                    windows = ",".join(
                        str(value) for value in decision.get("window_ids", [])
                    ) or "none"
                    decision["event_id"] = (
                        f"{CONTROLLER_ID}:{flow}:{windows}:"
                        f"{decision['decision']}:{decision['state_entered_ns']}"
                    )
                    self.last_event_key[flow] = event_key
                    new_event = True

            if new_event:
                if AGENTIC_MODE in {"authority-dry-run", "authority-live"}:
                    self._evaluate_authority(decision)
                else:
                    decision["execution"] = {
                        "attempted": False,
                        "executed": False,
                        "would_execute": False,
                        "reason": "shadow mode: agent decision does not control FlowBlocker",
                    }

            with self.lock:
                if new_event:
                    # Copy JSON: prevents subsequent updates to the current state from
                    # retroactively changing the auditable event.
                    self.decision_events.append(json.loads(json.dumps(decision)))
                    if decision["decision"] == "AGREED":
                        self.agreements += 1
                    elif decision["decision"] in {
                        "DISAGREED", "VETOED", "MODEL_MISMATCH",
                        "TOPOLOGY_MISMATCH",
                    }:
                        self.disagreements += 1
                    elif decision["decision"].startswith("WAITING"):
                        self.waiting_events += 1
                    authority = decision.get("authority", {})
                    if authority.get("evaluated"):
                        self.authority_evaluations += 1
                        if authority.get("authorized"):
                            self.authorizations += 1
                        else:
                            self.authority_denials += 1
                        claim = authority.get("claim") or {}
                        if claim.get("won"):
                            self.claims_won += 1
                        elif claim:
                            self.claims_lost += 1
                    _metric(
                        "AGENT_CONSENSUS",
                        f"flow={flow} decision={decision['decision']} "
                        f"votes={decision['mitigate_votes']} "
                        f"relevant={decision['relevant_domains']} mode={AGENTIC_MODE}",
                    )
                    if authority.get("evaluated"):
                        _metric(
                            "AGENT_AUTHORITY_DRYRUN",
                            f"flow={flow} authorized={authority.get('authorized')} "
                            f"claim_won={(authority.get('claim') or {}).get('won', False)} "
                            "executed=false",
                        )
                self.decisions[flow] = decision
                self.last_logged_state[flow] = decision["decision"]
            self.engine.apply_agentic_decision(flow, decision)

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            decisions = sorted(
                self.decisions.values(),
                key=lambda row: int(row.get("evaluated_ns", 0)),
                reverse=True,
            )[:50]
            proposals = sorted(
                self.local_proposals.values(),
                key=lambda row: int(row.get("created_ns", 0)),
                reverse=True,
            )[:50]
            return {
                "requested": AGENTIC_ENABLED,
                "active": True,
                "mode": AGENTIC_MODE,
                "authoritative": AGENTIC_MODE in {
                    "authority-dry-run", "authority-live"
                },
                "actuation_enabled": (
                    AGENTIC_MODE == "authority-live"
                    and AGENTIC_LIVE_ACTUATION and not DRY_RUN and AUTO_MITIGATE
                ),
                "agent_id": self.agent.agent_id,
                "cid": CONTROLLER_ID,
                "uptime_s": round((now_ns() - self.started_ns) / 1e9, 1),
                "local_evidence": len(self.local_evidence),
                "proposals_published": self.proposals_published,
                "agreements": self.agreements,
                "disagreements": self.disagreements,
                "waiting_events": self.waiting_events,
                "expired_proposals": self.expired_proposals,
                "authority_evaluations": self.authority_evaluations,
                "authorizations": self.authorizations,
                "authority_denials": self.authority_denials,
                "claims_won": self.claims_won,
                "claims_lost": self.claims_lost,
                "live_attempts": self.live_attempts,
                "live_executions": self.live_executions,
                "live_failures": self.live_failures,
                "errors": self.errors,
                "topology_errors": self.topology_errors,
                "topology_retries_pending": len(self.topology_retry_at),
                "config": {
                    "required_votes": AGENT_REQUIRED_VOTES,
                    "consensus_policy": "quorum_after_all_relevant_agents_report",
                    "proposal_threshold": AGENT_PROPOSAL_THRESHOLD,
                    "proposal_ttl_s": AGENT_PROPOSAL_TTL_S,
                    "negotiation_window_s": AGENT_NEGOTIATION_WINDOW_S,
                    "topology_cache_s": AGENT_TOPOLOGY_CACHE_S,
                    "claim_ttl_s": AGENT_CLAIM_TTL_S,
                    "live_actuation_opt_in": AGENTIC_LIVE_ACTUATION,
                    "weights": self.agent.weights,
                },
                "states": self.agent.snapshot_states(),
                "proposals": proposals,
                "decisions": decisions,
                "decision_events": list(reversed(self.decision_events)),
            }


class CollaborativeDecisionManager:
    """Publishes compact evidence and coordinates a MCDA decision via ETCD.

    The ETCD carries only anomalous candidates, with TTL. Raw telemetry
    remains local. A transaction per flow acts as *distributed* claim:
    only its winner can invoke the FlowBlocker.
    """

    def __init__(self, engine: Any):
        self.engine = engine
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.local_candidates: Dict[str, Dict[str, Any]] = {}
        self.dirty_flows = set()
        self.decisions: Dict[str, Dict[str, Any]] = {}
        # The current state changes every window. The limited history keeps the MCDA
        # decision of the same episode available for agent comparison, even when the
        # monitor samples after advancing to another window.
        self.decision_events = deque(maxlen=200)
        self.last_decision_key: Dict[str, Tuple[Any, ...]] = {}
        self.claims: Dict[str, Dict[str, Any]] = {}
        self.mitigation_results: Dict[str, Dict[str, Any]] = {}
        self.claim_leases: Dict[str, Any] = {}
        self.last_logged_state: Dict[str, str] = {}
        self.errors = 0
        self.evidence_published = 0
        self.claims_won = 0
        self.claims_lost = 0
        self.started_ns = now_ns()
        self.thread = threading.Thread(
            target=self._run,
            name=f"collaborative-mcda-{CONTROLLER_ID}",
            daemon=True,
        )
        self.thread.start()

    def _model_identity(self) -> Tuple[str, float]:
        model = self.engine.offline_model
        if model is None:
            return "adaptive", 0.5
        # The same dataset can originate different contracts and calibrations.
        # Collaboration only combines evidence with all identical inference parameters,
        # without relying on generation timestamp.
        identity = {
            "dataset_sha256": model.training.get("dataset_sha256"),
            "schema_version": model.schema_version,
            "model_type": model.model_type,
            "alpha": model.alpha,
            "beta": model.beta,
            "transform": model.transform,
            "residual_center": model.residual_center,
            "residual_scale": model.residual_scale,
            "spike_z_threshold": model.spike_z_threshold,
            "drop_z_threshold": model.effective_drop_z_threshold,
            "series_priming_samples": model.series_priming_samples,
            "flow_idle_reset_samples": FLOW_IDLE_RESET_SAMPLES,
        }
        digest = hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:24]
        model_id = f"{model.model_type}:{digest}"
        metrics = model.training.get("metrics", {})
        try:
            reliability = float(metrics.get("precision", 0.5))
        except (AttributeError, TypeError, ValueError):
            reliability = 0.5
        return str(model_id), clip01(reliability)

    @staticmethod
    def _flow_hash(flow: str) -> str:
        return hashlib.sha256(flow.encode("utf-8")).hexdigest()[:24]

    def submit(self, anomaly: Dict[str, Any]) -> bool:
        """Aggregates local DPIDs without counting the same packet multiple times."""
        flow = canonical_flow_key(anomaly)
        if flow is None:
            return False
        event_ts = int(anomaly["ts_detect_ns"])
        window_ns = max(1, int(COLLAB_WINDOW_S * 1e9))
        window_id = event_ts // window_ns
        model_id, reliability = self._model_identity()
        dpid = anomaly.get("meta", {}).get("dpid")

        with self.lock:
            previous = self.local_candidates.get(flow)
            if previous is not None and window_id < previous["window_id"]:
                return False
            if previous is None or window_id > previous["window_id"]:
                consecutive = (previous is not None
                               and window_id == previous["window_id"] + 1)
                persistence = (previous["evidence"]["persistence_windows"] + 1
                               if consecutive else 1)
                evidence = {
                    "schema_version": 1,
                    "cid": CONTROLLER_ID,
                    "flow": flow,
                    "src_ip": anomaly["meta"]["nw_src"],
                    "dst_ip": anomaly["meta"]["nw_dst"],
                    "window_id": window_id,
                    "ts_ns": event_ts,
                    "observed_bps": float(anomaly.get("observed_bps", 0.0)),
                    "predicted_bps": float(anomaly.get("predicted_bps", 0.0)),
                    "z_score": float(anomaly.get("z_score", 0.0)),
                    "threshold": float(anomaly.get("threshold", Z_THRESHOLD)),
                    "persistence_windows": persistence,
                    "flow_specificity": 1.0,
                    "dpids": ([] if dpid is None else [dpid]),
                    "model_id": model_id,
                    "model_reliability": reliability,
                    "detection_mode": self.engine.detection_mode,
                }
                self.local_candidates[flow] = {
                    "window_id": window_id,
                    "evidence": evidence,
                }
            else:
                evidence = previous["evidence"]
                evidence["ts_ns"] = max(event_ts, int(evidence["ts_ns"]))
                if dpid is not None and dpid not in evidence["dpids"]:
                    evidence["dpids"].append(dpid)
                    evidence["dpids"].sort()
                # Maintains the strongest local view; does not sum observed rates across
                # different switches, as they may see the same packets.
                if float(anomaly.get("z_score", 0.0)) > float(evidence["z_score"]):
                    evidence["z_score"] = float(anomaly.get("z_score", 0.0))
                    evidence["threshold"] = float(anomaly.get("threshold", Z_THRESHOLD))
                    evidence["observed_bps"] = float(anomaly.get("observed_bps", 0.0))
                    evidence["predicted_bps"] = float(anomaly.get("predicted_bps", 0.0))
            self.dirty_flows.add(flow)
            agent_evidence = dict(evidence)
            agent_evidence["dpids"] = list(evidence.get("dpids", []))
        # The MCDA is authoritative at this stage. Wake its worker before calling the
        # shadow component and never let an observational failure interrupt detection,
        # consensus, or collection.
        self.wake.set()
        agentic = getattr(self.engine, "agentic", None)
        if agentic is not None:
            try:
                agentic.submit_evidence(agent_evidence)
            except Exception as exc:
                recorder = getattr(agentic, "record_error", None)
                if callable(recorder):
                    recorder("evidence submission", exc)
                else:
                    logger.error("Isolated failure in agent submission: %s", exc)
        return True

    def _run(self):
        while True:
            self.wake.wait(COLLAB_EVALUATION_INTERVAL_S)
            self.wake.clear()
            try:
                self._flush_evidence()
                self._evaluate_candidates()
            except Exception as exc:  # thread must survive transient failures
                self.errors += 1
                logger.error("Collaborative coordinator failure: %s", exc)

    def _flush_evidence(self):
        with self.lock:
            flows = list(self.dirty_flows)
            self.dirty_flows.clear()
            rows = []
            for flow in flows:
                if flow not in self.local_candidates:
                    continue
                evidence = dict(self.local_candidates[flow]["evidence"])
                evidence["dpids"] = list(evidence["dpids"])
                rows.append((flow, evidence))
        for index, (flow, evidence) in enumerate(rows):
            try:
                lease = _etcd.lease(max(1, int(math.ceil(COLLAB_EVIDENCE_TTL_S))))
                key = (f"flowpredictor/evidence/{self._flow_hash(flow)}/"
                       f"{evidence['window_id']}/{CONTROLLER_ID}")
                _etcd.put(key, json.dumps(evidence, sort_keys=True), lease=lease)
                self.evidence_published += 1
                _metric("COLLAB_EVIDENCE", f"cid={CONTROLLER_ID} flow={flow} "
                                             f"window={evidence['window_id']} "
                                             f"z={evidence['z_score']:.2f}")
            except Exception:
                with self.lock:
                    self.dirty_flows.update(row[0] for row in rows[index:])
                raise

    def _read_evidence(self, flow: str) -> List[Dict[str, Any]]:
        prefix = f"flowpredictor/evidence/{self._flow_hash(flow)}/"
        rows = []
        for raw, _metadata in _etcd.get_prefix(prefix):
            try:
                item = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
                if item.get("flow") == flow:
                    rows.append(item)
            except (AttributeError, TypeError, ValueError):
                logger.warning("Invalid collaborative evidence under %s", prefix)
        return rows

    def _evaluate_candidates(self):
        cutoff_ns = now_ns() - int(COLLAB_EVIDENCE_TTL_S * 1e9)
        with self.lock:
            stale = [flow for flow, row in self.local_candidates.items()
                     if int(row["evidence"]["ts_ns"]) < cutoff_ns]
            for flow in stale:
                self.local_candidates.pop(flow, None)
                self.dirty_flows.discard(flow)
            flows = list(self.local_candidates)

        for flow in flows:
            evaluated_ns = now_ns()
            decision = score_collaborative_evidence(
                self._read_evidence(flow),
                now_ns_value=evaluated_ns,
                expected_domains=COLLAB_EXPECTED_DOMAINS,
                min_domains=COLLAB_MIN_DOMAINS,
                weights=COLLAB_WEIGHTS,
                freshness_s=COLLAB_EVIDENCE_TTL_S,
                persistence_windows=COLLAB_PERSISTENCE_WINDOWS,
                rate_ratio_max=COLLAB_RATE_RATIO_MAX,
                suspect_threshold=COLLAB_SUSPECT_THRESHOLD,
                alert_threshold=COLLAB_ALERT_THRESHOLD,
                decision_threshold=COLLAB_DECISION_THRESHOLD,
            )
            decision.update({"flow": flow, "evaluated_ns": evaluated_ns})
            if decision["decision"] == "MITIGATE":
                if AGENTIC_ENABLED and AGENTIC_MODE == "authority-live":
                    # The MCDA remains an independent comparator but cannot dispute
                    # claim nor access the data plane when authority belongs to agents.
                    decision["claim"] = None
                    decision["mitigation"] = {
                        "attempted": False,
                        "executed": False,
                        "owner": "agentic",
                        "reason": "Observational MCDA in authority-live mode",
                    }
                else:
                    claim = self._claim_mitigation(flow, decision)
                    decision["claim"] = claim
                    if claim.get("won"):
                        previous_action = self.mitigation_results.get(flow)
                        if (previous_action is None
                                or previous_action.get("claimed_ns") != claim.get("claimed_ns")):
                            result = self.engine.mitigate_collaborative(flow, decision)
                            previous_action = {
                                "claimed_ns": claim.get("claimed_ns"),
                                "result": result,
                            }
                            self.mitigation_results[flow] = previous_action
                        decision["mitigation"] = previous_action["result"]
                    else:
                        decision["mitigation"] = {
                            "attempted": False,
                            "executed": False,
                            "reason": ("decision executed by coordinator "
                                       f"{claim.get('coordinator', 'unknown')}"),
                        }

            with self.lock:
                # evaluated_ns marks the start of evaluation. published_ns marks when
                # the result became visible to comparators.
                decision["published_ns"] = now_ns()
                previous_state = self.last_logged_state.get(flow)
                self.decisions[flow] = decision
                decision_key = (
                    decision.get("decision"),
                    tuple(decision.get("window_ids", [])),
                )
                if self.last_decision_key.get(flow) != decision_key:
                    event = json.loads(json.dumps(decision))
                    windows = ",".join(
                        str(value) for value in decision.get("window_ids", [])
                    ) or "none"
                    event["event_id"] = (
                        f"mcda:{CONTROLLER_ID}:{flow}:{windows}:"
                        f"{decision.get('decision')}:{decision.get('evaluated_ns')}"
                    )
                    self.decision_events.append(event)
                    self.last_decision_key[flow] = decision_key
                if previous_state != decision["decision"]:
                    self.last_logged_state[flow] = decision["decision"]
                    _metric("COLLAB_DECISION", f"flow={flow} decision={decision['decision']} "
                                                f"score={decision['score']:.3f} "
                                                f"domains={decision['confirming_domains']}")
            self.engine.apply_collaborative_decision(flow, decision)

    def _claim_mitigation(self, flow: str, decision: Dict[str, Any]) -> Dict[str, Any]:
        current = self.claims.get(flow)
        current_ns = now_ns()
        if current is not None and current_ns < int(current.get("expires_ns", 0)):
            return dict(current)

        key = f"flowpredictor/mitigation-claim/{self._flow_hash(flow)}"
        ttl = max(1, int(math.ceil(COLLAB_CLAIM_TTL_S)))
        payload = {
            "flow": flow,
            "coordinator": CONTROLLER_ID,
            "claimed_ns": current_ns,
            "score": decision["score"],
            "confirming_domains": decision["confirming_domains"],
        }
        try:
            lease = _etcd.lease(ttl)
            won, _responses = _etcd.transaction(
                compare=[_etcd.transactions.version(key) == 0],
                success=[_etcd.transactions.put(
                    key, json.dumps(payload, sort_keys=True), lease.id
                )],
                failure=[],
            )
            if won:
                self.claim_leases[flow] = lease
                claim = {
                    "won": True,
                    "coordinator": CONTROLLER_ID,
                    "claimed_ns": current_ns,
                    "key": key,
                    "expires_ns": current_ns + ttl * 1_000_000_000,
                    "degraded": False,
                }
                self.claims_won += 1
            else:
                raw, _metadata = _etcd.get(key)
                owner = json.loads(raw.decode("utf-8")) if raw else {}
                claimed_ns = int(owner.get("claimed_ns", current_ns))
                claim = {
                    "won": False,
                    "coordinator": owner.get("coordinator", "unknown"),
                    "claimed_ns": claimed_ns,
                    "key": key,
                    "expires_ns": claimed_ns + ttl * 1_000_000_000,
                    "degraded": False,
                }
                self.claims_lost += 1
        except Exception as exc:
            # If the transaction fails but evidence reading succeeds, a deterministic
            # election preserves degraded mode without double action.
            coordinator = min(decision["confirming_domains"])
            claim = {
                "won": coordinator == CONTROLLER_ID,
                "coordinator": coordinator,
                "claimed_ns": current_ns,
                "key": key,
                "expires_ns": current_ns + ttl * 1_000_000_000,
                "degraded": True,
                "error": str(exc),
            }
            logger.error("Claim ETCD failed for %s; deterministic coordinator=%s: %s",
                         flow, coordinator, exc)

        self.claims[flow] = claim
        _metric("COLLAB_CLAIM", f"flow={flow} coordinator={claim['coordinator']} "
                                 f"won={claim['won']} degraded={claim['degraded']}")
        return dict(claim)

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            decisions = sorted(
                self.decisions.values(),
                key=lambda row: int(row.get("evaluated_ns", 0)),
                reverse=True,
            )[:50]
            return {
                "requested": COLLABORATION_ENABLED,
                "active": True,
                "cid": CONTROLLER_ID,
                "uptime_s": round((now_ns() - self.started_ns) / 1e9, 1),
                "local_candidates": len(self.local_candidates),
                "evidence_published": self.evidence_published,
                "claims_won": self.claims_won,
                "claims_lost": self.claims_lost,
                "errors": self.errors,
                "config": {
                    "expected_domains": COLLAB_EXPECTED_DOMAINS,
                    "min_domains": COLLAB_MIN_DOMAINS,
                    "window_s": COLLAB_WINDOW_S,
                    "evidence_ttl_s": COLLAB_EVIDENCE_TTL_S,
                    "claim_ttl_s": COLLAB_CLAIM_TTL_S,
                    "persistence_windows": COLLAB_PERSISTENCE_WINDOWS,
                    "suspect_threshold": COLLAB_SUSPECT_THRESHOLD,
                    "alert_threshold": COLLAB_ALERT_THRESHOLD,
                    "decision_threshold": COLLAB_DECISION_THRESHOLD,
                    "weights": COLLAB_WEIGHTS,
                },
                "decisions": decisions,
                "decision_events": list(reversed(self.decision_events)),
            }


# =====================================================================
# 6) MOTOR — orchestrates series, anomalies, mitigation, feedback, and ETCD
# =====================================================================
class PredictorEngine:
    def __init__(self, offline_model: Optional[OfflineModel] = None):
        self.series: Dict[str, SeriesState] = {}
        self.anomalies: deque = deque(maxlen=500)
        self.lock = threading.RLock()
        self.mitigator = Mitigator()
        self.offline_model = offline_model
        self.detection_mode = "offline" if offline_model else "adaptive"
        self.feedback_stats = {"true_positive": 0, "false_positive": 0}
        self.active_anomaly_events: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.anomalies_suppressed = 0
        self.started_ns = now_ns()
        self.collaboration = (CollaborativeDecisionManager(self)
                              if COLLABORATION_ENABLED and _etcd is not None else None)
        self.agentic = (AgenticShadowManager(self)
                        if (AGENTIC_ENABLED
                            and AGENTIC_MODE in {
                                "shadow", "authority-dry-run", "authority-live"
                            }
                            and self.collaboration is not None)
                        else None)
        if COLLABORATION_ENABLED and self.collaboration is None:
            logger.error("Collaboration requested without ETCD; keeping local decision as fallback")
        if AGENTIC_ENABLED and self.agentic is None:
            logger.error("Agent requested without collaboration/ETCD; shadow mode unavailable")

    # ---- ingestion (called by Collector) ----
    def ingest(self, key: str, meta: Dict[str, Any], byte_count: int, ts: float,
               packet_count: Optional[int] = None):
        with self.lock:
            s = self.series.get(key)
            if s is None:
                s = SeriesState(key, meta, self.offline_model)
                self.series[key] = s
            anomaly = s.ingest(byte_count, ts, packet_count=packet_count)
        if anomaly:
            self.register_anomaly(anomaly, mitigable=True)

    # ---- registration + autonomous response ----
    def register_anomaly(self, anomaly: Dict[str, Any], mitigable: bool) -> bool:
        """Records a new event or aggregates a repetition into the active event.

        The statistical decision continues to be executed across all samples. Only the
        event, log, and mitigation are deduplicated, avoiding alert storm during a sustained attack.
        """
        collaborative_candidate = (
            mitigable and self.collaboration is not None
            and canonical_flow_key(anomaly) is not None
        )
        event_key = (str(anomaly["kind"]), str(anomaly["key"]))
        event_ts = int(anomaly["ts_detect_ns"])
        with self.lock:
            previous = self.active_anomaly_events.get(event_key)
            event_age_ns = (None if previous is None else
                            event_ts - int(previous["last_seen_ns"]))
            if (previous is not None
                    and 0 <= event_age_ns <= EVENT_COOLDOWN_S * 1e9):
                previous["last_seen_ns"] = event_ts
                previous["suppressed_count"] += 1
                self.anomalies_suppressed += 1

                if "observed_bps" in anomaly:
                    observed = anomaly["observed_bps"]
                    previous["latest_observed_bps"] = observed
                    peak = previous.get("peak_observed_bps", observed)
                    previous["peak_observed_bps"] = (
                        max(peak, observed) if anomaly["kind"] == "THROUGHPUT_SPIKE"
                        else min(peak, observed)
                    )
                if "observed_flows" in anomaly:
                    observed_flows = anomaly["observed_flows"]
                    previous["latest_observed_flows"] = observed_flows
                    previous["peak_observed_flows"] = max(
                        previous.get("peak_observed_flows", observed_flows),
                        observed_flows,
                    )
                if "z_score" in anomaly:
                    z_score = anomaly["z_score"]
                    previous["latest_z_score"] = z_score
                    if abs(z_score) > abs(previous.get("peak_z_score", z_score)):
                        previous["peak_z_score"] = z_score

                suppressed_count = previous["suppressed_count"]
                original_id = previous["anomaly_id"]
            else:
                anomaly["first_seen_ns"] = event_ts
                anomaly["last_seen_ns"] = event_ts
                anomaly["suppressed_count"] = 0
                if "observed_bps" in anomaly:
                    anomaly["peak_observed_bps"] = anomaly["observed_bps"]
                if "observed_flows" in anomaly:
                    anomaly["peak_observed_flows"] = anomaly["observed_flows"]
                if "z_score" in anomaly:
                    anomaly["peak_z_score"] = anomaly["z_score"]
                self.active_anomaly_events[event_key] = anomaly
                previous = None

        if previous is not None:
            if collaborative_candidate:
                self.collaboration.submit(anomaly)
            # Confirms the first aggregation and then in batches of ten; the counter and
            # the API event are updated on every sample without polluting logs/ETCD.
            if suppressed_count == 1 or suppressed_count % 10 == 0:
                _metric("ANOMALY_SUPPRESS", f"kind={event_key[0]} key={event_key[1]} "
                                            f"original_id={original_id} "
                                            f"count={suppressed_count} ts_ns={event_ts}")
                self._publish_etcd()
            return False

        _metric("ANOMALY_DETECT", f"id={anomaly['anomaly_id']} kind={anomaly['kind']} "
                                  f"key={anomaly['key']} ts_ns={anomaly['ts_detect_ns']}")
        if collaborative_candidate:
            anomaly["mitigation"] = {
                "attempted": False,
                "executed": False,
                "reason": "awaiting collaborative decision",
            }
        else:
            anomaly["mitigation"] = (
                self.mitigator.maybe_mitigate(anomaly)
                if mitigable else {"attempted": False, "reason": "unmitigable"}
            )
        with self.lock:
            self.anomalies.appendleft(anomaly)
        if collaborative_candidate:
            self.collaboration.submit(anomaly)
        self._publish_etcd()
        return True

    def mitigate_collaborative(self, flow: str,
                               decision: Dict[str, Any]) -> Dict[str, Any]:
        """Executes the action only after this domain wins the global claim."""
        with self.lock:
            target = next((item for item in self.anomalies
                           if canonical_flow_key(item) == flow), None)
        if target is None:
            return {
                "attempted": False,
                "executed": False,
                "reason": "local event not found for collaborative flow",
            }
        result = self.mitigator.maybe_mitigate(target)
        with self.lock:
            for item in self.anomalies:
                if canonical_flow_key(item) == flow:
                    item["mitigation"] = result
        _metric("COLLAB_MITIGATION", f"flow={flow} score={decision['score']:.3f} "
                                      f"attempted={result.get('attempted')} "
                                      f"executed={result.get('executed')}")
        return result

    def mitigate_agentic(self, flow: str,
                         decision: Dict[str, Any]) -> Dict[str, Any]:
        """The sole boundary connecting authority-live to FlowBlocker."""
        authority = decision.get("authority") or {}
        claim = authority.get("claim") or {}
        authorization = authority.get("authorization") or {}
        if not (AGENTIC_ENABLED and AGENTIC_MODE == "authority-live"
                and AGENTIC_LIVE_ACTUATION and AUTO_MITIGATE and not DRY_RUN):
            return {
                "attempted": False,
                "executed": False,
                "reason": "authority-live is not fully enabled",
            }
        if (authority.get("authorized") is not True
                or authorization.get("authorized") is not True
                or authorization.get("flow") != flow
                or claim.get("won") is not True
                or claim.get("degraded") is True
                or claim.get("coordinator") != CONTROLLER_ID):
            return {
                "attempted": False,
                "executed": False,
                "reason": "gate/claim agentic does not authorize local action",
            }
        with self.lock:
            target = next((item for item in self.anomalies
                           if canonical_flow_key(item) == flow), None)
        if target is None:
            return {
                "attempted": False,
                "executed": False,
                "reason": "local event not found for authority-live",
            }
        result = self.mitigator.maybe_mitigate(target)
        with self.lock:
            for item in self.anomalies:
                if canonical_flow_key(item) == flow:
                    item["mitigation"] = result
        _metric(
            "AGENT_MITIGATION_APPLY",
            f"flow={flow} coordinator={CONTROLLER_ID} "
            f"attempted={result.get('attempted')} executed={result.get('executed')}",
        )
        return result

    def apply_collaborative_decision(self, flow: str,
                                     decision: Dict[str, Any]) -> None:
        """Attaches justification MCDA to corresponding local events."""
        with self.lock:
            for item in self.anomalies:
                if canonical_flow_key(item) == flow:
                    item["collaboration"] = decision
                    if ("mitigation" in decision
                            and not (AGENTIC_ENABLED
                                     and AGENTIC_MODE == "authority-live")):
                        item["mitigation"] = decision["mitigation"]

    def apply_agentic_decision(self, flow: str,
                               decision: Dict[str, Any]) -> None:
        """Attaches the agent decision to the event without altering its mitigation."""
        decision_windows = {
            int(value) for value in decision.get("window_ids", [])
        }
        if not decision_windows:
            return
        window_ns = max(1, int(COLLAB_WINDOW_S * 1e9))
        with self.lock:
            for item in self.anomalies:
                event_start_ns = int(
                    item.get("first_seen_ns", item.get("ts_detect_ns", 0))
                )
                event_end_ns = int(
                    item.get("last_seen_ns", item.get("ts_detect_ns", 0))
                )
                first_window = event_start_ns // window_ns
                last_window = event_end_ns // window_ns
                same_episode = any(
                    first_window <= value <= last_window
                    for value in decision_windows
                )
                if (canonical_flow_key(item) == flow
                        and same_episode):
                    item["agentic"] = decision
                    if AGENTIC_MODE == "shadow":
                        item["agentic_shadow"] = decision
                    else:
                        item["agentic_authority_dry_run"] = decision

    def collaboration_snapshot(self) -> Dict[str, Any]:
        if self.collaboration is not None:
            return self.collaboration.snapshot()
        return {
            "requested": COLLABORATION_ENABLED,
            "active": False,
            "reason": ("disabled by configuration" if not COLLABORATION_ENABLED
                       else "ETCD unavailable; local decision active"),
            "cid": CONTROLLER_ID,
            "decisions": [],
        }

    def agentic_snapshot(self) -> Dict[str, Any]:
        if self.agentic is not None:
            return self.agentic.snapshot()
        if not AGENTIC_ENABLED:
            reason = "disabled by configuration"
        elif _etcd is None:
            reason = "ETCD unavailable"
        elif not COLLABORATION_ENABLED:
            reason = "collaboration MCDA disabled"
        else:
            reason = "agent unavailable"
        return {
            "requested": AGENTIC_ENABLED,
            "active": False,
            "mode": AGENTIC_MODE,
            "authoritative": AGENTIC_MODE in {
                "authority-dry-run", "authority-live"
            },
            "actuation_enabled": False,
            "cid": CONTROLLER_ID,
            "reason": reason,
            "waiting_events": 0,
            "expired_proposals": 0,
            "proposals": [],
            "decisions": [],
            "decision_events": [],
        }

    # ---- feedback loop: adjusts sensitivity of affected series ----
    def apply_feedback(self, anomaly_id: str, verdict: str) -> Dict[str, Any]:
        """
        false_positive -> increases threshold on affected side (less sensitive)
        true_positive  -> slightly reduces series threshold (more sensitive)
        Multiplicative adjustment with mode-specific detection limits.
        """
        with self.lock:
            target = next((a for a in self.anomalies if a["anomaly_id"] == anomaly_id), None)
            if target is None:
                return {"ok": False, "error": "anomaly_id not found"}
            self.feedback_stats[verdict] = self.feedback_stats.get(verdict, 0) + 1

            factor = 1.25 if verdict == "false_positive" else 0.95
            key = target["key"]
            s = self.series.get(key)
            if s:
                lower, upper = ((1.0, 20.0) if s.detection_mode == "offline"
                                else (2.5, 10.0))
                threshold_attr = ("drop_z_threshold"
                                  if target.get("kind") == "THROUGHPUT_DROP"
                                  else "z_threshold")
                current = getattr(s.detector, threshold_attr)
                new_thr = min(upper, max(lower, current * factor))
                setattr(s.detector, threshold_attr, new_thr)
            else:
                new_thr = None
                threshold_attr = None
            target["feedback"] = verdict

        _metric("FEEDBACK", f"anomaly={anomaly_id} verdict={verdict} "
                            f"threshold_kind={threshold_attr} new_threshold={new_thr} "
                            f"ts_ns={now_ns()}")
        return {"ok": True, "anomaly_id": anomaly_id, "verdict": verdict,
                "threshold_kind": threshold_attr, "new_threshold": new_thr}

    # ---- API and ETCD snapshots ----
    def snapshot_predictions(self, top: int = 50) -> List[Dict[str, Any]]:
        with self.lock:
            rows = [{
                "key": s.key, "meta": s.meta,
                "observed_bps": round(s.rate_bps, 1),
                "observed_pps": round(s.rate_pps, 1),
                "avg_packet_bytes": round(s.avg_packet_bytes, 1),
                "predicted_next_bps": round(s.predictor.predict(1), 1),
                "predicted_5step_bps": round(s.predictor.predict(5), 1),
                "trend_bps": round(s.predictor.trend_bps, 1),
                "samples": s.predictor.n,
                "idle_samples": s.idle_samples,
                "z_threshold": s.detector.z_threshold,
                "spike_z_threshold": s.detector.z_threshold,
                "drop_z_threshold": s.detector.drop_z_threshold,
                "detector_ready": s.detector.ready,
                "detection_mode": s.detection_mode,
            } for s in self.series.values()]
        rows.sort(key=lambda r: r["observed_bps"], reverse=True)
        return rows[:top]

    def _publish_etcd(self):
        if not _etcd:
            return
        try:
            state = {
                "cid": CONTROLLER_ID,
                "ts_ns": now_ns(),
                "n_series": len(self.series),
                "detection_mode": self.detection_mode,
                "recent_anomalies": list(self.anomalies)[:20],
                "anomalies_suppressed": self.anomalies_suppressed,
                "feedback_stats": self.feedback_stats,
                "collaboration": {
                    "requested": COLLABORATION_ENABLED,
                    "active": self.collaboration is not None,
                },
                "agentic": {
                    "requested": AGENTIC_ENABLED,
                    "active": self.agentic is not None,
                    "mode": AGENTIC_MODE,
                    "actuation_enabled": False,
                },
            }
            _etcd.put(f"flowpredictor/state/{CONTROLLER_ID}", json.dumps(state, default=str))
            _metric("ETCD_WRITE", f"cid={CONTROLLER_ID} key=flowpredictor/state/{CONTROLLER_ID} "
                                  f"ts_write_ns={now_ns()}")
        except Exception as e:
            logger.error(f"Failed to publish state in ETCD: {e}")


# =====================================================================
# 7) API REST (Flask) — same pattern as other services
# =====================================================================
app = Flask(__name__)
engine = PredictorEngine(_offline_model)
collector = Collector(engine)


@app.route("/")
def index():
    return f"FlowPredictor Service is running on Controller {CONTROLLER_ID}"


@app.route("/predictor/status", methods=["GET"])
def status():
    collaboration = engine.collaboration_snapshot()
    agentic = engine.agentic_snapshot()
    with engine.lock:
        return jsonify({
            "cid": CONTROLLER_ID,
            "uptime_s": round((now_ns() - engine.started_ns) / 1e9, 1),
            "series_tracked": len(engine.series),
            "anomalies_recorded": len(engine.anomalies),
            "anomalies_suppressed": engine.anomalies_suppressed,
            "feedback_stats": engine.feedback_stats,
            "model": model_status_payload(),
            "collaboration": {
                "requested": collaboration["requested"],
                "active": collaboration["active"],
                "reason": collaboration.get("reason"),
                "local_candidates": collaboration.get("local_candidates", 0),
                "claims_won": collaboration.get("claims_won", 0),
                "claims_lost": collaboration.get("claims_lost", 0),
                "errors": collaboration.get("errors", 0),
            },
            "agentic": {
                "requested": agentic["requested"],
                "active": agentic["active"],
                "mode": agentic.get("mode"),
                "authoritative": agentic.get("authoritative", False),
                "actuation_enabled": agentic.get("actuation_enabled", False),
                "reason": agentic.get("reason"),
                "proposals_published": agentic.get("proposals_published", 0),
                "agreements": agentic.get("agreements", 0),
                "disagreements": agentic.get("disagreements", 0),
                "authorizations": agentic.get("authorizations", 0),
                "authority_denials": agentic.get("authority_denials", 0),
                "claims_won": agentic.get("claims_won", 0),
                "claims_lost": agentic.get("claims_lost", 0),
                "live_attempts": agentic.get("live_attempts", 0),
                "live_executions": agentic.get("live_executions", 0),
                "live_failures": agentic.get("live_failures", 0),
                "errors": agentic.get("errors", 0),
            },
            "config": {
                "poll_interval_s": POLL_INTERVAL_S,
                "z_threshold_default": Z_THRESHOLD,
                "spike_z_threshold_default": Z_THRESHOLD,
                "warmup_samples_fallback": WARMUP_SAMPLES,
                "flow_surge_warmup_samples": FLOW_SURGE_WARMUP,
                "min_rate_bps": MIN_RATE_BPS,
                "flow_idle_reset_samples": FLOW_IDLE_RESET_SAMPLES,
                "auto_mitigate": AUTO_MITIGATE,
                "dry_run": DRY_RUN,
                "cooldown_s": COOLDOWN_S,
                "event_cooldown_s": EVENT_COOLDOWN_S,
                "online_model_adaptation": ONLINE_MODEL_ADAPTATION,
                "whitelist": sorted(WHITELIST_IPS),
                "etcd_enabled": _etcd is not None,
                "collaboration_enabled": COLLABORATION_ENABLED,
                "collaboration_active": engine.collaboration is not None,
                "agentic_enabled": AGENTIC_ENABLED,
                "agentic_shadow": AGENTIC_SHADOW,
                "agentic_mode": AGENTIC_MODE,
                "agentic_active": engine.agentic is not None,
                "agentic_live_actuation_opt_in": AGENTIC_LIVE_ACTUATION,
                "qos_telemetry_enabled": QOS_TELEMETRY_ENABLED,
                "qos_configured_ports": (
                    0 if _qos_telemetry is None
                    else _qos_telemetry.status()["configured_ports"]
                ),
            },
        }), 200


def model_status_payload() -> Dict[str, Any]:
    if _offline_model:
        payload = _offline_model.status()
        payload["online_adaptation"] = ONLINE_MODEL_ADAPTATION
        return payload
    return {
        "loaded": False,
        "mode": "adaptive",
        "warmup_samples": WARMUP_SAMPLES,
        "load_error": _offline_model_error,
    }


@app.route("/predictor/model", methods=["GET"])
def model_status():
    return jsonify(model_status_payload()), 200


@app.route("/predictor/predictions", methods=["GET"])
def predictions():
    top = int(request.args.get("top", 50))
    return jsonify({"cid": CONTROLLER_ID, "predictions": engine.snapshot_predictions(top)}), 200


@app.route("/predictor/predictions/<path:key>", methods=["GET"])
def prediction_detail(key: str):
    with engine.lock:
        s = engine.series.get(key)
        if not s:
            return jsonify({"error": f"series '{key}' not found"}), 404
        return jsonify({
            "key": s.key, "meta": s.meta,
            "observed_bps": s.rate_bps,
            "detection_mode": s.detection_mode,
            "detector_ready": s.detector.ready,
            "idle_samples": s.idle_samples,
            "model_residual": s.model_residual,
            "forecast": {f"h{h}": round(s.predictor.predict(h), 1) for h in (1, 3, 5, 10)},
            "history": [{"ts": t, "observed": o, "predicted": p} for t, o, p in s.history],
        }), 200


@app.route("/predictor/anomalies", methods=["GET"])
def anomalies():
    limit = int(request.args.get("limit", 50))
    with engine.lock:
        return jsonify({"cid": CONTROLLER_ID,
                        "anomalies": list(engine.anomalies)[:limit]}), 200


@app.route("/predictor/collaboration", methods=["GET"])
def collaboration_status():
    """State, criteria, and recent decisions of multi-domain consensus."""
    return jsonify(engine.collaboration_snapshot()), 200


@app.route("/predictor/agent", methods=["GET"])
def agentic_status():
    """State, proposals, dry-run authority, and agent decisions."""
    return jsonify(engine.agentic_snapshot()), 200


@app.route("/predictor/export/status", methods=["GET"])
def export_status():
    """Statistics on prediction history persistence."""
    if _exporter is None:
        return jsonify({"enabled": False, "directory": EXPORT_DIR,
                        "files": 0, "records_written": 0}), 200
    return jsonify(_exporter.status()), 200


@app.route("/predictor/qos", methods=["GET"])
def qos_status():
    """Read-only state of utilization dataset collection."""
    if _qos_telemetry is None:
        return jsonify({
            "enabled": False,
            "directory": QOS_DATASET_DIR,
            "configured_ports": 0,
            "latest": [],
        }), 200
    return jsonify(_qos_telemetry.status()), 200


@app.route("/predictor/feedback", methods=["POST"])
def feedback():
    try:
        payload = request.get_json(force=True)
    except Exception:
        return jsonify({"error": "invalid JSON"}), 400
    anomaly_id = (payload or {}).get("anomaly_id")
    verdict = (payload or {}).get("verdict")
    if not anomaly_id or verdict not in ("true_positive", "false_positive"):
        return jsonify({"error": "requires anomaly_id and verdict "
                                 "('true_positive'|'false_positive')"}), 400
    result = engine.apply_feedback(anomaly_id, verdict)
    return jsonify(result), (200 if result.get("ok") else 404)


@app.route("/predictor/config", methods=["POST"])
def update_config():
    """Runtime adjustment of safe parameters (no restart)."""
    global AUTO_MITIGATE, DRY_RUN, MIN_RATE_BPS, COOLDOWN_S, EVENT_COOLDOWN_S
    payload = request.get_json(force=True, silent=True) or {}
    try:
        requested_event_cooldown = (float(payload["event_cooldown_s"])
                                    if "event_cooldown_s" in payload else None)
    except (TypeError, ValueError):
        return jsonify({"error": "event_cooldown_s must be numeric"}), 400
    if (requested_event_cooldown is not None
            and (not math.isfinite(requested_event_cooldown)
                 or requested_event_cooldown < 0.0)):
        return jsonify({"error": "event_cooldown_s must be non-negative and finite"}), 400
    changed = {}
    if "auto_mitigate" in payload:
        AUTO_MITIGATE = bool(payload["auto_mitigate"]); changed["auto_mitigate"] = AUTO_MITIGATE
    if "dry_run" in payload:
        requested_dry_run = bool(payload["dry_run"])
        if AGENTIC_MODE == "authority-dry-run" and not requested_dry_run:
            return jsonify({
                "error": "authority-dry-run prevents disabling dry_run at runtime"
            }), 400
        DRY_RUN = requested_dry_run; changed["dry_run"] = DRY_RUN
    if "min_rate_bps" in payload:
        MIN_RATE_BPS = float(payload["min_rate_bps"]); changed["min_rate_bps"] = MIN_RATE_BPS
    if "cooldown_s" in payload:
        COOLDOWN_S = float(payload["cooldown_s"]); changed["cooldown_s"] = COOLDOWN_S
    if requested_event_cooldown is not None:
        EVENT_COOLDOWN_S = requested_event_cooldown
        changed["event_cooldown_s"] = EVENT_COOLDOWN_S
    _metric("CONFIG_UPDATE", f"cid={CONTROLLER_ID} changed={changed} ts_ns={now_ns()}")
    return jsonify({"ok": True, "changed": changed}), 200


# ---------------- Main ----------------
if __name__ == "__main__":
    logger.info(f"FlowPredictor iniciando (cid={CONTROLLER_ID}, Ryu={RYU_BASE_URL}, "
                f"FlowBlocker={FLOWBLOCKER_URL}, detection_mode={engine.detection_mode}, "
                f"auto_mitigate={AUTO_MITIGATE}, dry_run={DRY_RUN}, "
                f"collaboration_active={engine.collaboration is not None}, "
                f"agentic_active={engine.agentic is not None}, "
                f"agentic_mode={AGENTIC_MODE})")
    collector.start()
    app.run(host="0.0.0.0", port=PORT, debug=False)
