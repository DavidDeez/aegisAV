"""Layer 5: Optional local Machine Learning PE classifier (scikit-learn).

SAFETY INVARIANT:
- ML predictions NEVER set deterministic_confirmed = True.
- ML predictions ALONE can never trigger irreversible deletion or autonomous quarantine.
- They contribute advisory risk points and investigation context only.
"""

from __future__ import annotations

import json
import pickle
from pathlib import Path
from typing import Any

from aegis_engine.models import EvidenceItem
from aegis_engine.scanners.base import LayerResult, ScanContext, ScannerPlugin

try:
    import numpy as np  # type: ignore
except ImportError:
    np = None

try:
    import onnxruntime as ort  # type: ignore
except ImportError:
    ort = None

FEATURE_NAMES = [
    "num_sections",
    "max_section_entropy",
    "high_entropy_exec_sections",
    "rwx_sections",
    "num_imports",
    "num_dlls",
    "injection_api_count",
    "credential_api_count",
    "has_authenticode_dir",
    "packer_section_count",
    "log_file_size",
]


def extract_feature_vector(pe_features: dict[str, Any]) -> list[float]:
    import math

    size = max(int(pe_features.get("file_size", 0)), 1)
    return [
        float(pe_features.get("num_sections", 0)),
        float(pe_features.get("max_section_entropy", 0.0)),
        float(pe_features.get("high_entropy_exec_sections", 0)),
        float(pe_features.get("rwx_sections", 0)),
        float(pe_features.get("num_imports", 0)),
        float(pe_features.get("num_dlls", 0)),
        float(pe_features.get("injection_api_count", 0)),
        float(pe_features.get("credential_api_count", 0)),
        1.0 if pe_features.get("has_authenticode_dir") else 0.0,
        float(pe_features.get("packer_section_count", 0)),
        math.log10(size),
    ]


class MLPEClassifierScanner(ScannerPlugin):
    name = "ml_classifier"
    layer = "machine_learning"

    def __init__(self, model_dir: Path, enabled: bool = True) -> None:
        self.model_dir = model_dir
        self.enabled = enabled
        self.onnx_path = model_dir / "pe_classifier.onnx"
        self.model_path = model_dir / "pe_classifier.pkl"
        self.metrics_path = model_dir / "pe_classifier_metrics.json"
        self._onnx_session: Any = None
        self._model: Any = None
        self.runtime_backend: str = "none"
        self.metrics: dict[str, Any] = {}
        self.load_model()

    @property
    def available(self) -> bool:
        return self.enabled and np is not None and (self._onnx_session is not None or self._model is not None)

    def load_model(self) -> bool:
        self._onnx_session = None
        self._model = None
        self.runtime_backend = "none"
        if self.metrics_path.exists():
            try:
                self.metrics = json.loads(self.metrics_path.read_text(encoding="utf-8"))
            except Exception:
                self.metrics = {}
        if ort is not None and self.onnx_path.exists():
            try:
                self._onnx_session = ort.InferenceSession(
                    str(self.onnx_path), providers=["CPUExecutionProvider"]
                )
                self.runtime_backend = "onnxruntime"
                return True
            except Exception:
                self._onnx_session = None
        if self.model_path.exists():
            try:
                with open(self.model_path, "rb") as f:
                    self._model = pickle.load(f)
                self.runtime_backend = "scikit-learn"
                return True
            except Exception:
                self._model = None
        return False

    def scan(self, ctx: ScanContext) -> LayerResult:
        result = LayerResult(source=self.name)
        if not self.available or not ctx.is_pe:
            return result

        pe_features = ctx.extra.get("pe_features")
        if not isinstance(pe_features, dict):
            return result

        vec = extract_feature_vector(pe_features)
        try:
            if self._onnx_session is not None:
                arr = np.array([vec], dtype=np.float32)
                inp_name = self._onnx_session.get_inputs()[0].name
                outputs = self._onnx_session.run(None, {inp_name: arr})
                probs = outputs[1][0] if len(outputs) > 1 else outputs[0][0]
                proba = float(probs[1] if isinstance(probs, (dict, list, tuple, np.ndarray)) else probs)
            else:
                arr = np.array([vec], dtype=float)
                proba = float(self._model.predict_proba(arr)[0][1])
        except Exception:
            return result

        result.metadata = {
            "malicious_probability": round(proba, 4),
            "backend": self.runtime_backend,
            "advisory_only": True,
        }

        # Advisory scoring only: capped at 35 points so ML alone can NEVER reach CONFIRMED MALICIOUS
        if proba >= 0.80:
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="ml_pe_high_probability",
                    description=(
                        f"Local PE ML model flagged elevated anomaly probability ({proba:.1%}). "
                        "Advisory only; deterministic evidence required for automated remediation."
                    ),
                    severity_points=35,
                    confidence=round(proba * 0.75, 2),
                    details={"probability": round(proba, 4), "advisory_only": True},
                )
            )
        elif proba >= 0.60:
            result.evidence.append(
                EvidenceItem(
                    source=self.name,
                    rule_id="ml_pe_moderate_probability",
                    description=f"Local PE ML model noted moderate anomaly score ({proba:.1%}). Advisory only.",
                    severity_points=18,
                    confidence=round(proba * 0.6, 2),
                    details={"probability": round(proba, 4), "advisory_only": True},
                )
            )

        return result
