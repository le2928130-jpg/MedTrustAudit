"""Data integrity manifest (SHA-256) and pluggable WatermarkVerifier interface."""

from __future__ import annotations

import abc
import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class WatermarkResult:
    status: str  # "pending_integration" | "verified" | "tampered" | "error"
    verifier_name: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "verifier_name": self.verifier_name,
            "message": self.message,
            "details": self.details,
        }


class WatermarkVerifier(abc.ABC):
    """Abstract plugin interface for future cryptographic/statistical watermark verification."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @abc.abstractmethod
    def verify(self, data_dir: str, file_manifest: List[Dict[str, Any]]) -> WatermarkResult:
        raise NotImplementedError


class PendingWatermarkVerifier(WatermarkVerifier):
    """Default placeholder verifier used before a concrete watermark algorithm is plugged in."""

    @property
    def name(self) -> str:
        return "placeholder_watermark_verifier"

    def verify(self, data_dir: str, file_manifest: List[Dict[str, Any]]) -> WatermarkResult:
        return WatermarkResult(
            status="pending_integration",
            verifier_name=self.name,
            message="数据水印防篡改检验插件尚未接入，当前仅生成输入文件 SHA-256 指纹清单作为防篡改基础锚点。",
            details={
                "hook_interface": "engine.integrity.WatermarkVerifier",
                "files_fingerprinted": len(file_manifest),
            },
        )


def compute_sha256(file_path: str, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fp:
        while True:
            chunk = fp.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_integrity_report(
    data_dir: str,
    watermark_verifier: Optional[WatermarkVerifier] = None,
) -> Dict[str, Any]:
    """Build SHA-256 manifest for all CSV files and invoke pluggable watermark verifier."""
    verifier = watermark_verifier or PendingWatermarkVerifier()
    file_manifest: List[Dict[str, Any]] = []
    bundle_hasher = hashlib.sha256()

    target_files = sorted(
        f for f in os.listdir(data_dir)
        if f.lower().endswith(".csv") and os.path.isfile(os.path.join(data_dir, f))
    )

    for fname in target_files:
        fpath = os.path.join(data_dir, fname)
        stat = os.stat(fpath)
        sha = compute_sha256(fpath)
        file_manifest.append({
            "file_name": fname,
            "size_bytes": stat.st_size,
            "sha256": sha,
            "mtime_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        })
        bundle_hasher.update(f"{fname}:{sha}\n".encode("utf-8"))

    wm_result = verifier.verify(data_dir, file_manifest)
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "data_dir": os.path.abspath(data_dir),
        "file_count": len(file_manifest),
        "bundle_sha256": bundle_hasher.hexdigest(),
        "watermark_verification": wm_result.to_dict(),
        "file_manifest": file_manifest,
    }
