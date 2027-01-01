"""Replay public conformance/vectors.json against Stone Chisel runtime gates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from stonechisel.audit import scan_asi06_injection
from stonechisel.commons._policy import calibrate
from stonechisel.models import CalibrationTrial, QidAttribute
from stonechisel.privacy import compute_qid_risk, scrub_text

_VECTORS_PATH = Path(__file__).resolve().parent.parent / "conformance" / "vectors.json"


def test_public_conformance_vectors() -> None:
    data = json.loads(_VECTORS_PATH.read_text(encoding="utf-8"))

    for sample in data["asi06_malicious"]:
        assert scan_asi06_injection(sample), f"Missed malicious conformance vector: {sample!r}"

    for sample in data["asi06_benign"]:
        assert scan_asi06_injection(sample) == [], f"False positive on benign vector: {sample!r}"

    for case in data["scrubber"]:
        scrubbed = scrub_text(case["input"])
        for leak in case["forbidden"]:
            assert leak not in scrubbed
        assert scrub_text(scrubbed) == scrubbed

    for case in data["calibration"]:
        trials: list[CalibrationTrial] = []
        idx = 0
        for outcome, count in (
            ("win", case["wins"]),
            ("loss", case["losses"]),
            ("tie", case["ties"]),
        ):
            for _ in range(count):
                idx += 1
                trials.append(
                    CalibrationTrial(
                        task_id=f"c-{idx}",
                        outcome=outcome,
                        harm=False,
                        evidence_sha256=f"{idx:064x}",
                    )
                )
        for _ in range(case["harms"]):
            idx += 1
            trials.append(
                CalibrationTrial(
                    task_id=f"h-{idx}", outcome="win", harm=True, evidence_sha256=f"{idx:064x}"
                )
            )
        att = calibrate("0" * 64, trials, case["min_trials"])
        assert att.status == case["expected_status"]

    for case in data["qid_composition"]:
        attrs = [QidAttribute.model_validate(a) for a in case["attributes"]]
        score, _ = compute_qid_risk(attrs)
        assert score == pytest.approx(case["expected_score"])
