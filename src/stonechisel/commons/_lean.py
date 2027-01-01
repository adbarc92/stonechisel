"""Optional, offline cross-check of the two exact gates in proofs/Main.lean."""

from __future__ import annotations

import os
import shutil
import subprocess
from fractions import Fraction
from pathlib import Path
from typing import Literal

from stonechisel.models import CalibrationAttestation, LeanCheckResult


def find_pcc_check_binary(explicit: Path | None = None) -> Path | None:
    """An explicit choice is authoritative, including when it is absent."""
    if explicit is not None:
        return explicit.absolute() if explicit.is_file() else None
    configured = os.environ.get("STONECHISEL_PCC_CHECK")
    if configured:
        return find_pcc_check_binary(Path(configured))
    if installed := shutil.which("pcc-check"):
        return Path(installed).absolute()
    build = Path(__file__).resolve().parents[3] / "proofs" / ".lake" / "build" / "bin"
    for name in ("pcc-check.exe", "pcc-check"):
        if (build / name).is_file():
            return build / name
    return None


def _gate(
    binary: Path, command: str, options: dict[str, Fraction | int]
) -> Literal["admit", "reject", "error"]:
    args = [str(binary), command]
    for name, value in options.items():
        args.extend((f"--{name}", str(value)))
    try:
        result = subprocess.run(
            args, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return "error"
    match result.returncode, result.stdout.strip():
        case 0, b"ADMIT":
            return "admit"
        case 1, b"REJECT":
            return "reject"
        case _:
            return "error"


def verify_calibration_with_lean(
    calibration: CalibrationAttestation, *, binary: Path | None = None
) -> LeanCheckResult:
    """Compare Lean with Python's replayed wealth, independent of the minimum trial rule."""
    path = find_pcc_check_binary(binary)
    if path is None:
        return LeanCheckResult(detail="pcc-check unavailable")
    result = LeanCheckResult(available=True, binary_path=str(path))
    c = calibration
    try:
        alpha_gain, alpha_harm = Fraction(c.alpha_gain), Fraction(c.alpha_harm)
        gain = Fraction(c.gain_wealth_num, c.gain_wealth_den) >= 1 / alpha_gain
        harm = Fraction(c.harm_wealth_num, c.harm_wealth_den) >= 1 / alpha_harm
        result.gain_verdict = _gate(
            path,
            "bet",
            {
                "alpha": alpha_gain,
                "delta": Fraction(c.delta_gain),
                "lambda": Fraction(c.lambda_bet),
                "wins": c.wins,
                "losses": c.losses,
                "ties": c.ties,
            },
        )
        result.harm_verdict = _gate(
            path,
            "harm",
            {
                "alpha": alpha_harm,
                "rho": Fraction(c.rho_harm),
                "harms": c.harms,
                "total": c.wins + c.losses + c.ties,
            },
        )
    except (ValueError, ArithmeticError):
        result.detail = "Invalid calibration parameters"
        return result
    result.verified = result.gain_verdict == (
        "admit" if gain else "reject"
    ) and result.harm_verdict == ("admit" if harm else "reject")
    result.detail = f"pcc-check bet={result.gain_verdict}, harm={result.harm_verdict}"
    return result
