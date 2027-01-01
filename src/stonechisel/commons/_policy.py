"""Reproducible structural checks and exact-rational calibration receipts."""

from __future__ import annotations

from collections.abc import Sequence
from fractions import Fraction

from stonechisel.audit import scan_asi06_injection
from stonechisel.models import (
    CalibrationAttestation,
    CalibrationTrial,
    Compartment,
    OKFMetadata,
    PackManifest,
    PccAttestation,
)
from stonechisel.privacy import CommonsError, scrub_text
from stonechisel.store import parse_okf_document

from ._integrity import Files, canonical, content, digest, payload_root


class Manifest(PackManifest):
    turn0_broadcast: str


def calibrate(
    root: str, trials: Sequence[CalibrationTrial], minimum: int
) -> CalibrationAttestation:
    """Replay Betting.lean with the v1 parameters, never publisher-chosen odds."""
    if minimum < 0:
        raise CommonsError("Negative minimum trial count")
    result = CalibrationAttestation(pack_sha256=root, min_trials=minimum, trials=list(trials))
    delta = Fraction(result.delta_gain)
    stake = Fraction(result.lambda_bet)
    rho = Fraction(result.rho_harm)
    gain = harm = Fraction(1)
    for trial in trials:
        result.wins += trial.outcome == "win"
        result.losses += trial.outcome == "loss"
        result.ties += trial.outcome == "tie"
        result.harms += trial.harm
        advantage = {"win": 1, "tie": 0, "loss": -1}[trial.outcome]
        gain *= 1 + stake * (advantage - delta) / (1 + delta)
        harm *= (1 - int(trial.harm)) / (1 - rho)
    result.gain_wealth_num, result.gain_wealth_den = gain.as_integer_ratio()
    result.harm_wealth_num, result.harm_wealth_den = harm.as_integer_ratio()
    if not result.harms and (not trials or len(trials) < minimum):
        result.reason = "Too few trials"
    elif result.harms or gain < 1:
        result.status = "rejected"
        result.reason = "Observed harm or gain wealth below one"
    elif gain >= 1 / Fraction(result.alpha_gain):
        result.status = "admitted"
        result.reason = "Gain threshold reached without harm"
    else:
        result.reason = "Gain threshold not reached"
    return result


def pages(files: Files) -> dict[str, tuple[OKFMetadata, str]]:
    return {
        name: parse_okf_document(
            data.decode(), fallback_id="", default_compartment=Compartment.UNCLASSIFIED
        )
        for name, data in sorted(files.items())
        if name.startswith("pages/")
    }


def page_has_injection(meta: OKFMetadata, body: str) -> bool:
    """Check decoded frontmatter too, since YAML can escape or fold directives."""
    return any(
        scan_asi06_injection(text)
        for text in (meta.title, body, meta.id, meta.type, meta.license or "", *meta.tags)
    )


def attest(files: Files, manifest: Manifest, max_bytes: int) -> PccAttestation:
    """Recompute predicates over the same snapshot whose bytes will be signed or consumed."""
    parsed = pages(files)
    docs = [meta for meta, _ in parsed.values()]
    actual = sum(map(len, content(files).values()))
    policy = {
        "schema": "stonechisel.policy.v1",
        "compartment": Compartment.WORK,
        "tag": manifest.scope,
        "published": True,
        "turn0_broadcast": "disabled_silent",
        "max_bytes": max_bytes,
        "allow_git": False,
        "allow_raw_pii": False,
        "allow_asi06_injection": False,
        "dependencies_locked": True,
    }
    predicates = {
        "authorized_only": bool(docs)
        and all(
            m.id and m.compartment == Compartment.WORK and manifest.scope in m.tags for m in docs
        ),
        "published_only": all(m.published for m in docs),
        "no_asi06_injection": not scan_asi06_injection(files["index.md"].decode())
        and not any(page_has_injection(meta, body) for meta, body in parsed.values()),
        "dependencies_locked": files.get("dependencies.lock") == canonical(manifest.dependencies),
        "zero_private_git_ancestry": all(".git" not in name.lower().split("/") for name in files),
        "within_byte_budget": actual <= max_bytes,
        "no_raw_pii": all(
            scrub_text(text) == text
            for name, data in files.items()
            for text in (name, data.decode())
        ),
        "disabled_silent": manifest.turn0_broadcast == policy["turn0_broadcast"],
    }
    return PccAttestation(
        pack_sha256=payload_root(files),
        policy_hash=digest(canonical(policy)),
        max_bytes=max_bytes,
        actual_bytes=actual,
        predicates=predicates,
        passed=all(predicates.values()),
    )
