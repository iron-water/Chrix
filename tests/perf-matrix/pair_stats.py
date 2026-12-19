# SPDX-License-Identifier: GPL-2.0-or-later
"""Paired Chrix-vs-WSL2 summary statistics for the perf-matrix harness.

Standard library only.  ``paired_summary(pairs)`` consumes the rounds in the
order they were actually executed (``pairs`` is a list of round dicts:

    {
        "round": 1,                              # 1-based, consecutive
        "order": ["wsl2", "chrix"],              # or ["chrix", "wsl2"]
        "wsl2":  {"ok": True, "ms": 100.0, "digest": "<hex>"},
        "chrix": {"ok": True, "ms": 200.0, "digest": "<hex>"},
    }

Missing fields, failed sides and timeouts are expected inputs: every invalid
round is retained verbatim (as a JSON-safe snapshot) with machine-readable
reasons instead of being dropped or repaired.  Ratio statistics are emitted
only when the evidence is complete:

  * ``validPairs``    number of fully valid pairs (int)
  * ``invalidRounds`` list of {round, index, reasons, observed}
  * ``eligible``      >= 10 valid pairs, every round valid, both alternating
                      orders observed (bool)
  * ``ratioMedian``   median of per-pair chrix_ms / wsl2_ms (or None)
  * ``ratioP95``      inclusive 95th percentile of those ratios (or None)
  * ``ratioCI95``     [lo, hi] paired-bootstrap 95% CI of the median ratio
                      (fixed seed, whole pairs resampled) (or None)

Any invalid round or fewer than ``MIN_VALID_PAIRS`` pairs forces the three
ratio fields to None.  The same workload is expected to produce a fixed
digest: both sides of a round must agree, and every valid round must match
the digest established by the first valid round.
"""
from __future__ import annotations

import math
import random
import statistics

__all__ = [
    "paired_summary",
    "MIN_VALID_PAIRS",
    "BOOTSTRAP_SEED",
    "BOOTSTRAP_RESAMPLES",
]

MIN_VALID_PAIRS = 10
BOOTSTRAP_SEED = 20261207
BOOTSTRAP_RESAMPLES = 10001
# 2.5th / 97.5th percentile ranks of 10001 sorted bootstrap medians.
_CI_LOW_RANK = 250
_CI_HIGH_RANK = 9750

_ORDER_WSL2_FIRST = ("wsl2", "chrix")
_ORDER_CHRIX_FIRST = ("chrix", "wsl2")
_ORDER_LABELS = {
    _ORDER_WSL2_FIRST: "wsl2->chrix",
    _ORDER_CHRIX_FIRST: "chrix->wsl2",
}
_SNAPSHOT_KEYS = ("ok", "ms", "digest", "error", "timeout")


def _is_finite_positive(value) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def _json_safe(value):
    """Return a strictly JSON-serializable copy of ``value`` (no NaN/Inf)."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    return repr(value)


def _snapshot_side(record: dict, side: str):
    payload = record.get(side)
    if not isinstance(payload, dict):
        return None
    return {
        key: _json_safe(payload[key])
        for key in _SNAPSHOT_KEYS
        if key in payload
    }


def _check_side(record: dict, side: str, reasons: list):
    """Validate one side of a round; append reasons and return timing+digest."""
    payload = record.get(side)
    if not isinstance(payload, dict):
        reasons.append(f"{side}_missing")
        return None
    if payload.get("ok") is not True:
        reasons.append(f"{side}_not_ok")
        return None
    ms = payload.get("ms")
    digest = payload.get("digest")
    side_ok = True
    if not _is_finite_positive(ms):
        reasons.append(f"{side}_ms_invalid")
        side_ok = False
    if not (isinstance(digest, str) and digest.strip()):
        reasons.append(f"{side}_digest_invalid")
        side_ok = False
    if not side_ok:
        return None
    return {"ms": float(ms), "digest": digest}


def paired_summary(pairs) -> dict:
    """Validate paired rounds and compute Chrix/WSL2 ratio statistics."""
    records = [] if pairs is None else list(pairs)
    invalid_rounds = []
    valid = []
    orders_seen = set()
    workload_digest = None
    previous_order = None
    alternating = True

    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            invalid_rounds.append({
                "round": None,
                "index": index,
                "reasons": ["round_not_object"],
                "observed": None,
            })
            continue

        reasons = []
        raw_round = record.get("round")
        if isinstance(raw_round, bool) or not isinstance(raw_round, int):
            reasons.append("round_invalid")
        elif raw_round != index:
            reasons.append("round_not_consecutive")

        raw_order = record.get("order")
        order_key = None
        if (
            isinstance(raw_order, (list, tuple))
            and len(raw_order) == 2
            and all(isinstance(item, str) for item in raw_order)
        ):
            order_key = _ORDER_LABELS.get(tuple(raw_order))
        if order_key is None:
            reasons.append("order_invalid")
        if order_key == previous_order:
            alternating = False
        previous_order = order_key

        wsl2 = _check_side(record, "wsl2", reasons)
        chrix = _check_side(record, "chrix", reasons)

        digest = None
        if wsl2 is not None and chrix is not None:
            if wsl2["digest"] != chrix["digest"]:
                reasons.append("digest_mismatch")
            elif not _is_finite_positive(chrix['ms'] / wsl2['ms']):
                reasons.append('ratio_invalid')
            else:
                digest = wsl2["digest"]

        if not reasons:
            if workload_digest is None:
                workload_digest = digest
            elif digest != workload_digest:
                reasons.append("digest_drift")

        if reasons:
            invalid_rounds.append({
                "round": _json_safe(raw_round),
                "index": index,
                "reasons": reasons,
                "observed": {
                    "order": _json_safe(raw_order),
                    "wsl2": _snapshot_side(record, "wsl2"),
                    "chrix": _snapshot_side(record, "chrix"),
                },
            })
            continue

        valid.append((wsl2["ms"], chrix["ms"]))
        orders_seen.add(order_key)

    valid_pairs = len(valid)
    eligible = (
        len(records) >= MIN_VALID_PAIRS
        and not invalid_rounds
        and valid_pairs == len(records)
        and len(orders_seen) == 2
        and alternating
    )

    ratio_median = None
    ratio_p95 = None
    ratio_ci95 = None
    if eligible:
        ratios = [chrix_ms / wsl2_ms for wsl2_ms, chrix_ms in valid]
        ratio_median = float(statistics.median(ratios))
        ratio_p95 = float(statistics.quantiles(ratios, n=100, method="inclusive")[94])
        rng = random.Random(BOOTSTRAP_SEED)
        bootstrap_medians = sorted(
            statistics.median(rng.choices(ratios, k=len(ratios)))
            for _ in range(BOOTSTRAP_RESAMPLES)
        )
        ratio_ci95 = [
            float(bootstrap_medians[_CI_LOW_RANK]),
            float(bootstrap_medians[_CI_HIGH_RANK]),
        ]

    return {
        "validPairs": valid_pairs,
        "invalidRounds": invalid_rounds,
        "eligible": eligible,
        "alternating": alternating and bool(records),
        "ratioMedian": ratio_median,
        "ratioP95": ratio_p95,
        "ratioCI95": ratio_ci95,
        "totalRounds": len(records),
        "orders": sorted(orders_seen),
        "digest": workload_digest,
        "bootstrap": {"seed": BOOTSTRAP_SEED, "resamples": BOOTSTRAP_RESAMPLES},
    }
