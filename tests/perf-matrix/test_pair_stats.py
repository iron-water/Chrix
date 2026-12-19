"""Lightweight stdlib-only unit tests for tests/perf-matrix/pair_stats.py.

No builds, no WSL, no worker: pure synthetic paired-round inputs only.
"""
import json
import random
import statistics
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pair_stats import (  # noqa: E402
    BOOTSTRAP_RESAMPLES,
    BOOTSTRAP_SEED,
    MIN_VALID_PAIRS,
    paired_summary,
)

DIGEST = "9f2c1a4b7d3e50618a0b1c2d3e4f5a6b"


def make_pair(round_no, order=("wsl2", "chrix"), wsl2_ms=100.0, chrix_ms=200.0,
              wsl2_digest=DIGEST, chrix_digest=DIGEST, wsl2_ok=True, chrix_ok=True):
    return {
        "round": round_no,
        "order": list(order),
        "wsl2": {"ok": wsl2_ok, "ms": wsl2_ms, "digest": wsl2_digest},
        "chrix": {"ok": chrix_ok, "ms": chrix_ms, "digest": chrix_digest},
    }


def make_valid_pairs(ratios, wsl2_ms=100.0):
    pairs = []
    for idx, ratio in enumerate(ratios):
        order = ("wsl2", "chrix") if idx % 2 == 0 else ("chrix", "wsl2")
        pairs.append(make_pair(idx + 1, order, wsl2_ms=wsl2_ms, chrix_ms=wsl2_ms * ratio))
    return pairs


def dump_strict(payload):
    return json.dumps(payload, allow_nan=False, sort_keys=True)


class PairedSummaryValid(unittest.TestCase):
    def test_twenty_pairs_alternating_is_eligible(self):
        ratios = [1.5] * 10 + [2.5] * 10
        result = paired_summary(make_valid_pairs(ratios))
        self.assertEqual(result["validPairs"], 20)
        self.assertEqual(result["invalidRounds"], [])
        self.assertTrue(result["eligible"])
        self.assertEqual(result["totalRounds"], 20)
        self.assertEqual(result["orders"], ["chrix->wsl2", "wsl2->chrix"])
        self.assertEqual(result["digest"], DIGEST)
        self.assertEqual(result["ratioMedian"], 2.0)
        self.assertEqual(result["ratioP95"], 2.5)
        lo, hi = result["ratioCI95"]
        self.assertLessEqual(lo, 2.0)
        self.assertGreaterEqual(hi, 2.0)
        self.assertLessEqual(lo, hi)
        self.assertGreaterEqual(lo, 1.5)
        self.assertLessEqual(hi, 2.5)
        # strict JSON round trip: no NaN/Inf, no custom objects
        self.assertEqual(json.loads(dump_strict(result)), result)

    def test_p95_matches_inclusive_quantile_contract(self):
        ratios = [1.0 + 0.25 * i for i in range(20)]
        result = paired_summary(make_valid_pairs(ratios))
        self.assertTrue(result["eligible"])
        self.assertEqual(result["ratioMedian"], statistics.median(ratios))
        self.assertEqual(
            result["ratioP95"],
            statistics.quantiles(ratios, n=100, method="inclusive")[94],
        )

    def test_bootstrap_ci_matches_fixed_seed_contract(self):
        ratios = [1.5 + 0.25 * (i % 5) for i in range(12)]
        result = paired_summary(make_valid_pairs(ratios))
        rng = random.Random(BOOTSTRAP_SEED)
        boot = sorted(
            statistics.median(rng.choices(ratios, k=len(ratios)))
            for _ in range(BOOTSTRAP_RESAMPLES)
        )
        self.assertEqual(result["ratioCI95"], [boot[250], boot[9750]])
        self.assertEqual(result["bootstrap"], {
            "seed": BOOTSTRAP_SEED,
            "resamples": BOOTSTRAP_RESAMPLES,
        })

    def test_deterministic_across_calls(self):
        pairs = make_valid_pairs([1.5 + 0.1 * i for i in range(20)])
        first = paired_summary(pairs)
        second = paired_summary(pairs)
        self.assertEqual(dump_strict(first), dump_strict(second))
        self.assertEqual(first["ratioCI95"], second["ratioCI95"])

    def test_does_not_mutate_input(self):
        pairs = make_valid_pairs([2.0] * 20)
        snapshot = json.dumps(pairs, sort_keys=True)
        paired_summary(pairs)
        self.assertEqual(json.dumps(pairs, sort_keys=True), snapshot)

    def test_tuple_order_accepted(self):
        pairs = make_valid_pairs([2.0] * 10)
        for pair in pairs:
            pair["order"] = tuple(pair["order"])
        result = paired_summary(pairs)
        self.assertTrue(result["eligible"])
        self.assertEqual(result["validPairs"], 10)

    def test_constants_sane(self):
        self.assertEqual(MIN_VALID_PAIRS, 10)
        self.assertEqual(BOOTSTRAP_RESAMPLES, 10001)
        self.assertTrue(0 < 250 < 9750 < BOOTSTRAP_RESAMPLES)


class PairedSummaryGates(unittest.TestCase):
    def test_fewer_than_minimum_pairs(self):
        result = paired_summary(make_valid_pairs([2.0] * (MIN_VALID_PAIRS - 1)))
        self.assertEqual(result["validPairs"], 9)
        self.assertEqual(result["invalidRounds"], [])
        self.assertFalse(result["eligible"])
        self.assertIsNone(result["ratioMedian"])
        self.assertIsNone(result["ratioP95"])
        self.assertIsNone(result["ratioCI95"])

    def test_both_orders_in_batches_are_not_interleaved(self):
        rows = make_valid_pairs([1.5] * 10)
        for n, row in enumerate(rows):
            row['order'] = ['wsl2', 'chrix'] if n < 5 else ['chrix', 'wsl2']
        result = paired_summary(rows)
        self.assertFalse(result['eligible'])
        self.assertFalse(result['alternating'])
        self.assertIsNone(result['ratioMedian'])

    def test_single_order_is_not_eligible(self):
        pairs = make_valid_pairs([2.0] * 12)
        for pair in pairs:
            pair["order"] = ["wsl2", "chrix"]
        result = paired_summary(pairs)
        self.assertEqual(result["validPairs"], 12)
        self.assertEqual(result["invalidRounds"], [])
        self.assertEqual(result["orders"], ["wsl2->chrix"])
        self.assertFalse(result["eligible"])
        self.assertIsNone(result["ratioMedian"])
        self.assertIsNone(result["ratioP95"])
        self.assertIsNone(result["ratioCI95"])

    def test_empty_input(self):
        for payload in ([], None):
            result = paired_summary(payload)
            self.assertEqual(result["validPairs"], 0)
            self.assertEqual(result["invalidRounds"], [])
            self.assertFalse(result["eligible"])
            self.assertIsNone(result["ratioMedian"])
            self.assertIsNone(result["ratioP95"])
            self.assertIsNone(result["ratioCI95"])
            dump_strict(result)


class PairedSummaryInvalid(unittest.TestCase):
    def assertSingleInvalid(self, result, index, expected_reason):
        self.assertFalse(result["eligible"])
        self.assertIsNone(result["ratioMedian"])
        self.assertIsNone(result["ratioP95"])
        self.assertIsNone(result["ratioCI95"])
        self.assertEqual(len(result["invalidRounds"]), 1)
        entry = result["invalidRounds"][0]
        self.assertEqual(entry["index"], index)
        self.assertIn(expected_reason, entry["reasons"])
        dump_strict(result)
        return entry

    def test_failed_side_is_retained_with_reason(self):
        pairs = make_valid_pairs([2.0] * 20)
        pairs[4]["chrix"] = {"ok": False, "ms": None, "digest": "", "error": "timeout"}
        result = paired_summary(pairs)
        entry = self.assertSingleInvalid(result, 5, "chrix_not_ok")
        self.assertEqual(entry["round"], 5)
        self.assertEqual(entry["reasons"], ["chrix_not_ok"])
        self.assertEqual(entry["observed"]["chrix"]["error"], "timeout")
        self.assertEqual(result["validPairs"], 19)

    def test_missing_side_and_fields(self):
        pairs = make_valid_pairs([2.0] * 12)
        del pairs[0]["wsl2"]
        pairs[1]["chrix"].pop("ms")
        pairs[2]["wsl2"].pop("digest")
        result = paired_summary(pairs)
        self.assertEqual(result["validPairs"], 9)
        self.assertEqual([e["index"] for e in result["invalidRounds"]], [1, 2, 3])
        self.assertIn("wsl2_missing", result["invalidRounds"][0]["reasons"])
        self.assertIn("chrix_ms_invalid", result["invalidRounds"][1]["reasons"])
        self.assertIn("wsl2_digest_invalid", result["invalidRounds"][2]["reasons"])
        self.assertFalse(result["eligible"])
        self.assertIsNone(result["ratioMedian"])
        dump_strict(result)

    def test_non_positive_or_non_finite_timings(self):
        for bad in (0, -1.0, float("nan"), float("inf"), True, "12.5", None):
            pairs = make_valid_pairs([2.0] * 10)
            pairs[3]["wsl2"]["ms"] = bad
            result = paired_summary(pairs)
            self.assertSingleInvalid(result, 4, "wsl2_ms_invalid")
            self.assertEqual(result["validPairs"], 9)

    def test_empty_digest_rejected(self):
        pairs = make_valid_pairs([2.0] * 10)
        pairs[0]["wsl2"]["digest"] = "   "
        self.assertSingleInvalid(paired_summary(pairs), 1, "wsl2_digest_invalid")

    def test_round_numbering_must_be_consecutive_from_one(self):
        pairs = make_valid_pairs([2.0] * 10)
        pairs[0]["round"] = 2
        result = paired_summary(pairs)
        self.assertIn("round_not_consecutive", result["invalidRounds"][0]["reasons"])
        self.assertFalse(result["eligible"])

        pairs = make_valid_pairs([2.0] * 10)
        pairs[5]["round"] = "6"
        result = paired_summary(pairs)
        self.assertIn("round_invalid", result["invalidRounds"][0]["reasons"])
        self.assertEqual(result["invalidRounds"][0]["index"], 6)

        pairs = make_valid_pairs([2.0] * 10)
        pairs[5]["round"] = True
        result = paired_summary(pairs)
        self.assertIn("round_invalid", result["invalidRounds"][0]["reasons"])

    def test_invalid_order_values(self):
        bad_orders = (
            ["wsl2", "wsl2"],
            ["chrix"],
            ["wsl2", "chrix", "wsl2"],
            "wsl2,chrix",
            None,
            ["wsl2", {"x": 1}],
        )
        for bad in bad_orders:
            pairs = make_valid_pairs([2.0] * 10)
            pairs[2]["order"] = bad
            result = paired_summary(pairs)
            self.assertSingleInvalid(result, 3, "order_invalid")

    def test_non_dict_record_kept(self):
        pairs = make_valid_pairs([2.0] * 10)
        pairs[3] = None
        result = paired_summary(pairs)
        self.assertEqual(result["validPairs"], 9)
        self.assertEqual(len(result["invalidRounds"]), 1)
        entry = result["invalidRounds"][0]
        self.assertEqual(entry["reasons"], ["round_not_object"])
        self.assertEqual(entry["index"], 4)
        self.assertIsNone(entry["round"])
        dump_strict(result)

    def test_digest_must_match_within_pair(self):
        pairs = make_valid_pairs([2.0] * 20)
        pairs[1]["chrix"]["digest"] = "0" * 32
        result = paired_summary(pairs)
        entry = self.assertSingleInvalid(result, 2, "digest_mismatch")
        self.assertEqual(result["validPairs"], 19)
        self.assertNotIn("digest_drift", entry["reasons"])

    def test_digest_must_stay_fixed_across_rounds(self):
        pairs = make_valid_pairs([2.0] * 20)
        pairs[7]["wsl2"]["digest"] = pairs[7]["chrix"]["digest"] = "f" * 32
        result = paired_summary(pairs)
        entry = self.assertSingleInvalid(result, 8, "digest_drift")
        self.assertEqual(entry["round"], 8)
        self.assertEqual(result["validPairs"], 19)
        self.assertEqual(result["digest"], DIGEST)

    def test_any_invalid_round_blocks_ratio_stats(self):
        pairs = make_valid_pairs([2.0] * 20)
        pairs[0]["chrix"] = {"ok": False, "ms": None, "digest": ""}
        result = paired_summary(pairs)
        self.assertEqual(result["validPairs"], 19)
        self.assertEqual(len(result["invalidRounds"]), 1)
        self.assertFalse(result["eligible"])
        self.assertIsNone(result["ratioMedian"])
        self.assertIsNone(result["ratioP95"])
        self.assertIsNone(result["ratioCI95"])


if __name__ == "__main__":
    unittest.main()
