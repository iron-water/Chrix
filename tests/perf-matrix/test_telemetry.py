# SPDX-License-Identifier: GPL-2.0-or-later
"""Unit tests for tests/perf-matrix/telemetry.py (W0 execution telemetry)."""
import copy
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import telemetry


def execution_ok():
    return {
        "instructionCounts": {
            "total": 1000, "aot": 600, "dynjit": 400,
            "block": 300, "il": 120, "one": 100,
        },
        "exitReasonCounts": {
            "smc": 2, "markcode": 3, "fallback": 4,
            "fault": 1, "syscall": 10, "budget": 20,
        },
        "aotSyncContext": 7,
        "smcByPage": {"total": 3, "pageCount": 2,
                      "pages": {"0x1000": 1, "0x2000": 2}},
    }


class ParseTests(unittest.TestCase):
    def test_old_x64_stats_derive_instruction_layer_counts(self):
        log = ("[x64-stats] steps=1000 block=300 il=120 aot=600 aotPosFb=2 aotZeroFb=3 "
               "dynJit=1 dynSteps=400 writesToCode=3 topAotFb=0x1:2 topOne=0x2:3")
        tel = telemetry.parse_chrix_telemetry(log)
        self.assertIn("execution", tel)
        execution = tel["execution"]
        self.assertEqual(execution["instructionCounts"], {
            "total": 1000, "aot": 600, "dynjit": 400,
            "block": 300, "il": 120, "one": 100})
        self.assertNotIn("exitReasonCounts", execution)
        self.assertNotIn("aotSyncContext", execution)
        self.assertNotIn("smcByPage", execution)
        self.assertEqual(tel["x64Stats"]["steps"], 1000)
        self.assertEqual(tel["x64Stats"]["totalFallbackExits"], 5)
        self.assertEqual(telemetry.validate_telemetry(tel), [])

    def test_x64_stats_new_scalar_and_exit_keys(self):
        log = ("[x64-stats] steps=50 block=20 il=5 aot=20 aotSyncContext=4 "
               "exitSmc=1 exitMarkCode=2 exitFallback=0 exitFault=0 "
               "exitSyscall=3 exitBudget=10")
        tel = telemetry.parse_chrix_telemetry(log)
        execution = tel["execution"]
        self.assertEqual(execution["aotSyncContext"], 4)
        self.assertEqual(execution["exitReasonCounts"], {
            "smc": 1, "markcode": 2, "fallback": 0,
            "fault": 0, "syscall": 3, "budget": 10})
        self.assertEqual(execution["instructionCounts"]["one"], 10)
        self.assertEqual(execution["instructionCounts"]["one"], 50 - 20 - 20)
        self.assertEqual(telemetry.validate_telemetry(tel), [])

    def test_x64_execution_json_carries_all_structures_with_aliases(self):
        log = (
            '[x64-stats] steps=100 block=30 il=10 aot=60 dynJit=1 dynSteps=40\n'
            '[x64-execution] {"instructionCounts":{"total":100,"aot":60,"dynjit":40,'
            '"block":30,"il":10,"one":10},"exitReasonCounts":{"SMC":2,'
            '"mark_code":1,"fallback":3,"fault":0,"syscall":4,"budget":5},'
            '"aot_sync_context":9,"smcByPage":{"total":3,"pageCount":2,'
            '"pages":{"0x1000":1,"0x2000":2}}}\n'
        )
        tel = telemetry.parse_chrix_telemetry(log)
        execution = tel["execution"]
        self.assertEqual(execution["instructionCounts"]["one"], 10)
        self.assertEqual(execution["exitReasonCounts"], {
            "smc": 2, "markcode": 1, "fallback": 3,
            "fault": 0, "syscall": 4, "budget": 5})
        self.assertEqual(execution["aotSyncContext"], 9)
        self.assertEqual(execution["smcByPage"], {
            "total": 3, "pageCount": 2,
            "pages": {"0x1000": 1, "0x2000": 2}})
        self.assertTrue(execution["sources"]["executionLine"])
        self.assertEqual(telemetry.validate_telemetry(tel), [])

    def test_exits_line_accepts_key_value_and_json(self):
        base = "[x64-stats] steps=90 block=30 il=5 aot=30 dynJit=0"
        kv = telemetry.parse_chrix_telemetry(
            base + "\n[x64-exits] budget=10 fallback=2 fault=1 smc=3 syscall=4 markcode=5")
        self.assertEqual(kv["execution"]["exitReasonCounts"], {
            "smc": 3, "markcode": 5, "fallback": 2,
            "fault": 1, "syscall": 4, "budget": 10})
        self.assertEqual(telemetry.validate_telemetry(kv), [])
        js = telemetry.parse_chrix_telemetry(
            base + '\n[x64-exits] {"exitBudget":1,"exitFallback":0,"exitFault":0,'
                   '"exitSmc":0,"exitSyscall":0,"exitMarkCode":0}')
        self.assertEqual(js["execution"]["exitReasonCounts"]["budget"], 1)
        self.assertEqual(telemetry.validate_telemetry(js), [])

    def test_smc_pages_accepts_object_and_pair_list(self):
        base = "[x64-stats] steps=90 block=30 il=5 aot=30"
        obj = telemetry.parse_chrix_telemetry(
            base + '\n[x64-smc-pages] {"0x1000":2,"0x2000":3}')
        self.assertEqual(obj["execution"]["smcByPage"], {
            "total": 5, "pageCount": 2,
            "pages": {"0x1000": 2, "0x2000": 3}})
        self.assertEqual(telemetry.validate_telemetry(obj), [])
        pairs = telemetry.parse_chrix_telemetry(
            base + '\n[x64-smc-pages] [["0x1000",2],["0x2000",3]]')
        self.assertEqual(pairs["execution"]["smcByPage"]["total"], 5)
        wrapped = telemetry.parse_chrix_telemetry(
            base + '\n[x64-smc-pages] {"total":5,"pageCount":2,'
                   '"pages":{"0x1000":2,"0x2000":3}}')
        self.assertEqual(telemetry.validate_telemetry(wrapped), [])

    def test_malformed_smc_pages_are_kept_as_errors(self):
        base = "[x64-stats] steps=90 block=30 il=5 aot=30"
        duplicate = telemetry.parse_chrix_telemetry(
            base + '\n[x64-smc-pages] [["0x1000",2],["0x1000",3]]')
        self.assertIn("smc_by_page_duplicate",
                      telemetry.validate_telemetry(duplicate))
        unaligned = telemetry.parse_chrix_telemetry(
            base + '\n[x64-smc-pages] {"0x1001":2}')
        reasons = telemetry.validate_telemetry(unaligned)
        self.assertTrue(any(reason.startswith("smc_by_page_invalid_page")
                            for reason in reasons), reasons)
        bad_json = telemetry.parse_chrix_telemetry(
            base + '\n[x64-smc-pages] {not json')
        self.assertIn("execution_parse_error", telemetry.validate_telemetry(bad_json))


class ValidateTests(unittest.TestCase):
    def test_valid_execution_passes(self):
        self.assertEqual(telemetry.validate_execution(execution_ok()), [])
        self.assertEqual(telemetry.validate_telemetry(
            {"x64Stats": {"steps": 1000}, "execution": execution_ok()}), [])

    def test_legacy_telemetry_without_execution_is_accepted(self):
        self.assertEqual(telemetry.validate_telemetry({"x64Stats": {"steps": 10}}), [])
        self.assertEqual(telemetry.validate_telemetry({}), [])
        self.assertEqual(telemetry.validate_telemetry(None), ["telemetry_not_object"])

    def test_instruction_counts_real_evidence_rules(self):
        for mutate, needle in (
            (lambda f: f.update(one=101), "instruction_counts_sum_mismatch"),
            (lambda f: f.update(il=301), "instruction_counts_il_exceeds_block"),
            (lambda f: f.update(dynjit=601), "instruction_counts_dynjit_exceeds_aot"),
            (lambda f: f.update(total=0, aot=0, block=0, one=0, il=0, dynjit=0),
             "instruction_counts_zero"),
            (lambda f: f.update(total=-1), "instruction_counts_invalid"),
            (lambda f: f.pop("one"), "instruction_counts_missing"),
        ):
            execution = execution_ok()
            mutate(execution["instructionCounts"])
            reasons = telemetry.validate_execution(execution)
            self.assertTrue(any(needle in reason for reason in reasons), (needle, reasons))
        execution = execution_ok()
        reasons = telemetry.validate_execution(
            execution, x64_stats={"steps": 999})
        self.assertIn("instruction_counts_x64_steps_mismatch", reasons)

    def test_exit_reason_counts_real_evidence_rules(self):
        execution = copy.deepcopy(execution_ok())
        del execution["exitReasonCounts"]["budget"]
        self.assertIn("exit_reason_counts_missing:budget",
                      telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["exitReasonCounts"]["total"] = 999
        self.assertIn("exit_reason_counts_total_mismatch",
                      telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["exitReasonCounts"] = {k: 0 for k in telemetry.EXIT_REASONS}
        reasons = telemetry.validate_execution(execution, x64_stats={"steps": 1000})
        self.assertIn("exit_reason_counts_zero_with_steps", reasons)
        execution = copy.deepcopy(execution_ok())
        execution["exitReasonCounts"]["smc"] = -1
        self.assertIn("exit_reason_counts_invalid:smc",
                      telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["exitReasonCounts"] = {"total": 3, "smc": 3, "markcode": 0,
                                         "fallback": 0, "fault": 0,
                                         "syscall": 0, "budget": 0}
        self.assertEqual(telemetry.validate_execution(execution), [])

    def test_aot_sync_context_and_smc_by_page_rules(self):
        execution = copy.deepcopy(execution_ok())
        execution["aotSyncContext"] = -1
        self.assertIn("aot_sync_context_invalid", telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["smcByPage"]["total"] = 99
        self.assertIn("smc_by_page_total_mismatch",
                      telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["smcByPage"]["pageCount"] = 3
        self.assertIn("smc_by_page_page_count_mismatch",
                      telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["smcByPage"]["pages"]["0x3000"] = 0
        self.assertIn("smc_by_page_invalid_count:0x3000",
                      telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["smcByPage"]["pages"]["4096"] = 5
        self.assertTrue(any(reason.startswith("smc_by_page_invalid_page")
                            for reason in telemetry.validate_execution(execution)))
        execution = copy.deepcopy(execution_ok())
        execution["smcByPage"]["duplicates"] = ["0x1000"]
        self.assertIn("smc_by_page_duplicate",
                      telemetry.validate_execution(execution))
        execution = copy.deepcopy(execution_ok())
        execution["smcByPage"]["pages"] = {}
        self.assertIn("smc_by_page_pages_missing",
                      telemetry.validate_execution(execution))

    def test_smp_uses_machine_total_and_allows_no_smc(self):
        import json
        execution = execution_ok()
        execution['smcByPage'] = {'total': 0, 'pageCount': 0, 'pages': {}}
        execution['exitReasonCounts']['smc'] = 0
        execution['managedReturns'] = 3
        execution['exitReasonCounts'].pop('total', None)
        total = execution['instructionCounts']['total']
        text = ('[devices] ' + json.dumps({'retired': total, 'cpus': 2}) + '\n'
                '[x64-stats] steps=1 block=0 aot=1 vcpu=0\n[x64-execution] ' + json.dumps(execution))
        tel = telemetry.parse_chrix_telemetry(text)
        self.assertEqual(telemetry.validate_telemetry(tel), [])
        self.assertEqual(tel['execution']['managedReturns'], 3)
        tel['devices']['retired'] += 1
        self.assertIn('instruction_counts_devices_retired_mismatch', telemetry.validate_telemetry(tel))

    def test_parse_errors_and_empty_execution_rejected(self):
        self.assertIn("execution_parse_error",
                      telemetry.validate_execution({"parseErrors": ["bad_json"]}))
        self.assertIn("execution_empty", telemetry.validate_execution({}))
        self.assertEqual(telemetry.validate_execution("x"), ["execution_not_object"])


if __name__ == "__main__":
    unittest.main()
