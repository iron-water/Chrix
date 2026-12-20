# SPDX-License-Identifier: GPL-2.0-or-later
"""Normalized execution-layer telemetry for the perf-matrix harness (W0).

The harness boots guests with ``chrix.x64-stats=1`` and parses stderr/stdout
telemetry.  Besides the legacy ``[devices]`` / ``[worker-stats]`` /
``[x64-stats]`` / ``[broker]`` channels this module normalizes the W0
execution-layer evidence envelope:

  ``instructionCounts``
      Steps executed per execution layer, derived from the existing
      ``[x64-stats]`` counters: ``total`` (= ``steps``), ``aot`` (= ``aot``),
      ``dynjit`` (= ``dynSteps``, a subset of AOT steps), ``block``
      (= ``block``), ``il`` (= ``il``, a subset of block steps) and ``one``
      (the One() reference interpreter remainder: ``total - aot - block``).
  ``exitReasonCounts``
      Execution exit histogram with the six canonical reasons ``smc``,
      ``markcode``, ``fallback``, ``fault``, ``syscall`` and ``budget``.
  ``aotSyncContext``
      Number of ``aot_sync_context`` invocations.
  ``smcByPage``
      Per-4KiB-page SMC write counters ``{"total", "pageCount", "pages"}``
      where ``pages`` maps a canonical lowercase hex page address (``0x...``,
      aligned to 4096) to a positive count.

Sources that may carry the new counters (all optional; old logs still work):

  * ``[x64-execution] {json}`` - a JSON object with any of the four keys
    above (``smcPages`` / ``smc_by_page`` and ``aot_sync_context`` aliases are
    accepted).
  * ``[x64-exits] key=value ...`` or ``[x64-exits] {json}`` - exit reasons
    (``smc=``, ``markcode=``, ``fallback=``, ``fault=``, ``syscall=``,
    ``budget=``; an ``exit`` prefix such as ``exitSmc=`` is accepted).
  * ``[x64-smc-pages] {json}`` - an object ``{"0x1000": 2, ...}``,
    ``{"pages": {...}, "total": N}`` or a list of ``[page, count]`` /
    ``{"page": ..., "count": ...}`` pairs.
  * ``[x64-stats]`` keys ``exit<Reason>=N`` and ``aotSyncContext=N`` (aliases
    ``aot_sync_context`` / ``syncContext``).

Every structure is validated by :func:`validate_execution` with real-evidence
rules (counts are non-negative integers, layer sums add up, exit reasons are
complete, SMC page keys are page aligned and sum to the declared total).
``validate_telemetry`` treats a telemetry dict without an ``execution`` object
as legacy evidence and accepts it, so reports produced by older runners stay
valid (backward-compatible fallback).
"""
from __future__ import annotations

import json
import math
import re

EXIT_REASONS = ("smc", "markcode", "fallback", "fault", "syscall", "budget")
INSTRUCTION_LAYERS = ("total", "aot", "dynjit", "block", "il", "one")
PAGE_SIZE = 4096

_X64_STATS_KEYS = (
    "vcpu", "steps", "block", "il", "aot", "aotEntries", "aotFb", "aotWalks",
    "aotMs", "aotCalls", "aotSkipNA", "aotSkipRej", "aotPosFb", "aotZeroFb",
    "aotYields", "dynJit", "dynComp", "dynSteps", "dynKB", "dynFlush",
    "math", "liveIl", "totalIl", "ilCapSkipped", "decodes", "decodeZero",
    "decodeMs", "emitMs", "jitFirstMs", "ilMs", "blkMs", "oneMs",
    "hostMathMs", "sliceSetupMs", "walks", "walkMs", "faultCatchMs",
    "fills", "fillMs", "commits", "commitMs", "codeChecks", "codeCheckMs",
    "codeReloads", "writesToCode", "slices", "fastSys",
)
_NUMBER_RE = r"([0-9]+(?:\.[0-9]+)?)"


def _num(value):
    return float(value) if "." in value else int(value)


def _count_value(value):
    """Return a non-negative int for a count-like value, or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        if math.isfinite(value) and value >= 0 and value.is_integer():
            return int(value)
        return None
    return None


def _reason_name(raw) -> str:
    key = re.sub(r"[^a-z0-9]", "", str(raw).lower())
    if key.startswith("exit") and len(key) > 4:
        key = key[4:]
    return key


def _page_number(value):
    """Parse a page address from a JSON key / pair value (hex or decimal)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if not text:
            return None
        try:
            return int(text, 16) if text.startswith("0x") else int(text, 10)
        except ValueError:
            return None
    return None


def _instruction_counts_from_x64(xs):
    if not isinstance(xs, dict):
        return None
    if not all(key in xs for key in ("steps", "aot", "block")):
        return None
    total = _count_value(xs.get("steps"))
    aot = _count_value(xs.get("aot"))
    block = _count_value(xs.get("block"))
    if total is None or aot is None or block is None:
        return None
    il = _count_value(xs.get("il"))
    dyn = _count_value(xs.get("dynSteps"))
    il = il if il is not None else 0
    dyn = dyn if dyn is not None else 0
    return {
        "total": total,
        "aot": aot,
        "dynjit": dyn,
        "block": block,
        "il": il,
        "one": total - aot - block,
    }


def _normalize_instruction_counts(raw, errors):
    if not isinstance(raw, dict):
        errors.append("instruction_counts_not_object")
        return None
    normalized = {}
    for key in INSTRUCTION_LAYERS:
        value = raw.get(key)
        count = _count_value(value)
        normalized[key] = count if count is not None else value
    return normalized


def _merge_exit_counts(sources, errors):
    if not sources:
        return None
    merged = {}
    for source, raw in sources:
        if not isinstance(raw, dict):
            errors.append(f"exit_counts_not_object:{source}")
            continue
        local = {}
        for key, value in raw.items():
            name = _reason_name(key)
            if not name:
                errors.append(f"exit_reason_invalid:{key}")
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                errors.append(f"exit_count_invalid:{name}")
                continue
            if name in local and local[name] != value:
                errors.append(f"exit_reason_duplicate:{name}")
                continue
            local[name] = value
        for name, value in local.items():
            if name not in merged:
                merged[name] = value
    return merged or None


def _normalize_smc_by_page(raw, errors):
    if isinstance(raw, dict):
        meta_keys = ("total", "pageCount", "page_count", "duplicates")
        if "pages" in raw:
            pages_raw = raw.get("pages")
            declared_total = raw.get("total")
            declared_count = raw.get("pageCount", raw.get("page_count"))
        elif any(key in raw for key in meta_keys):
            pages_raw = {key: value for key, value in raw.items() if key not in meta_keys}
            declared_total = raw.get("total")
            declared_count = raw.get("pageCount", raw.get("page_count"))
        else:
            pages_raw = raw
            declared_total = None
            declared_count = None
    elif isinstance(raw, list):
        pages_raw = raw
        declared_total = None
        declared_count = None
    else:
        errors.append("smc_pages_not_object")
        return None

    pages = {}
    duplicates = []

    def add(page_value, count_value):
        number = _page_number(page_value)
        if number is None or number < 0:
            errors.append(f"smc_page_invalid:{page_value}")
            return
        count = _count_value(count_value)
        if count is None or count <= 0:
            errors.append(f"smc_page_count_invalid:{page_value}")
            return
        key = f"0x{number:x}"
        if key in pages:
            duplicates.append(key)
            return
        pages[key] = count

    if isinstance(pages_raw, dict):
        for key, value in pages_raw.items():
            add(key, value)
    elif isinstance(pages_raw, list):
        for item in pages_raw:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                add(item[0], item[1])
            elif isinstance(item, dict):
                page = item.get("page", item.get("frame"))
                count = item.get("count", item.get("smc", item.get("writes")))
                add(page, count)
            else:
                errors.append("smc_page_entry_invalid")
    else:
        errors.append("smc_pages_invalid")
        return None

    result = {
        "total": declared_total if declared_total is not None else sum(pages.values()),
        "pageCount": declared_count if declared_count is not None else len(pages),
        "pages": pages,
    }
    if duplicates:
        result["duplicates"] = duplicates
    return result


def _parse_flat_or_json(text, label, errors):
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            errors.append(f"{label}_bad_json")
            return None
        if not isinstance(parsed, dict):
            errors.append(f"{label}_not_object")
            return None
        return parsed
    pairs = {}
    for token in stripped.split():
        if "=" not in token:
            errors.append(f"{label}_token_invalid:{token[:32]}")
            continue
        key, value = token.split("=", 1)
        try:
            pairs[key] = int(value, 10)
        except ValueError:
            errors.append(f"{label}_value_invalid:{key}")
    return pairs


def _build_execution(log_text, xs):
    execution = {}
    errors = []
    sources = {}

    exec_obj = None
    match = re.search(r"\[x64-execution\]\s+(\{[^\n]*\})", log_text)
    if match:
        sources["executionLine"] = True
        try:
            parsed = json.loads(match.group(1))
        except json.JSONDecodeError:
            errors.append("execution_line_bad_json")
            parsed = None
        if isinstance(parsed, dict):
            exec_obj = parsed
        elif parsed is not None:
            errors.append("execution_line_not_object")

    instruction = None
    if isinstance(exec_obj, dict) and "instructionCounts" in exec_obj:
        instruction = _normalize_instruction_counts(exec_obj.get("instructionCounts"), errors)
    if instruction is None:
        instruction = _instruction_counts_from_x64(xs)
    if instruction is not None:
        execution["instructionCounts"] = instruction

    exit_sources = []
    if isinstance(exec_obj, dict):
        raw_exit = exec_obj.get("exitReasonCounts", exec_obj.get("exitReasons"))
        if raw_exit is not None:
            exit_sources.append(("executionLine", raw_exit))
    match_exits = re.search(r"\[x64-exits\]\s+(.*)", log_text)
    if match_exits:
        sources["exitsLine"] = True
        raw = _parse_flat_or_json(match_exits.group(1), "exits_line", errors)
        if raw is not None:
            exit_sources.append(("exitsLine", raw))
    if isinstance(xs, dict):
        from_stats = {}
        for key, value in xs.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if normalized.startswith("exit") and len(normalized) > 4:
                from_stats[key] = value
        if from_stats:
            exit_sources.append(("x64Stats", from_stats))
    merged_exit = _merge_exit_counts(exit_sources, errors)
    if merged_exit is not None:
        execution["exitReasonCounts"] = merged_exit

    sync_value = None
    if isinstance(exec_obj, dict):
        for alias in ("aotSyncContext", "aot_sync_context", "syncContext", "sync_context"):
            if alias in exec_obj:
                value = exec_obj[alias]
                count = _count_value(value)
                if count is None:
                    errors.append("aot_sync_context_invalid")
                    sync_value = value
                else:
                    sync_value = count
                break
    if sync_value is None and isinstance(xs, dict) and "aotSyncContext" in xs:
        value = xs["aotSyncContext"]
        count = _count_value(value)
        if count is None:
            errors.append("aot_sync_context_invalid")
            sync_value = value
        else:
            sync_value = count
    if sync_value is not None:
        execution["aotSyncContext"] = sync_value
    if isinstance(exec_obj, dict) and 'managedReturns' in exec_obj:
        if _is_count(exec_obj['managedReturns']):
            execution['managedReturns'] = exec_obj['managedReturns']
        else:
            errors.append('managed_returns_invalid')

    raw_smc = None
    if isinstance(exec_obj, dict):
        for alias in ("smcByPage", "smcPages", "smc_by_page", "smc_pages"):
            if alias in exec_obj:
                raw_smc = exec_obj[alias]
                sources["smcByPage"] = alias
                break
    if raw_smc is None:
        match_smc = re.search(r"\[x64-smc-pages\]\s+(.*)", log_text)
        if match_smc:
            sources["smcPagesLine"] = True
            try:
                raw_smc = json.loads(match_smc.group(1).strip())
            except json.JSONDecodeError:
                errors.append("smc_pages_bad_json")
    if raw_smc is not None:
        smc = _normalize_smc_by_page(raw_smc, errors)
        if smc is not None:
            execution["smcByPage"] = smc

    if isinstance(xs, dict):
        sources["x64Stats"] = True
    if sources:
        execution["sources"] = sources
    if errors:
        execution["parseErrors"] = errors
    structured = [key for key in ("instructionCounts", "exitReasonCounts", "aotSyncContext", "smcByPage")
                  if key in execution]
    if not structured and not errors:
        return None
    return execution


def parse_chrix_telemetry(log_text: str) -> dict:
    log_text = log_text or ""
    tel = {}
    match_dev = re.search(r"\[devices\]\s+(\{.*\})", log_text)
    if match_dev:
        try:
            data = json.loads(match_dev.group(1))
            retired = int(data.get("retired", 0))
            compiled = int(data.get("compiled", 0))
            aot = int(data.get("aotSteps", 0))
            tel["devices"] = {
                "rc": data.get("rc"),
                "cpus": data.get("cpus"),
                "retired": retired,
                "compiled": compiled,
                "aotSteps": aot,
                "aotCoveragePct": round((aot * 100.0 / retired), 4) if retired > 0 else 0.0,
                "compiledCoveragePct": round((compiled * 100.0 / retired), 4) if retired > 0 else 0.0,
                "mathSteps": int(data.get("mathSteps", 0)),
                "handoffs": int(data.get("handoffs", 0)),
                "mmio": int(data.get("mmio", 0)),
            }
        except Exception:
            pass
    match_worker = re.search(r"\[worker-stats\]\s+(.*)", log_text)
    if match_worker:
        ws = {}
        for key, value in re.findall(r"([a-zA-Z0-9_]+)=([0-9.]+)", match_worker.group(1)):
            ws[key] = float(value) if "." in value else int(value)
        tel["workerStats"] = ws
    xs = None
    match_x64 = re.search(r"\[x64-stats\]\s+(.*)", log_text)
    if match_x64:
        line = match_x64.group(1)
        xs = {}
        for key in _X64_STATS_KEYS:
            found = re.search(rf"\b{re.escape(key)}={_NUMBER_RE}", line)
            if found:
                xs[key] = _num(found.group(1))
        faults = re.search(r"\bfaults=(\d+)/(\d+)", line)
        if faults:
            xs["faultCount"] = int(faults.group(1))
            xs["faultCaught"] = int(faults.group(2))
        for alias in ("aotSyncContext", "aot_sync_context", "syncContext", "sync_context"):
            found = re.search(rf"\b{re.escape(alias)}=(\d+)", line)
            if found:
                xs["aotSyncContext"] = int(found.group(1))
                break
        for found in re.finditer(r"\b(exit[A-Za-z_][A-Za-z0-9_]*)=(\d+)\b", line, re.I):
            key = found.group(1)
            if key not in xs:
                xs[key] = int(found.group(2))
        xs["totalFallbackExits"] = int(xs.get("aotPosFb", 0)) + int(xs.get("aotZeroFb", 0))
        top = re.search(r"topAotFb=\[([^\]]*)\]", line)
        if top:
            xs["topAotFb"] = top.group(1)
        top_one = re.search(r"topOne=\[([^\]]*)\]", line)
        if top_one:
            xs["topOne"] = top_one.group(1)
        top_trunc = re.search(r"topTrunc=\[([^\]]*)\]", line)
        if top_trunc:
            xs["topTrunc"] = top_trunc.group(1)
        tel["x64Stats"] = xs
    execution = _build_execution(log_text, xs)
    if execution is not None:
        tel["execution"] = execution
    match_broker = re.search(r"\[broker\]\s+(.*)", log_text)
    if match_broker:
        tel["brokerLine"] = match_broker.group(1).strip()
    return tel


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def validate_execution(execution, x64_stats=None):
    """Validate one normalized ``execution`` telemetry object.

    Returns a list of machine-readable reason strings (empty when valid).
    """
    reasons = []
    if not isinstance(execution, dict):
        return ["execution_not_object"]
    if execution.get("parseErrors"):
        reasons.append("execution_parse_error")
    structured = [key for key in ("instructionCounts", "exitReasonCounts", "aotSyncContext", "smcByPage")
                  if key in execution]
    if not structured:
        reasons.append("execution_empty")

    if "instructionCounts" in execution:
        counts = execution.get("instructionCounts")
        if not isinstance(counts, dict):
            reasons.append("instruction_counts_not_object")
        else:
            missing = [key for key in INSTRUCTION_LAYERS if key not in counts]
            if missing:
                reasons.append("instruction_counts_missing:" + ",".join(missing))
            else:
                invalid = [key for key in INSTRUCTION_LAYERS if not _is_count(counts.get(key))]
                if invalid:
                    reasons.append("instruction_counts_invalid:" + ",".join(invalid))
                else:
                    if counts["aot"] + counts["block"] + counts["one"] != counts["total"]:
                        reasons.append("instruction_counts_sum_mismatch")
                    if counts["il"] > counts["block"]:
                        reasons.append("instruction_counts_il_exceeds_block")
                    if counts["dynjit"] > counts["aot"]:
                        reasons.append("instruction_counts_dynjit_exceeds_aot")
                    if counts["total"] <= 0:
                        reasons.append("instruction_counts_zero")
                    if (isinstance(x64_stats, dict) and "vcpu" not in x64_stats
                            and _is_count(x64_stats.get("steps")) and x64_stats["steps"] != counts["total"]):
                        reasons.append("instruction_counts_x64_steps_mismatch")

    if "exitReasonCounts" in execution:
        counts = execution.get("exitReasonCounts")
        if not isinstance(counts, dict):
            reasons.append("exit_reason_counts_not_object")
        else:
            missing = [reason for reason in EXIT_REASONS if reason not in counts]
            if missing:
                reasons.append("exit_reason_counts_missing:" + ",".join(missing))
            invalid = [key for key, value in counts.items() if key != "total" and not _is_count(value)]
            if invalid:
                reasons.append("exit_reason_counts_invalid:" + ",".join(sorted(invalid)))
            if not missing and not invalid:
                total = sum(value for key, value in counts.items() if key != "total")
                if "total" in counts:
                    if not _is_count(counts["total"]):
                        reasons.append("exit_reason_counts_total_invalid")
                    elif counts["total"] != total:
                        reasons.append("exit_reason_counts_total_mismatch")
                if (isinstance(x64_stats, dict) and _is_count(x64_stats.get("steps"))
                        and x64_stats["steps"] > 0 and total <= 0):
                    reasons.append("exit_reason_counts_zero_with_steps")

    if "aotSyncContext" in execution:
        if not _is_count(execution.get("aotSyncContext")):
            reasons.append("aot_sync_context_invalid")

    if "smcByPage" in execution:
        smc = execution.get("smcByPage")
        if not isinstance(smc, dict):
            reasons.append("smc_by_page_not_object")
        else:
            if smc.get("duplicates"):
                reasons.append("smc_by_page_duplicate")
            pages = smc.get("pages")
            total = smc.get("total")
            page_count = smc.get("pageCount")
            if not isinstance(pages, dict) or (not pages and (total != 0 or page_count != 0)):
                reasons.append("smc_by_page_pages_missing")
            else:
                bad_pages = []
                bad_counts = []
                summed = 0
                for key, value in pages.items():
                    number = _page_number(key)
                    if (not isinstance(key, str) or not re.fullmatch(r"0x[0-9a-f]+", key)
                            or number is None or number <= 0 or number % PAGE_SIZE != 0):
                        bad_pages.append(str(key))
                    if not _is_count(value) or value <= 0:
                        bad_counts.append(str(key))
                    else:
                        summed += value
                if bad_pages:
                    reasons.append("smc_by_page_invalid_page:" + ",".join(sorted(bad_pages)[:4]))
                if bad_counts:
                    reasons.append("smc_by_page_invalid_count:" + ",".join(sorted(bad_counts)[:4]))
                if not _is_count(total) or (pages and total <= 0):
                    reasons.append("smc_by_page_total_invalid")
                elif not bad_counts and summed != total:
                    reasons.append("smc_by_page_total_mismatch")
                if not _is_count(page_count) or page_count != len(pages):
                    reasons.append("smc_by_page_page_count_mismatch")
    return reasons


def validate_telemetry(telemetry):
    """Validate a sample ``telemetry`` object; legacy dicts without execution pass."""
    if not isinstance(telemetry, dict):
        return ["telemetry_not_object"]
    if "execution" not in telemetry:
        return []
    execution = telemetry["execution"]
    xs = telemetry.get("x64Stats")
    reasons = validate_execution(execution, xs)
    if isinstance(xs, dict) and "vcpu" in xs and isinstance(execution, dict):
        counts = execution.get("instructionCounts")
        devices = telemetry.get("devices")
        if isinstance(counts, dict) and isinstance(devices, dict) and _is_count(devices.get("retired")):
            if counts.get("total") != devices["retired"]:
                reasons.append("instruction_counts_devices_retired_mismatch")
    return reasons
