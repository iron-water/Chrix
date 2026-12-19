#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Targeted unit test for the x86-64 step-evidence schema gate in tools/chrix-x64-steps.py.

Offline and hermetic: no WSL, no dotnet, no git and no real evidence archive is touched.
Synthetic evidence directories are built in a temporary folder and `inputs()` is stubbed,
so only the schema / vector-manifest / result-line validation logic is exercised:

* schema 9 == the ten schema-8 vector rows plus the fixed V3Cases.Run() SHA-NI/x86-64-v3 line;
* schema 2..8 keep their own exact row counts and still reject the extra line;
* wrong / missing / duplicated / extra / out-of-order lines and forged digests are rejected.

Run: python -B tests/aot/test_step_archive.py
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import re
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools/chrix-x64-steps.py'
V3_SOURCE = ROOT / 'tests/x64/V3Cases.cs'


def load_tool():
    spec = importlib.util.spec_from_file_location('chrix_x64_steps', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mod = load_tool()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(schema):
    """Stub inputs(): an oracle file exists only from the schema that introduced it."""
    m = {'tests/x64/Program.cs': 'a' * 64, 'tools/chrix-x64-steps.py': 'b' * 64}
    for s, oracle in ((3, 'nop-oracle.c'), (4, 'xmm-oracle.c'), (5, 'loader-oracle.c'),
                      (6, 'mmx-oracle.c'), (7, 'fp64-oracle.c'), (8, 'rotate-oracle.c')):
        if schema >= s:
            m['tests/x64/' + oracle] = 'c' * 64
    if schema >= 9:
        m['tests/x64/V3Cases.cs'] = 'd' * 64
    return m


def result_lines(schema, vectors, v3_line=None):
    """Rebuild result.log exactly as tests/x64/Program.cs prints it for `schema`."""
    def tail(name):
        return ' sha256=' + vectors[name]['sha256']
    lines = ['PASS 512 native x86-64 vectors (32/64-bit ALU, defined flags), split execute/store faults '
             'and retries, unknown instruction and IRQ precision']
    lines.append('PASS 240 native TEST vectors (30 encodings), read/fetch faults and retries; '
                 'oracle.test.tsv' + tail('oracle.test.tsv'))
    if schema >= 3:
        lines.append('PASS 36 native NOP vectors (1..15 bytes), split fetch and retry; '
                     'oracle.nop.tsv' + tail('oracle.nop.tsv'))
    if schema >= 4:
        lines.append('PASS 58 native XMM vectors (PXOR/MOVDQU), registers, flags, memory and precise faults; '
                     'oracle.xmm.tsv' + tail('oracle.xmm.tsv'))
    if schema >= 5:
        lines.append('PASS 292 native loader vectors, MOVAPS permissions and REP restart; '
                     'oracle.loader.tsv' + tail('oracle.loader.tsv'))
    if schema >= 6:
        for bank in ('mmx', 'sse2i', 'x87env'):
            name = 'oracle.%s.tsv' % bank
            lines.append('PASS %d native %s vectors (7 encodings); %s%s'
                         % (vectors[name]['rows'], bank, name, tail(name)))
    if schema >= 7:
        lines.append('PASS 288 native scalar binary64 vectors; oracle.fp64.tsv' + tail('oracle.fp64.tsv'))
    if schema >= 8:
        lines.append('PASS 484 native rotate/flag vectors (RCL/RCR/CLC/STC/CMC/SAHF/LAHF); '
                     'oracle.rotate.tsv' + tail('oracle.rotate.tsv'))
    if schema >= 9:
        lines.append(mod.V3_RESULT if v3_line is None else v3_line)
    return lines


def build(root, schema, lines=None, report_edits=None, manifest_edits=None):
    """Write one synthetic evidence directory and return (dir, stub manifest)."""
    e = root / ('schema%d' % schema)
    e.mkdir(parents=True, exist_ok=True)
    vectors = {}
    for name, rows in mod.SCHEMAS[schema].items():
        data = b''.join(b'vector %d\n' % i for i in range(rows))
        (e / name).write_bytes(data)
        vectors[name] = {'rows': rows, 'sha256': sha(data)}
    text = '\n'.join(result_lines(schema, vectors) if lines is None else lines(vectors)) + '\n'
    (e / 'result.log').write_bytes(text.encode())
    (e / 'compiler.txt').write_text('cc (Ubuntu) test\n', encoding='utf-8')
    m = manifest(schema)
    if manifest_edits:
        m = manifest_edits(dict(m))
    report = {'schema': schema, 'time': '2026-01-01T00:00:00+00:00', 'inputs': dict(m), 'vectors': vectors,
              'logs': {n: sha((e / n).read_bytes()) for n in mod.LOGS}}
    if report_edits:
        report_edits(report)
    (e / 'report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return e, m


def build_legacy(root, lines=None):
    """Unversioned archive: 512 ALU rows only, `oracle.tsv` is itself a log."""
    e = root / 'legacy'
    e.mkdir(parents=True, exist_ok=True)
    data = b''.join(b'vector %d\n' % i for i in range(512))
    (e / 'oracle.tsv').write_bytes(data)
    (e / 'compiler.txt').write_text('cc (Ubuntu) test\n', encoding='utf-8')
    text = '\n'.join(lines or ['PASS 512 native x86-64 vectors (32/64-bit ALU), historical']) + '\n'
    (e / 'result.log').write_bytes(text.encode())
    m = {'tests/x64/Program.cs': 'a' * 64}
    report = {'time': '2026-01-01T00:00:00+00:00', 'inputs': dict(m),
              'logs': {n: sha((e / n).read_bytes()) for n in ('oracle.tsv', *mod.LOGS)}}
    (e / 'report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return e, m


def verify(e, m):
    """check() with inputs() stubbed; returns (ok, message)."""
    original = mod.inputs
    mod.inputs = lambda at=None: dict(m)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            mod.check(e)
        return True, ''
    except ValueError as ex:
        return False, str(ex)
    finally:
        mod.inputs = original


def main():
    checks = 0

    def case(label, expected_ok, e, m, needle=None):
        nonlocal checks
        ok, why = verify(e, m)
        good = ok == expected_ok and (needle is None or needle in why)
        print('%-4s %s (ok=%s%s)' % ('PASS' if good else 'FAIL', label, ok, '; ' + why if why else ''))
        if not good:
            raise SystemExit('unexpected verify result for: ' + label)
        checks += 1

    # The tool's fixed summary line must be the literal tests/x64/V3Cases.cs prints.
    literal = re.findall(r'Console\.WriteLine\("(PASS SHA-NI[^"]*)"\);', V3_SOURCE.read_text(encoding='utf-8'))
    assert literal == [mod.V3_RESULT], 'V3_RESULT drifted from tests/x64/V3Cases.cs'
    assert mod.SCHEMA == 9 and sorted(mod.SCHEMAS) == [2, 3, 4, 5, 6, 7, 8, 9]
    assert mod.SCHEMAS[9] == mod.VECTORS and len(mod.VECTORS) == 10
    print('PASS tool constants match tests/x64/V3Cases.cs and the 10-row vector manifest')
    checks += 1

    with tempfile.TemporaryDirectory(prefix='chrix-step-archive-') as tmp:
        root = Path(tmp)

        # --- accepted archives -------------------------------------------------
        e9, m9 = build(root, 9)
        case('schema 9 intact (10 vector rows + SHA-NI/v3 line)', True, e9, m9)

        e8, m8 = build(root, 8)
        case('schema 8 intact (10 vector rows, no extra line)', True, e8, m8)

        e7, m7 = build(root, 7)
        case('schema 7 intact (9 vector rows, no extra line)', True, e7, m7)

        e2, m2 = build(root, 2)
        case('schema 2 intact (2 vector rows, no extra line)', True, e2, m2)

        e, m = build_legacy(root)
        case('unversioned legacy archive (512 ALU rows only) accepted', True, e, m)

        e, m = build_legacy(root / 'legacy-extra',
                            ['PASS 512 native x86-64 vectors (32/64-bit ALU), historical', 'PASS extra row'])
        case('legacy archive with a second line rejected', False, e, m, '512 ALU vectors')

        # --- the reported conflict: schema 8 must not absorb the 11th line ----
        e, m = build(root / 'extra', 8, lines=lambda v: result_lines(8, v) + [mod.V3_RESULT])
        case('schema 8 + extra SHA-NI/v3 line rejected', False, e, m, 'requires 10')

        # --- schema 9 line discipline ------------------------------------------
        e, m = build(root / 'missing', 9, lines=lambda v: result_lines(9, v)[:-1])
        case('schema 9 missing SHA-NI/v3 line rejected', False, e, m, 'requires 11')

        e, m = build(root / 'wrong', 9, lines=lambda v: result_lines(9, v)[:-1] +
                     [mod.V3_RESULT.replace('all 7 opcodes', 'all 6 opcodes')])
        case('schema 9 altered SHA-NI/v3 line rejected', False, e, m, 'SHA-NI/x86-64-v3 gate')

        e, m = build(root / 'dup', 9, lines=lambda v: result_lines(9, v) + [mod.V3_RESULT])
        case('schema 9 duplicated SHA-NI/v3 line rejected', False, e, m, 'requires 11')

        e, m = build(root / 'swap', 9, lines=lambda v: result_lines(9, v)[:-2] + [mod.V3_RESULT,
                     result_lines(9, v)[-2]])
        case('schema 9 out-of-order SHA-NI/v3 line rejected', False, e, m)

        e, m = build(root / 'trailing', 9, lines=lambda v: result_lines(9, v) + ['PASS forged trailing line'])
        case('schema 9 extra trailing line rejected', False, e, m, 'requires 11')

        e, m = build(root / 'dup-rotate', 9, lines=lambda v: result_lines(9, v)[:-1] + [result_lines(9, v)[-2]])
        case('schema 9 SHA-NI/v3 line replaced by a duplicate rotate line rejected', False, e, m)

        e, m = build(root / 'wrong-sha', 9, lines=lambda v: result_lines(9, v)[:-2] + [
            'PASS 484 native rotate/flag vectors (RCL/RCR/CLC/STC/CMC/SAHF/LAHF); oracle.rotate.tsv sha256=' + 'f' * 64,
            mod.V3_RESULT])
        case('schema 9 forged rotate digest in result.log rejected', False, e, m, 'native rotate/flag result mismatch')

        # --- digest / manifest integrity ---------------------------------------
        def forge_vector(report):
            report['vectors']['oracle.rotate.tsv']['sha256'] = 'f' * 64

        e, m = build(root / 'forge-vector', 9, report_edits=forge_vector)
        case('schema 9 forged vector digest rejected', False, e, m, 'oracle.rotate.tsv')

        def forge_log(report):
            report['logs']['result.log'] = 'e' * 64

        e, m = build(root / 'forge-log', 9, report_edits=forge_log)
        case('schema 9 forged result.log digest rejected', False, e, m, 'result.log: SHA-256 mismatch')

        def forge_inputs(report):
            report['inputs']['tests/x64/Program.cs'] = 'z' * 64

        e, m = build(root / 'forge-inputs', 9, report_edits=forge_inputs)
        case('schema 9 forged inputs manifest rejected', False, e, m, 'recorded inputs')

        e, m = build(root / 'short-vector', 9)
        victim = e / 'oracle.rotate.tsv'
        victim.write_bytes(b''.join(victim.read_bytes().splitlines(keepends=True)[:-1]))
        case('schema 9 one vector row short rejected', False, e, m, 'oracle.rotate.tsv')

        e, m = build(root / 'gate-9', 9, manifest_edits=lambda d: {k: v for k, v in d.items()
                                                                   if k != 'tests/x64/V3Cases.cs'})
        case('schema 9 without tests/x64/V3Cases.cs in inputs rejected', False, e, m, 'schema does not match its oracle')

        e, m = build(root / 'gate-8', 8, manifest_edits=lambda d: {**d, 'tests/x64/V3Cases.cs': 'd' * 64})
        case('schema 8 claiming tests/x64/V3Cases.cs in inputs rejected', False, e, m, 'schema does not match its oracle')

        def bump_schema(report):
            report['schema'] = 10

        e, m = build(root / 'schema10', 9, report_edits=bump_schema)
        case('unknown schema 10 rejected', False, e, m, 'unsupported x64 step report schema')

    print('PASS %d schema-gate checks' % checks)


if __name__ == '__main__':
    main()
