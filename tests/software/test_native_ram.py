# SPDX-License-Identifier: GPL-2.0-or-later
"""Fast checks for the W4 user-side RAM harness in tests/software/native-ubuntu.py.

By default no guest or WSL distribution is started: the CLI is replaced by a fake Popen,
the job is inspected as text, and the newc cpio builder is checked with an independent parser.
The optional P8 real gate requires CHRIX_P8_CLI, CHRIX_P8_RUNTIME (worker directory), and
CHRIX_P8_ARM64_INIT (static ELF built from native/g2/test/p8-ram-guest.c). It boots ARM64
at 4096 and 5120 MiB with two vCPUs; run it only with an integrated runtime and enough host RAM.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('native_ubuntu', HERE / 'native-ubuntu.py')
nu = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nu)

HISTORICAL_NPM_REQ = ['UBUNTU:ubuntu:26.04:amd64', 'apple 3', 'pear 9', 'PKG:libc6:amd64',
                      'NATIVE-UBUNTU-TOOLS-PASS', 'CHRIX-AMD64-JOB-EXIT=37']
HISTORICAL_LOCKED_REQ = ['LOCKED-NPM-BEGIN', 'LOCKED-NPM-END', 'CHRIX-REGISTRY-SMOKE=42',
                         'LOCKED-NATIVE-SOFTWARE-PASS', 'CHRIX-AMD64-JOB-EXIT=37']


def parse_cpio(blob):
    """Independent newc reader (concatenated archives included) to check appended entries."""
    entries = []
    pos = 0
    while pos + 110 <= len(blob):
        if blob[pos:pos + 6] not in (b'070701', b'070702'):
            nxt = [i for i in (blob.find(b'070701', pos), blob.find(b'070702', pos)) if i >= 0]
            if not nxt:
                break
            pos = min(nxt)
            continue
        fields = [int(blob[pos + 6 + i * 8:pos + 14 + i * 8], 16) for i in range(13)]
        size, namesize = fields[6], fields[11]
        name = blob[pos + 110:pos + 110 + namesize].rstrip(b'\0').decode('ascii')
        start = (pos + 110 + namesize + 3) & ~3
        end = (start + size + 3) & ~3
        if name == 'TRAILER!!!':
            pos = end
            continue
        entries.append((name, fields[1], blob[start:start + size]))
        pos = end
    return entries


class FakeProc:
    def __init__(self, cmd, lines, returncode=0):
        self.cmd = list(cmd)
        self.stdout = iter([line if isinstance(line, bytes) else line.encode('utf-8') for line in lines])
        self.returncode = returncode

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        pass


def devices_line(mode='interp', cpus=1, machine=62):
    devices = {'rc': 0, 'machine': machine, 'cpus': cpus, 'mode': mode, 'largePages': False,
               'aot': False, 'hostMath': True, 'mathSteps': 4}
    if mode == 'jit':
        devices['compiled'] = 1000
    return '[devices] ' + json.dumps(devices) + '\n'


BROKER_LINE = '[broker] appContainer=true capabilities=0 workerElevated=False jobLimit=1 exit=0\n'


def npm_log(mode='interp', extra=()):
    return ['UBUNTU:ubuntu:26.04:amd64\n', 'apple 3\n', 'pear 9\n', 'PKG:libc6:amd64\n',
            'NATIVE-UBUNTU-TOOLS-PASS\n', 'NPM-BEGIN\n', 'NPM-END\n', 'CHRIX-AMD64-JOB-EXIT=37\n',
            *extra, devices_line(mode), BROKER_LINE]


def locked_log():
    return ['LOCKED-NPM-BEGIN\n', 'LOCKED-NPM-END\n', 'CHRIX-REGISTRY-SMOKE=42\n',
            'LOCKED-NATIVE-SOFTWARE-PASS\n', 'CHRIX-AMD64-JOB-EXIT=37\n',
            devices_line('jit'), BROKER_LINE]


def meminfo_lines(phase, total_kb, free_kb=200000, available_kb=300000):
    return [f'MEMINFO-BEGIN phase={phase}\n', f'MemTotal:       {total_kb} kB\n',
            f'MemFree:        {free_kb} kB\n', f'MemAvailable:   {available_kb} kB\n',
            'AnonPages:      1024 kB\n', f'MEMINFO-END phase={phase}\n']


def stress_log(expected, total_kb, stress_mib, allocated_mib, checked=97, bad=0,
               capacity='ok', exit_code=0, node=True, tsc=True, order=None):
    lines = []
    if capacity == 'ok':
        lines.append(f'MEM-STRESS-CAPACITY-OK expected_mib={expected} memtotal_kb={total_kb}\n')
        lines += meminfo_lines('boot', total_kb, free_kb=total_kb - 100000, available_kb=total_kb - 50000)
        if node:
            lines += [
                f'MEM-STRESS-NODE-BEGIN desired_mib={stress_mib} budget_mib={stress_mib} cap_mib={stress_mib} '
                f'chunk_mib=64 memtotal_kb={total_kb} memavailable_kb={total_kb - 50000}\n',
                f'MEM-STRESS-NODE-FILLED allocated_mib={allocated_mib} chunks={max(1, allocated_mib // 64)} '
                f'pages={allocated_mib * 256} ms=120 memavailable_kb=100000 memfree_kb=80000\n',
                *meminfo_lines('node-filled', total_kb, free_kb=80000, available_kb=100000),
                f'MEM-STRESS-NODE-VERIFY checked={checked} bad={bad} ms=4\n',
                f'MEM-STRESS-NODE-PASS allocated_mib={allocated_mib} pages={allocated_mib * 256} '
                f'checked={checked} ms=124 memavailable_kb={total_kb - 50000}\n',
                *meminfo_lines('after-node', total_kb, free_kb=total_kb - 100000, available_kb=total_kb - 50000),
            ]
        if tsc:
            lines += ['MEM-STRESS-TSC-PASS version=Version 7.0.2\n',
                      *meminfo_lines('final', total_kb, free_kb=total_kb - 100000, available_kb=total_kb - 50000),
                      f'MEM-STRESS-PASS expected_mib={expected} stress_mib={stress_mib}\n']
    else:
        lines.append(f'MEM-STRESS-CAPACITY-BAD expected_mib={expected} memtotal_kb={total_kb}\n')
    if order is not None:
        lines = order(lines)
    return lines + [devices_line('interp'), BROKER_LINE, f'CHRIX-AMD64-JOB-EXIT={exit_code}\n']


class RamOptionTests(unittest.TestCase):
    def test_ram_mib_accepts_w4_targets_and_rejects_bad_values(self):
        base = ['--cli', 'c', '--runtime', 'r', '--assets', 'a', '--out', 'o']
        self.assertEqual(nu.parser().parse_args(base).ram_mib, 768)
        for value in (1536, 4096, 8192, 128, 768):
            self.assertEqual(nu.parser().parse_args(base + ['--ram-mib', str(value)]).ram_mib, value)
        for bad in ('1000', '64', '16384', 'x', '4097'):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                nu.parser().parse_args(base + ['--ram-mib', bad])

    def test_stress_budget_is_bounded(self):
        self.assertEqual(nu.stress_budget_mib(1536), 960)
        self.assertEqual(nu.stress_budget_mib(4096), 2560)
        self.assertEqual(nu.stress_budget_mib(8192), 5120)
        self.assertEqual(nu.stress_budget_mib(128), 80)
        self.assertEqual(nu.stress_budget_mib(64), 64)
        self.assertLessEqual(nu.stress_budget_mib(8192), nu.STRESS_CAP_MIB)

    def test_capacity_bounds(self):
        self.assertEqual(nu.capacity_bounds(768), (768 * 1024 - 768 * 1024 // 5, 768 * 1024))
        self.assertEqual(nu.capacity_bounds(4096), (4096 * 1024 - 524288, 4096 * 1024))
        self.assertEqual(nu.capacity_bounds(8192), (8192 * 1024 - 524288, 8192 * 1024))

    def test_share_slot_matches_workspace_rule(self):
        self.assertEqual(nu.share_slot(Path('/mnt/c')), 'host')
        if os.name == 'nt':
            self.assertEqual(nu.share_slot(Path('C:/x/y')), 'c')
            self.assertEqual(nu.share_slot(Path('R:/x')), 'r')


class CpioTests(unittest.TestCase):
    def test_newc_cpio_round_trips_and_pads_to_512(self):
        blob = nu.newc_cpio([('init', 0o100755, b'#!/bin/sh\n'), ('data', 0o100644, b'abc')])
        self.assertEqual(len(blob) % 512, 0)
        entries = parse_cpio(blob)
        self.assertEqual([(name, mode, payload) for name, mode, payload in entries],
                         [('init', 0o100755, b'#!/bin/sh\n'), ('data', 0o100644, b'abc')])

    def test_build_job_cpio_replaces_existing_job_and_keeps_other_entries(self):
        base = nu.newc_cpio([('init', 0o100755, b'init'), ('job', 0o100755, b'old-job'), ('agent', 0o100755, b'agent')])
        out = nu.build_job_cpio(base, b'new-job')
        entries = parse_cpio(out)
        names = [name for name, _, _ in entries]
        self.assertEqual(names, ['init', 'agent', 'job'])
        self.assertEqual(names.count('job'), 1)
        self.assertEqual(dict((name, payload) for name, _, payload in entries)['job'], b'new-job')
        self.assertEqual(dict((name, payload) for name, _, payload in entries)['init'], b'init')
        self.assertEqual(len(out) % 512, 0)

    def test_build_job_cpio_replaces_job_in_concatenated_archive(self):
        native = nu.newc_cpio([('init', 0o100755, b'init')])
        concatenated = native + nu.newc_cpio([('job', 0o100755, b'old-job')])
        out = nu.build_job_cpio(concatenated, b'new-job')
        entries = parse_cpio(out)
        self.assertEqual([name for name, _, _ in entries], ['init', 'job'])
        self.assertEqual(dict((name, payload) for name, _, payload in entries)['job'], b'new-job')
        self.assertEqual(len(out) % 512, 0)

    def test_strip_cpio_entries_rejects_unknown_magic(self):
        with self.assertRaises(ValueError):
            nu.strip_cpio_entries(b'not-a-cpio' * 32, {'job'})


class ScriptTests(unittest.TestCase):
    def script(self, copies=('typescript', 'node_modules/@typescript')):
        return nu.stress_job_script(4096, 2560, 64, 256, '/mnt/c', 'typescript/bin/tsc', list(copies))

    def test_generated_job_contains_capacity_fast_exit_node_stress_and_tsc(self):
        text = self.script()
        self.assertIsNone(re.search(r'__[A-Z_]+__', text))
        for needle in ('EXPECTED_MIB=4096', 'STRESS_MIB=2560', 'CHUNK_MIB=64', 'RESERVE_MIB=256',
                       "SHARE_MNT='/mnt/c'", "TSC_ENTRY='typescript/bin/tsc'",
                       "for rel in 'typescript' 'node_modules/@typescript'",
                       'MEM-STRESS-CAPACITY-OK', 'MEM-STRESS-CAPACITY-BAD', 'exit 41',
                       '/proc/meminfo', 'MEMINFO-BEGIN phase=%s', 'MEMINFO-END phase=%s',
                       'MEM-STRESS-NODE-PASS', 'MEM-STRESS-NODE-VERIFY', 'Buffer.allocUnsafeSlow',
                       'MEM-STRESS-TSC-PASS', 'MEM-STRESS-TSC-FAIL', 'MEM-STRESS-PASS', 'exit 0'):
            self.assertIn(needle, text)

    def test_generated_job_quotes_copy_paths(self):
        text = self.script(copies=("a b", "c'd"))
        self.assertIn("for rel in 'a b' 'c'\\''d'; do", text)

    def test_embedded_node_script_is_syntactically_valid(self):
        node = shutil.which('node')
        if node is None:
            self.skipTest('node is not installed on this host')
        js = embedded_node_script(self.script())
        self.assertIn('MEM-STRESS-NODE-PASS', js)
        with tempfile.TemporaryDirectory(prefix='native-ram-js-') as tmp:
            path = Path(tmp) / 'stress.cjs'
            path.write_text(js, encoding='utf-8')
            result = subprocess.run([node, '--check', str(path)], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_embedded_node_stress_logic_runs_with_stubbed_meminfo(self):
        node = shutil.which('node')
        if node is None:
            self.skipTest('node is not installed on this host')
        js = embedded_node_script(self.script())
        stub = ("const __fs=require('node:fs');const __orig=__fs.readFileSync;\n"
                "__fs.readFileSync=function(p,...a){if(p==='/proc/meminfo')return "
                "'MemTotal: 8388608 kB\\nMemFree: 6000000 kB\\nMemAvailable: 7000000 kB\\n';"
                "return __orig(p,...a);};\n")
        with tempfile.TemporaryDirectory(prefix='native-ram-js-') as tmp:
            path = Path(tmp) / 'stress.cjs'
            path.write_text(stub + js, encoding='utf-8')
            result = subprocess.run([node, str(path), '64', '16', '256'], capture_output=True, timeout=90)
            out = result.stdout.decode(errors='replace')
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertIn('MEM-STRESS-NODE-FILLED allocated_mib=64 chunks=4 pages=16384', out)
            self.assertIn('MEM-STRESS-NODE-VERIFY checked=', out)
            self.assertRegex(out, r'MEM-STRESS-NODE-VERIFY checked=\d+ bad=0')
            self.assertIn('MEM-STRESS-NODE-PASS allocated_mib=64', out)
            self.assertIn('MEMINFO-BEGIN phase=node-filled', out)
            low = Path(tmp) / 'low.cjs'
            low.write_text(stub.replace('7000000', '300') + js, encoding='utf-8')
            result = subprocess.run([node, str(low), '64', '16', '256'], capture_output=True, timeout=90)
            self.assertEqual(result.returncode, 2)
            self.assertIn('MEM-STRESS-NODE-INSUFFICIENT', result.stdout.decode(errors='replace'))

    def test_generated_job_shell_syntax(self):
        shell = find_posix_shell()
        if shell is None:
            self.skipTest('no POSIX shell parser on this host')
        with tempfile.TemporaryDirectory(prefix='native-ram-sh-') as tmp:
            path = Path(tmp) / 'job.sh'
            path.write_text(self.script(), encoding='utf-8')
            result = subprocess.run([shell, '-n', path.as_posix()], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))


def embedded_node_script(text):
    start = text.index("<<'MEMSTRESSJS'\n") + len("<<'MEMSTRESSJS'\n")
    end = text.index('\nMEMSTRESSJS\n', start)
    return text[start:end] + '\n'


def find_posix_shell():
    candidates = [r'C:\Program Files\Git\usr\bin\sh.exe', r'C:\Program Files\Git\bin\bash.exe',
                  shutil.which('sh'), shutil.which('bash')]
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and 'system32' not in candidate.lower():
            return candidate
    return None


class MarkerParsingTests(unittest.TestCase):
    def test_parse_meminfo_blocks_reads_phases(self):
        lines = [line.rstrip('\n') for line in meminfo_lines('boot', 4000000) + meminfo_lines('final', 4000000)]
        blocks = nu.parse_meminfo_blocks(lines)
        self.assertEqual(set(blocks), {'boot', 'final'})
        self.assertEqual(blocks['boot']['MemTotal'], 4000000)
        self.assertEqual(blocks['boot']['MemAvailable'], 300000)

    def test_evaluate_stress_accepts_complete_evidence(self):
        meta = {'expectedMiB': 4096, 'stressMiB': 2560, 'chunkMiB': 64, 'reserveMiB': 256,
                'shareSlot': 'c', 'typescriptRoot': 'x', 'typescriptEntry': 'typescript/bin/tsc',
                'typescriptCopies': ['typescript'], 'jobSha256': '0' * 64}
        lines = [line.rstrip('\n') for line in stress_log(4096, 4000000, 2560, 2560)]
        result = nu.evaluate_stress(lines, meta)
        self.assertTrue(result['passed'])
        self.assertTrue(result['capacity']['ok'])
        self.assertEqual(set(result['meminfo']), {'boot', 'node-filled', 'after-node', 'final'})
        self.assertEqual(result['node']['verify'], {'checked': '97', 'bad': '0', 'ms': '4'})
        self.assertEqual(result['tsc']['version'], 'Version 7.0.2')

    def test_evaluate_stress_rejects_capacity_above_or_below_bounds(self):
        meta = {'expectedMiB': 4096, 'stressMiB': 2560, 'chunkMiB': 64, 'reserveMiB': 256,
                'shareSlot': 'c', 'typescriptRoot': 'x', 'typescriptEntry': 'typescript/bin/tsc',
                'typescriptCopies': ['typescript'], 'jobSha256': '0' * 64}
        for total in (1500000, 4096 * 1024 + 1):
            lines = [line.rstrip('\n') for line in stress_log(4096, total, 2560, 2560)]
            result = nu.evaluate_stress(lines, meta)
            self.assertFalse(result['passed'], total)
            self.assertFalse(result['capacity']['ok'], total)

    def test_evaluate_stress_requires_capacity_marker_before_node(self):
        meta = {'expectedMiB': 4096, 'stressMiB': 2560, 'chunkMiB': 64, 'reserveMiB': 256,
                'shareSlot': 'c', 'typescriptRoot': 'x', 'typescriptEntry': 'typescript/bin/tsc',
                'typescriptCopies': ['typescript'], 'jobSha256': '0' * 64}

        def swap(lines):
            capacity = next(line for line in lines if line.startswith('MEM-STRESS-CAPACITY-OK'))
            rest = [line for line in lines if not line.startswith('MEM-STRESS-CAPACITY-OK')]
            node_begin = next(i for i, line in enumerate(rest) if line.startswith('MEM-STRESS-NODE-BEGIN'))
            rest.insert(node_begin + 1, capacity)
            return rest

        lines = [line.rstrip('\n') for line in stress_log(4096, 4000000, 2560, 2560, order=swap)]
        self.assertFalse(nu.evaluate_stress(lines, meta)['passed'])

    def test_evaluate_stress_rejects_bad_verify_or_missing_tsc(self):
        meta = {'expectedMiB': 4096, 'stressMiB': 2560, 'chunkMiB': 64, 'reserveMiB': 256,
                'shareSlot': 'c', 'typescriptRoot': 'x', 'typescriptEntry': 'typescript/bin/tsc',
                'typescriptCopies': ['typescript'], 'jobSha256': '0' * 64}
        bad = [line.rstrip('\n') for line in stress_log(4096, 4000000, 2560, 2560, bad=1)]
        self.assertFalse(nu.evaluate_stress(bad, meta)['passed'])
        missing = [line.rstrip('\n') for line in stress_log(4096, 4000000, 2560, 2560, tsc=False)]
        self.assertFalse(nu.evaluate_stress(missing, meta)['passed'])

    def test_evaluate_stress_rejects_capacity_fast_exit(self):
        meta = {'expectedMiB': 4096, 'stressMiB': 2560, 'chunkMiB': 64, 'reserveMiB': 256,
                'shareSlot': 'c', 'typescriptRoot': 'x', 'typescriptEntry': 'typescript/bin/tsc',
                'typescriptCopies': ['typescript'], 'jobSha256': '0' * 64}
        lines = [line.rstrip('\n') for line in stress_log(4096, 1500000, 2560, 0, capacity='bad', exit_code=41)]
        result = nu.evaluate_stress(lines, meta)
        self.assertFalse(result['passed'])
        self.assertIn('MEM-STRESS-CAPACITY-BAD', result['markers'])
        self.assertIsNone(result['node']['pass'])


@unittest.skipUnless(os.name == 'nt', 'native-ubuntu.py uses Windows CreateProcess flags')
class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='native-ram-test-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.assets = self.tmp / 'assets'
        self.assets.mkdir()
        (self.assets / 'root.bin').write_bytes(b'root-image')
        (self.assets / 'blank.ext4').write_bytes(b'blank-upper')
        self.base_initrd = nu.newc_cpio([('init', 0o100755, b'#!/bin/sh\n'), ('agent', 0o100755, b'agent')])
        (self.assets / 'native.cpio').write_bytes(self.base_initrd)
        (self.assets / 'job.cpio').write_bytes(nu.newc_cpio([('job', 0o100755, b'#!/bin/sh\nexit 37\n')]))
        manifest = {'Version': 1, 'Architecture': 'amd64', 'Initrd': 'native.cpio', 'Root': 'root.bin', 'Blank': 'blank.ext4'}
        for key in ('Root', 'Initrd', 'Blank'):
            manifest[key + 'Sha'] = nu.sha(self.assets / manifest[key])
        (self.assets / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        self.rt = self.tmp / 'rt'
        (self.rt / 'worker').mkdir(parents=True)
        (self.rt / 'worker' / 'chrix-device-shim.dll').write_bytes(b'shim')
        (self.rt / 'x64').mkdir()
        (self.rt / 'x64' / 'chrix-kernel.dll').write_bytes(b'kernel')
        self.cli = self.tmp / 'chrix.exe'
        self.cli.write_bytes(b'MZ')
        self.ts = self.tmp / 'ts'
        (self.ts / 'typescript' / 'bin').mkdir(parents=True)
        (self.ts / 'typescript' / 'bin' / 'tsc').write_bytes(b'#!/usr/bin/env node\n')
        (self.ts / 'typescript' / 'package.json').write_text('{"name":"typescript","version":"7.0.2"}', encoding='utf-8')
        (self.ts / 'node_modules' / '@typescript' / 'typescript-linux-x64' / 'lib').mkdir(parents=True)
        (self.ts / 'node_modules' / '@typescript' / 'typescript-linux-x64' / 'lib' / 'tsc').write_bytes(b'bin')
        (self.ts / 'node').write_bytes(b'node')

    def args(self, *extra):
        self.out_index = getattr(self, 'out_index', 0) + 1
        self.out_dir = self.tmp / f'out{self.out_index}'
        return nu.parser().parse_args(['--cli', str(self.cli), '--runtime', str(self.rt / 'worker'),
                                       '--assets', str(self.assets), '--out', str(self.out_dir), *extra])

    def run_harness(self, args, lines, returncode=0):
        calls = []

        def fake_popen(cmd, **kwargs):
            calls.append(list(cmd))
            return FakeProc(cmd, lines, returncode)

        with mock.patch.object(nu.subprocess, 'Popen', side_effect=fake_popen), contextlib.redirect_stdout(io.StringIO()):
            code = nu.main(args)
        report_path = next(self.out_dir.glob('native-*/report.json'))
        return code, json.loads(report_path.read_text(encoding='utf-8')), calls, report_path.parent

    def test_default_npm_command_keeps_768_and_evidence(self):
        code, report, calls, _ = self.run_harness(self.args(), npm_log())
        self.assertEqual(code, 0)
        self.assertTrue(report['passed'])
        self.assertEqual(report['requested'], HISTORICAL_NPM_REQ)
        self.assertEqual(report['ramMiB'], 768)
        self.assertIsNone(report['memoryStress'])
        self.assertIsInstance(report['installHostSeconds'], float)
        self.assertEqual(set(report['sha256']), {'job.cpio', 'manifest.json', 'chrix-device-shim.dll', 'chrix-kernel.dll', 'boot.log'})
        cmd = calls[0]
        self.assertEqual(cmd[1], 'boot')
        self.assertEqual(cmd[4], 'console=hvc0 rdinit=/init')
        self.assertEqual(cmd[5], '768')
        self.assertEqual(cmd[6], 'interp')
        self.assertNotIn('--share-ro', cmd)
        self.assertIn('--offline', cmd)
        self.assertEqual(cmd[cmd.index('--cpus') + 1], '1')

    def test_ram_mib_is_passed_to_cli_for_w4_targets(self):
        for ram in (1536, 4096, 8192):
            code, report, calls, _ = self.run_harness(self.args('--ram-mib', str(ram)), npm_log())
            self.assertEqual(code, 0)
            self.assertTrue(report['passed'])
            self.assertEqual(report['ramMiB'], ram)
            self.assertEqual(calls[0][5], str(ram))

    def test_locked_and_node_required_lists_unchanged(self):
        code, report, _, _ = self.run_harness(self.args('--locked', '--mode', 'jit'), locked_log())
        self.assertEqual(code, 0)
        self.assertEqual(report['requested'], HISTORICAL_LOCKED_REQ)
        code, report, _, _ = self.run_harness(
            self.args('--node'), npm_log(extra=['ENGINE:linux:x64:v26.14.0\n', 'NATIVE-NODE-NPM=42\n']))
        self.assertEqual(code, 0)
        self.assertEqual(report['requested'], HISTORICAL_NPM_REQ + ['ENGINE:linux:x64:v26.14.0', 'NATIVE-NODE-NPM=42'])

    def test_memory_stress_passes_with_explicit_typescript_root(self):
        args = self.args('--ram-mib', '4096', '--memory-stress', '--typescript-root', str(self.ts))
        budget = nu.stress_budget_mib(4096)
        code, report, calls, _ = self.run_harness(args, stress_log(4096, 4000000, budget, budget))
        self.assertEqual(code, 0)
        self.assertTrue(report['passed'])
        ms = report['memoryStress']
        self.assertTrue(ms['passed'])
        self.assertEqual(ms['expectedMiB'], 4096)
        self.assertEqual(ms['stressMiB'], 2560)
        self.assertTrue(ms['capacity']['ok'])
        self.assertEqual(ms['capacity']['memTotalKb'], 4000000)
        self.assertEqual(set(ms['meminfo']), {'boot', 'node-filled', 'after-node', 'final'})
        self.assertEqual(ms['meminfo']['boot']['MemTotal'], 4000000)
        self.assertEqual(ms['node']['pass']['allocated_mib'], '2560')
        self.assertEqual(ms['tsc']['version'], 'Version 7.0.2')
        self.assertEqual(ms['jobExit'], 0)
        self.assertEqual(ms['typescriptEntry'], 'typescript/bin/tsc')
        self.assertEqual(ms['typescriptCopies'], ['typescript', 'node_modules/@typescript'])
        self.assertEqual(report['requested'], list(nu.STRESS_MARKERS) + ['CHRIX-AMD64-JOB-EXIT=0'])
        cmd = calls[0]
        self.assertEqual(cmd[5], '4096')
        self.assertIn('chrix.share=ro:' + ms['shareSlot'], cmd[4])
        self.assertEqual(cmd[cmd.index('--share-ro') + 1], str(self.ts.resolve()))
        self.assertEqual(Path(cmd[2]).name, 'memory-stress.cpio')
        self.assertIn('memory-stress.cpio', report['sha256'])
        self.assertEqual((self.assets / 'native.cpio').read_bytes(), self.base_initrd)
        entries = parse_cpio(Path(cmd[2]).read_bytes())
        names = [name for name, _, _ in entries]
        self.assertEqual(names.count('job'), 1)
        self.assertIn('init', names)
        job = next(payload for name, _, payload in entries if name == 'job').decode('utf-8')
        self.assertIn('EXPECTED_MIB=4096', job)
        self.assertIn('STRESS_MIB=2560', job)
        self.assertIn("TSC_ENTRY='typescript/bin/tsc'", job)
        self.assertIn("for rel in 'typescript' 'node_modules/@typescript'", job)
        self.assertEqual(hashlib.sha256(job.encode('utf-8')).hexdigest(), ms['jobSha256'])

    def test_memory_stress_capacity_mismatch_fails(self):
        args = self.args('--ram-mib', '4096', '--memory-stress', '--typescript-root', str(self.ts))
        code, report, _, _ = self.run_harness(args, stress_log(4096, 1500000, 2560, 0, capacity='bad', exit_code=41))
        self.assertEqual(code, 1)
        self.assertFalse(report['passed'])
        self.assertFalse(report['memoryStress']['passed'])
        self.assertIn('MEM-STRESS-CAPACITY-BAD', report['memoryStress']['markers'])
        self.assertEqual(report['memoryStress']['jobExit'], 41)
        self.assertIsNone(report['memoryStress']['node']['pass'])
        # Marker claims OK but the recorded MemTotal is a 1536 MiB cap: the host arithmetic rejects it.
        code, report, _, _ = self.run_harness(args, stress_log(4096, 1500000, 2560, 2560))
        self.assertEqual(code, 1)
        self.assertFalse(report['memoryStress']['passed'])
        self.assertFalse(report['memoryStress']['capacity']['ok'])

    def test_memory_stress_requires_explicit_typescript_root(self):
        with self.assertRaises(ValueError):
            self.run_harness(self.args('--memory-stress'), [])
        with self.assertRaises(ValueError):
            self.run_harness(self.args('--memory-stress', '--locked', '--typescript-root', str(self.ts)), [])
        with self.assertRaises(ValueError):
            self.run_harness(self.args('--memory-stress', '--node', '--typescript-root', str(self.ts)), [])
        with self.assertRaises(ValueError):
            self.run_harness(self.args('--typescript-root', str(self.ts)), [])
        empty = self.tmp / 'empty'
        empty.mkdir()
        with self.assertRaises(ValueError):
            self.run_harness(self.args('--memory-stress', '--typescript-root', str(empty)), [])

    def test_find_typescript_root_is_explicit_only(self):
        found = nu.find_typescript_root(self.ts)
        self.assertEqual(found['tscRel'], 'typescript/bin/tsc')
        self.assertEqual(found['copies'], ['typescript', 'node_modules/@typescript'])
        self.assertEqual(found['node'], (self.ts / 'node').resolve())
        with self.assertRaises(ValueError):
            nu.find_typescript_root(self.tmp / 'missing')


P8_ENV = ('CHRIX_P8_CLI', 'CHRIX_P8_RUNTIME', 'CHRIX_P8_ARM64_INIT')
P8_MARKER = re.compile(r'P8-ARM64-RAM-PASS memTotalKb=(\d+) online=2 lse=20000 exclusive=20000')


def p8_arm64_passes(rc, output, ram_mib):
    lines = output.splitlines()
    markers = [P8_MARKER.fullmatch(s) for s in lines if s.startswith('P8-ARM64-RAM-')]
    rows = [s.removeprefix('[devices] ') for s in lines if s.startswith('[devices] ')]
    if rc != 0 or not nu.isolated_exit(lines) or len(markers) != 1 or markers[0] is None or len(rows) != 1:
        return False
    lo, hi = nu.capacity_bounds(ram_mib)
    total = int(markers[0][1])
    if not lo <= total <= hi or ram_mib > 4096 and total <= 4096 * 1024:
        return False
    try:
        d = json.loads(rows[0])
    except ValueError:
        return False
    return (isinstance(d, dict) and d.get('rc') == 0 and d.get('machine') == 183
            and d.get('cpus') == 2 and d.get('mode') == 'jit'
            and type(d.get('compiled')) is int and d['compiled'] > 0)


class Arm64RamEvidenceTests(unittest.TestCase):
    def test_requires_capacity_smp_and_arm64_under_the_real_broker_contract(self):
        marker = 'P8-ARM64-RAM-PASS memTotalKb=5000000 online=2 lse=20000 exclusive=20000\n'
        devices = devices_line('jit', cpus=2, machine=183)
        valid = marker + devices + BROKER_LINE
        self.assertTrue(p8_arm64_passes(0, valid, 5120))
        self.assertFalse(p8_arm64_passes(2, valid, 5120))
        for bad in (valid.replace('5000000', '4000000'), valid.replace('183', '62'),
                    valid.replace('exclusive=20000', 'exclusive=19999'),
                    valid.replace('online=2', 'online=1'), valid.replace('"compiled": 1000', '"compiled": 0'),
                    valid.replace('capabilities=0', 'capabilities=1'), valid + marker):
            self.assertFalse(p8_arm64_passes(0, bad, 5120), bad)

    @unittest.skipUnless(os.name == 'nt' and any(os.getenv(k) for k in P8_ENV), 'opt in with CHRIX_P8_* on Windows')
    def test_real_arm64_4gib_and_above(self):
        cli, runtime, init = (Path(os.environ[k]).resolve(strict=True) for k in P8_ENV)
        binary = init.read_bytes()
        self.assertEqual(binary[:6], b'\x7fELF\x02\x01')
        self.assertEqual(int.from_bytes(binary[18:20], 'little'), 183)
        with tempfile.TemporaryDirectory(prefix='p8-arm64-ram-') as d:
            work = Path(d)
            archive = work / 'p8-arm64.cpio'
            archive.write_bytes(nu.newc_cpio([('dev', 0o40755, b''), ('proc', 0o40755, b''),
                                              ('init', 0o100755, binary)]))
            for ram in (4096, 5120):
                with self.subTest(ram=ram):
                    env = dict(os.environ, CHRIX_HOME=str(work / f'home-{ram}'), CHRIX_RUNTIME=str(runtime),
                               CHRIX_NO_WARM_POOL='1')
                    p = subprocess.run([str(cli), 'boot', str(archive), nu.sha(archive), 'console=hvc0 rdinit=/init',
                                        str(ram), 'jit', '--arch', 'arm64', '--offline', '--cpus', '2', '--timeout', '120'],
                                       cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', timeout=140,
                                       creationflags=subprocess.CREATE_NO_WINDOW)
                    self.assertTrue(p8_arm64_passes(p.returncode, p.stdout, ram), p.stdout[-12000:])


if __name__ == '__main__':
    unittest.main(verbosity=2)
