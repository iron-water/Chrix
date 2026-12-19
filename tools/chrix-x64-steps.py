"""Run native x86-64 step comparisons, or verify their recorded evidence offline."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid

R = Path(__file__).resolve().parents[1]
B = R / '.work/product/x64'
LEGACY_BASE = '25b2b7a9e33ac425bd5736eb6f82445fa73f86ce'
SOURCES = ('native/x64/Engine.cs', 'native/g2/managed/Memory.cs', 'native/g2/managed/Engine.cs', 'tools/chrix-x64-steps.py')
V2_VECTORS = {'oracle.tsv': 512, 'oracle.test.tsv': 240}
V3_VECTORS = {**V2_VECTORS, 'oracle.nop.tsv': 36}
V4_VECTORS = {**V3_VECTORS, 'oracle.xmm.tsv': 58}
V5_VECTORS = {**V4_VECTORS, 'oracle.loader.tsv': 292}
V6_VECTORS = {**V5_VECTORS, 'oracle.mmx.tsv': 1333, 'oracle.sse2i.tsv': 976, 'oracle.x87env.tsv': 95}
V7_VECTORS = {**V6_VECTORS, 'oracle.fp64.tsv': 288}
VECTORS = {**V7_VECTORS, 'oracle.rotate.tsv': 484}
SCHEMAS = {2: V2_VECTORS, 3: V3_VECTORS, 4: V4_VECTORS, 5: V5_VECTORS, 6: V6_VECTORS, 7: V7_VECTORS, 8: VECTORS, 9: VECTORS}
SCHEMA = 9
# Schema 9 adds exactly one line after the ten vector rows: the fixed V3Cases.Run() summary for the
# SHA-NI/x86-64-v3 gate (that gate has no oracle file, so the line is attested verbatim by text and by
# the tests/x64/V3Cases.cs digest inside `inputs`). Rows, vectors and every digest check stay as schema 8.
V3_RESULT = ('PASS SHA-NI (all 7 opcodes, SHA-1 + SHA-256 RFC/FIPS vectors in interp+IL) and x86-64-v3 '
             '(XFP4/XSAVE CPUID+downgrade, XGETBV, MOVBE, LZCNT/TZCNT, BMI1, BMI2, F16C, FMA3, VGATHER*, '
             'VPERM*/VPBLEND*/VTEST*/VAES*, JRCXZ/JECXZ, AVX/AVX2 256-bit, VZEROUPPER, alignment/split-page '
             'precision, F0.2 0x8C/IRETQ/VLDDQU/VPMASKMOV/VMASKMOV)')
LOGS = ('compiler.txt', 'result.log')


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inputs(at=None):
    if not at:
        tests = [p.relative_to(R).as_posix() for p in (R/'tests/x64').iterdir() if p.is_file()]
        extra=[p.relative_to(R).as_posix() for p in (R/'native/x64').glob('Engine.*.cs')]
        return {n: digest((R/n).read_bytes()) for n in [*tests, *SOURCES, *extra,'native/x64/host-math.asm','native/x64/math-forms.tsv','native/x64/emit-math.py','native/x64/catalog.py']}
    # Archives attest to their recorded sources, not today's checkout. Read tracked source
    # blobs only; never check out old code, run it, or fetch a private evidence directory.
    need(re.fullmatch('[0-9a-fA-F]{7,40}', at), '--at requires a local commit SHA')
    def git(*args):
        return subprocess.check_output(['git', '-C', R, *args])
    names = git('ls-tree', '-r', '--name-only', at, '--', 'tests/x64').decode().splitlines()
    tests = [n for n in names if Path(n).parent.as_posix() == 'tests/x64']
    optional=[n for n in git('ls-tree','-r','--name-only',at,'--','native/x64').decode().splitlines() if (Path(n).name.startswith('Engine.') and n.endswith('.cs') and Path(n).name!='Engine.cs') or Path(n).name in ('host-math.asm','math-forms.tsv','emit-math.py','catalog.py')]
    return {n: digest(git('show', f'{at}:{n}')) for n in [*tests, *SOURCES, *optional]}


def vector(e, name, rows):
    data = (e/name).read_bytes()
    lines = data.splitlines()
    need(len(lines) == rows and all(lines), f'{name}: expected {rows} nonempty rows, found {len(lines)}')
    return {'rows': rows, 'sha256': digest(data)}


def check(e, at=None):
    j = json.loads((e/'report.json').read_text())
    legacy = 'schema' not in j
    if legacy:
        need(set(j) == {'time', 'inputs', 'logs'} and 'tests/x64/ScalarTestCases.cs' not in j['inputs'],
             'unversioned extended evidence: rerun to bind the extra vectors')
        at = at or LEGACY_BASE
    else:
        need(j['schema'] in SCHEMAS, 'unsupported x64 step report schema')
        need((j['schema'] >= 3) == ('tests/x64/nop-oracle.c' in j['inputs']) and
             (j['schema'] >= 4) == ('tests/x64/xmm-oracle.c' in j['inputs']) and
             (j['schema'] >= 5) == ('tests/x64/loader-oracle.c' in j['inputs']) and
             (j['schema'] >= 6) == ('tests/x64/mmx-oracle.c' in j['inputs']) and
             (j['schema'] >= 7) == ('tests/x64/fp64-oracle.c' in j['inputs']) and
             (j['schema'] >= 8) == ('tests/x64/rotate-oracle.c' in j['inputs']) and
             (j['schema'] >= 9) == ('tests/x64/V3Cases.cs' in j['inputs']), 'report schema does not match its oracle')
    need(j['inputs'] == inputs(at), 'recorded inputs do not match the selected sources')
    logs = ('oracle.tsv', *LOGS) if legacy else LOGS
    need(set(j['logs']) == set(logs), 'incomplete or unexpected log manifest')
    for n in logs:
        need(digest((e/n).read_bytes()) == j['logs'][n], f'{n}: SHA-256 mismatch')
    lines = (e/'result.log').read_text().splitlines()
    need(lines and lines[0].startswith('PASS 512 native x86-64 vectors ('), 'missing native ALU result')
    if legacy:
        vector(e, 'oracle.tsv', 512)
        need(len(lines) == 1, 'legacy evidence can attest only to the 512 ALU vectors')
        print(f'PASS historical 512 native ALU vectors only (source {at}); not a current-engine run')
        return
    vectors = SCHEMAS[j['schema']]
    need(set(j['vectors']) == set(vectors), 'incomplete or unexpected vector manifest')
    for name, rows in vectors.items():
        need(vector(e, name, rows) == j['vectors'][name], f'{name}: row count or SHA-256 mismatch')
    test_sha = j['vectors']['oracle.test.tsv']['sha256']
    rows_expected = len(vectors) + (1 if j['schema'] >= 9 else 0)
    need(len(lines) == rows_expected,
         f'result.log has {len(lines)} lines, schema {j["schema"]} requires {rows_expected}')
    need(lines[1].startswith('PASS 240 native TEST vectors (30 encodings),')
         and lines[1].endswith('oracle.test.tsv sha256=' + test_sha), 'native TEST result does not match its vectors')
    if j['schema'] >= 3:
        need(lines[2].startswith('PASS 36 native NOP vectors (1..15 bytes),') and
             lines[2].endswith('oracle.nop.tsv sha256=' + j['vectors']['oracle.nop.tsv']['sha256']),
             'native NOP result does not match its vectors')
    if j['schema'] >= 4:
        need(lines[3].startswith('PASS 58 native XMM vectors (PXOR/MOVDQU),') and
             lines[3].endswith('oracle.xmm.tsv sha256=' + j['vectors']['oracle.xmm.tsv']['sha256']),
             'native XMM result does not match its vectors')
    if j['schema'] >= 5:
        need(lines[4].startswith(f"PASS {VECTORS['oracle.loader.tsv']} native loader vectors,") and
             lines[4].endswith('oracle.loader.tsv sha256=' + j['vectors']['oracle.loader.tsv']['sha256']),
             'native loader result does not match its vectors')
    if j['schema'] >= 6:
        for i,bank in enumerate(('mmx','sse2i','x87env'),5):
            name=f'oracle.{bank}.tsv'
            need(lines[i].startswith(f'PASS {vectors[name]} native {bank} vectors (') and
                 lines[i].endswith(name+' sha256='+j['vectors'][name]['sha256']), name+': native result mismatch')
    if j['schema'] >= 7:
        need(lines[8]=='PASS 288 native scalar binary64 vectors; oracle.fp64.tsv sha256='+j['vectors']['oracle.fp64.tsv']['sha256'],'native binary64 result mismatch')
    if j['schema'] >= 8:
        need(lines[9]=='PASS 484 native rotate/flag vectors (RCL/RCR/CLC/STC/CMC/SAHF/LAHF); oracle.rotate.tsv sha256='+j['vectors']['oracle.rotate.tsv']['sha256'],'native rotate/flag result mismatch')
    if j['schema'] >= 9:
        need(lines[10]==V3_RESULT,'native SHA-NI/x86-64-v3 gate result mismatch')
    if at:
        print(f'Archived evidence for source {at}:')
    print('\n'.join(lines))


def run():
    e = B / ('steps-' + uuid.uuid4().hex[:10])
    e.mkdir(parents=True)
    subprocess.run(['wsl', '-d', 'Ubuntu-26.04', '--cd', R, '--exec', 'bash', '-eu', '-c',
                    'test "$(uname -m)" = x86_64; out=$1; cc -O2 -mno-red-zone -Wall -Wextra -Werror tests/x64/oracle.c -o "$out/oracle"; '
                    'cc -O2 -msse2 -mno-avx -Wall -Wextra -Werror tests/x64/fp64-oracle.c -o "$out/fp-oracle"; "$out/fp-oracle" > "$out/oracle.fp64.tsv"; '
                    'cc -O2 -mno-red-zone -Wall -Wextra -Werror tests/x64/rotate-oracle.c -o "$out/rotate-oracle"; "$out/rotate-oracle" > "$out/oracle.rotate.tsv"; '
                    '"$out/oracle" > "$out/oracle.tsv"; '
                    'cc -O2 -Wall -Wextra -Werror tests/x64/nop-oracle.c tests/x64/nop-oracle.S -o "$out/nop-oracle"; '
                    '"$out/nop-oracle" > "$out/oracle.nop.tsv"; '
                    'cc -O2 -msse2 -mno-avx -Wall -Wextra -Werror tests/x64/xmm-oracle.c tests/x64/xmm-oracle.S -o "$out/xmm-oracle"; '
                    '"$out/xmm-oracle" > "$out/oracle.xmm.tsv"; '
                    'cc -O2 -mno-avx -Wall -Wextra -Werror tests/x64/loader-oracle.c tests/x64/loader-oracle.S -o "$out/loader-oracle"; '
                    '"$out/loader-oracle" > "$out/oracle.loader.tsv"; '
                    'cc -O2 -mno-avx -Wall -Wextra -Werror tests/x64/mmx-oracle.c tests/x64/mmx-oracle.S -o "$out/packed-oracle"; '
                    'for bank in mmx sse2i x87env; do "$out/packed-oracle" "$bank" > "$out/oracle.$bank.tsv"; done; '
                    'cc --version | head -1 > "$out/compiler.txt"',
                    'bash', e.relative_to(R).as_posix()], check=True)
    out = B/'steps-runner'
    subprocess.run(['dotnet', 'build', R/'tests/x64/Arithmetic.csproj', '-c', 'Release', '--artifacts-path',
                    B/'steps-objects', '-o', out, '--nologo'], check=True)
    result = subprocess.run([out/'Arithmetic.exe', e/'oracle.tsv'], stdout=subprocess.PIPE, check=True)
    (e/'result.log').write_bytes(result.stdout.replace(b'\r\n', b'\n'))
    report = {'schema': SCHEMA, 'time': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'inputs': inputs(),
              'vectors': {n: vector(e, n, rows) for n, rows in VECTORS.items()},
              'logs': {n: digest((e/n).read_bytes()) for n in LOGS}}
    (e/'report.json').write_text(json.dumps(report, indent=2) + '\n')
    check(e)
    print('Evidence:', e)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='task', required=True)
    commands.add_parser('run')
    verify = commands.add_parser('verify')
    verify.add_argument('evidence', type=Path, help='evidence directory printed by run (or an independently supplied archive)')
    verify.add_argument('--at', help='verify archived evidence against this local source commit, not the checkout')
    args = parser.parse_args()
    try:
        run() if args.task == 'run' else check(args.evidence, args.at)
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError) as ex:
        sys.exit('FAIL: ' + str(ex))
