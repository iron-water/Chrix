# Frozen agent CLI exam: git, grep and short scripts

This is a **development diagnostic** for the latency an agent pays when it drives a
guest one command at a time. It is not a product feature percentage and it is not a
whole-product performance certificate.

One operation is one host→guest invocation — `chrix run` on one side and
`wsl --exec` on the other — timed from process creation to exit on the **same host
monotonic clock**, so each backend's own transport and guest process startup are
included. An agent runs these commands thousands of times a day; boot, fixture
preparation and tool installation are excluded and reported separately.

| Workload | Command | What it exercises |
| --- | --- | --- |
| `grep-tree` | `grep -rn --include='*.c' chrix_needle src \| sort` | Directory traversal, per-file `open`/`read`, process startup |
| `find-count` | `find src -type f -name '*.c' \| wc -l` | Walk-only metadata path, no file contents |
| `awk-tally` | `awk -f tools/tally.awk src/index.txt` | A short interpreter script over a fixed 2,000-row input |
| `shell-loop` | `sh -c 'while …; do …; done'` | Shell arithmetic loop, no fork inside the loop |
| `python-scan` | `python3 -c 'hashlib + pathlib over 240 files'` | Interpreter startup plus real file I/O |
| `git-status` | `git status --porcelain` | Index + worktree lstat sweep |
| `git-log` | `git log --format=%H %s` | Loose-object/pack traversal |
| `git-diff` | `git diff` | Modified-file diff against the index |

`git` is measured only when the guest provides `/usr/bin/git`. The stock Ubuntu
cloud image does not, so supply pinned packages with repeated
`--tool NAME=/path/to/file.deb` (each file is hashed into the report and installed
with `chrix pkg install-local`, in the order given). The cloud image also lacks
`perl`, `liberror-perl`, `libcurl3t64-gnutls` and `git-man`, so a git tool set has
to be supplied as that closure. Without it the three git rows are recorded under
`skipped` with the reason; they are never estimated.

## Fixture and oracle

`prepare.sh` builds the fixture inside each guest from this script alone — no clock,
no locale, no host path, no package manager. It creates 240 generated `.c` files
across 12 directories, a 2,000-row `index.txt`, an `awk` program, and (when `git`
exists) a two-commit repository with one modified and one untracked file. The last
lines it prints are the oracles the runner compares: `git=<HEAD sha>` (a whole-worktree
digest) and `files=240`.

Freeze the oracle **from the reference** once, then review the `inputs.json` diff:

```powershell
python -B tests/agent-ops/run.py --freeze tests/agent-ops/inputs.json --distro Ubuntu-26.04
```

`inputs.json` pins `prepare.sh`, the exact argv table, and the expected exit code,
byte count and SHA-256 of every observed output. The collector refuses to run when
`prepare.sh` or the argv table changed since the freeze, so a drifted workload or a
re-recorded oracle is a visible diff, never a silent new baseline.

## Collecting a sample

The WSL2 distribution must already be running; the collector never installs,
starts, stops or reconfigures it.

```powershell
python -B tests/agent-ops/run.py --bundle $bundle --bundle-pin $pin `
  --input-pin $inputPin --distro Ubuntu-26.04 --pairs 8
```

For a package with Machine API v1, add `--private-daemon` to collect execution statistics. The test starts a private chrixd with `chrix.x64-stats=1`, keeps its connection open during measurement and checks the idle exit. This mode requires valid execution telemetry. The CLI filters developer flags when it starts a service on demand. The default command also supports older packages without a daemon.

The collector verifies the independently pinned package and fixture manifest,
creates an offline `restricted` amd64 guest, uploads and runs `prepare.sh`, requires
both sides to build the same file count, then interleaves the two backends in
alternating order, discards round 0 as warm-up, and keeps every log. Any row whose
exit code, byte count or digest differs from the frozen oracle is `valid:false`,
which keeps its whole failing round and yields no speed score.

Reported per workload: `p50`/`p95` on both sides, the paired `p50(chrix)/p50(wsl2)`
ratio, and a seeded 95% paired-median bootstrap interval. `result.geomeanP50Ratio`
is the geometric mean of the measured ratios. These are end-to-end host→guest
numbers on one uncontrolled development machine: they show direction and cost
breakdown, not a qualification threshold. GPU/driver state, Windows power policy,
Defender activity and the WSL2 VM's own resource allocation are not controlled here.
`g5` declares the same ladder as the perf-matrix (`tier1 <= 29x`, `tier2 <= 10x`,
`tier3 <= 5x`, `target <= 2.0x`) and stores the measured `agentGeomeanP50Ratio`;
both remain `unverified` evidence fields, never a G5 certificate. The release
gate recomputes the geomean from the retained rows/paired statistics and rejects
a contradicting self-report.

## Current limits

- Warm only: both sides are already booted. Cold start is measured elsewhere.
- The reference runs the fixture in its own filesystem, not on `/mnt/c`, so DrvFs is
  not part of either side's number.
- `--pairs` below 8 leaves the paired-median interval too wide to interpret.
- A guest without `git` produces a partial exam (`skipped`), and `passed` stays false.

## Profiles, pairing, persistent session and real scenarios

`--profile diagnostic` (8 pairs default), `candidate` (>= 10) and `release` (>= 20)
set the interleaved sample size. Every measured attempt stays in `rows`; `paired`
reuses `tests/perf-matrix/pair_stats.py` over the raw rows of each workload
(round 0 is warm-up, failed sides keep their error text, ratios only appear for
an eligible sample with >= 10 valid pairs, both orders, alternating order and
one digest). `g5Verified` is always `false` and `g5.status` stays `unverified`:
this exam never certifies G5.

`--persistent` additionally measures the persistent `chrix session` channel
separately from cold `chrix run` commands (`report.persistent`); each row
exposes `timing.hostToGuestMs`, `createMs`, `guestMs` and `returnMs` where the
runner can measure them and `failureClass` for every failure.

Real npm / TypeScript / FUI workloads are enabled by explicit local paths and
are reported as `blocked` (never faked) when missing:

- `--npm-root DIR`: offline project directory with `package.json` and `node_modules`
- `--typescript-root DIR`: local TypeScript toolchain/project directory
- `--fui-root DIR`: FUI Linux root (`current.txt` + `versions/<ver>`, or version dir)

```powershell
python -B tests/agent-ops/run.py --bundle $bundle --bundle-pin $pin `
  --input-pin $inputPin --profile release --persistent `
  --npm-root $npmRoot --typescript-root $tsRoot --fui-root $fuiRoot `
  --distro Ubuntu-26.04 --pairs 20

python -B -m unittest discover -s tests/agent-ops -p "test_*.py" -v
```

The release gate (`tests/perf-matrix/release_gate.py --agent ...`) requires a
`profile=release` report whose four Agent ops (`grep-tree`, `find-count`,
`python-scan`, `git-status`) and all three real scenarios (`npm`, `typescript`,
`fui`) are `passed`.
