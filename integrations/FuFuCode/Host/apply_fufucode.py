#!/usr/bin/env python3
"""Apply / revert the opt-in chrix host integration into a FuFuCode worktree.

What it does (apply):
  1. copies the integration sources into the FuFuCode tree (compiled into FuFuCode.Fumo, namespaces do not clash):
       Shell/*.cs                          -> src/FuFuCode.Fumo/Chrix/Shell/
       Workspace/Chrix.FuFuCode/*.cs       -> src/FuFuCode.Fumo/Chrix/Workspace/
       Host/Chrix.FuFuCode.Host/*.cs       -> src/FuFuCode.Fumo/Chrix/Host/
  2. inserts the short template snippets (templates/*.cs) into three registration points:
       src/FuFuCode.Fumo/Primitives/RunCommand.cs          (ProductionToolDispatcher.CommandProvider hook)
       src/FuFuCode.Core/Backend/NativeSessionFactory.cs   (per-session command provider)
       src/FuFuCode.Daemon/HostRuntime.cs                  (workspace fork provider registration)

Every snippet is wrapped in `// [chrix-host:begin <id>]` / `// [chrix-host:end <id>]` markers so `revert`
removes exactly what `apply` inserted. Anchors are matched verbatim (CRLF/LF normalized) and must occur
exactly once; if FuFuCode drifted the script stops and reports the anchor instead of guessing.

The integration is opt-in at runtime: nothing changes unless FUFUCODE_CHRIX=1 is set.
This script never edits C:/Projects/FuFuCode unless you point --fufucode at it.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHELL_DIR = HERE.parent / 'Shell'
WORKSPACE_DIR = HERE.parent / 'Workspace' / 'Chrix.FuFuCode'
HOST_DIR = HERE / 'Chrix.FuFuCode.Host'
TEMPLATES = HERE / 'templates'

TARGET_PREFIX = 'src/FuFuCode.Fumo/Chrix'

# (source directory, target directory relative to the FuFuCode root)
SOURCE_SETS = [
    (SHELL_DIR, TARGET_PREFIX + '/Shell'),
    (WORKSPACE_DIR, TARGET_PREFIX + '/Workspace'),
    (HOST_DIR, TARGET_PREFIX + '/Host'),
]

# Each snippet: id, target file (relative to FuFuCode root), anchor (exact lines, '\n' separated),
# position = where the marker block goes relative to the anchor, template file.
SNIPPETS = [
    {
        'id': 'run-command-provider-property',
        'target': 'src/FuFuCode.Fumo/Primitives/RunCommand.cs',
        'anchor': '    public Services.KernelServices? CommandServices { get; init; }\n'
                  '    public Func<PureToolCall, ISandboxExecutionService?>? WriteIsolation { get; init; }',
        'position': 'after',
        'template': 'run-command.provider-property.cs',
    },
    {
        'id': 'run-command-provider-hook',
        'target': 'src/FuFuCode.Fumo/Primitives/RunCommand.cs',
        'anchor': '        if (!ToolJsonArgs.TryGetOptionalString(doc.RootElement, "shell", out var requestedShell, out var shellParseErr, trim: true))\n'
                  '            return new PureToolResult(call.Id, false, shellParseErr!);',
        'position': 'after',
        'template': 'run-command.provider-hook.cs',
    },
    {
        'id': 'run-command-provider-runner',
        'target': 'src/FuFuCode.Fumo/Primitives/RunCommand.cs',
        'anchor': '    private async Task<PureToolResult> RunProcessAsync(Func<ProcessStartInfo, CancellationToken, ValueTask<ICommandProcess>> launch,',
        'position': 'before',
        'template': 'run-command.provider-runner.cs',
    },
    {
        'id': 'native-session-factory-command-provider',
        'target': 'src/FuFuCode.Core/Backend/NativeSessionFactory.cs',
        'anchor': '        var builtin = new ProductionToolDispatcher(workspaceRoot) { SecurityEvaluator = evaluator, CommandServices = host.ApplicationServices,',
        'position': 'after',
        'template': 'native-session-factory.command-provider.cs',
    },
    {
        'id': 'host-runtime-register-workspace-provider',
        'target': 'src/FuFuCode.Daemon/HostRuntime.cs',
        'anchor': '            resources = new HostResourcePool(layout.Root, extensions.Services, options.MaxConcurrentTurns, options.TokenBudget);',
        'position': 'before',
        'template': 'host-runtime.register-provider.cs',
    },
]

REQUIRED_FILES = [
    'src/FuFuCode.Fumo/FuFuCode.Fumo.csproj',
    'src/FuFuCode.Fumo/Primitives/RunCommand.cs',
    'src/FuFuCode.Core/Backend/NativeSessionFactory.cs',
    'src/FuFuCode.Daemon/HostRuntime.cs',
]

BOM = b'\xef\xbb\xbf'


def say(message: str = '') -> None:
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')  # type: ignore[attr-defined]
    except Exception:
        pass
    print(message)


class Drift(Exception):
    """The FuFuCode target does not match the template anchor."""


def begin_marker(snippet_id: str) -> str:
    return '// [chrix-host:begin %s]' % snippet_id


def end_marker(snippet_id: str) -> str:
    return '// [chrix-host:end %s]' % snippet_id


def read_source(path: Path) -> str:
    """Read a target file as LF text; keep BOM / EOL so write_back is lossless."""
    raw = path.read_bytes()
    bom = raw.startswith(BOM)
    text = raw[len(BOM):].decode('utf-8') if bom else raw.decode('utf-8')
    text = text.replace('\r\n', '\n')
    return text


def detect_eol(raw: bytes) -> str:
    return '\r\n' if raw.count(b'\r\n') > raw.count(b'\n') - raw.count(b'\r\n') else '\n'


def write_target(path: Path, text_lf: str, eol: str, bom: bool) -> None:
    data = text_lf.replace('\n', eol).encode('utf-8')
    if bom:
        data = BOM + data
    tmp = path.with_name(path.name + '.chrix-host.tmp')
    tmp.write_bytes(data)
    tmp.replace(path)


def load_target(path: Path):
    raw = path.read_bytes()
    bom = raw.startswith(BOM)
    text = raw[len(BOM):].decode('utf-8') if bom else raw.decode('utf-8')
    return text.replace('\r\n', '\n'), detect_eol(raw), bom


def snippet_text(name: str) -> str:
    text = (TEMPLATES / name).read_text(encoding='utf-8').replace('\r\n', '\n')
    return text.strip('\n')


def block_for(snippet: dict) -> str:
    body = snippet_text(snippet['template'])
    return '%s\n%s\n%s' % (begin_marker(snippet['id']), body, end_marker(snippet['id']))


def apply_snippet(fufu: Path, snippet: dict, dry: bool) -> str:
    path = fufu / snippet['target']
    text, eol, bom = load_target(path)
    if begin_marker(snippet['id']) in text:
        if end_marker(snippet['id']) not in text:
            raise Drift('%s: %s 有 begin 标记但没有 end 标记（上次写入被截断？）' % (snippet['target'], snippet['id']))
        return 'already'
    anchor = snippet['anchor'].replace('\r\n', '\n')
    hits = text.count(anchor)
    if hits == 0:
        raise Drift('%s: 找不到锚点（FuFuCode 源码可能已漂移）：\n%s' % (snippet['target'], anchor))
    if hits > 1:
        raise Drift('%s: 锚点出现 %d 次，无法唯一确定插入点：\n%s' % (snippet['target'], hits, anchor))
    block = block_for(snippet)
    at = text.index(anchor)
    if snippet['position'] == 'after':
        insert_at = at + len(anchor)
        new_text = text[:insert_at] + '\n' + block + text[insert_at:]
    elif snippet['position'] == 'before':
        new_text = text[:at] + block + '\n' + text[at:]
    else:
        raise Drift('unknown position: ' + snippet['position'])
    if not dry:
        write_target(path, new_text, eol, bom)
    return 'inserted'


def revert_snippet(fufu: Path, snippet: dict, dry: bool) -> str:
    path = fufu / snippet['target']
    if not path.is_file():
        return 'missing-target'
    text, eol, bom = load_target(path)
    if begin_marker(snippet['id']) not in text:
        return 'absent'
    pattern = re.compile(
        r'\n?// \[chrix-host:begin %s\]\n.*?\n// \[chrix-host:end %s\]' % (re.escape(snippet['id']), re.escape(snippet['id'])),
        re.DOTALL)
    new_text, count = pattern.subn('', text, count=1)
    if count != 1:
        raise Drift('%s: 无法定位 %s 的标记块' % (snippet['target'], snippet['id']))
    if not dry:
        write_target(path, new_text, eol, bom)
    return 'removed'


def snippet_state(fufu: Path, snippet: dict) -> str:
    path = fufu / snippet['target']
    if not path.is_file():
        return 'missing-target'
    text = read_source(path)
    has_begin = begin_marker(snippet['id']) in text
    has_end = end_marker(snippet['id']) in text
    if has_begin and has_end:
        return 'applied'
    if has_begin or has_end:
        return 'partial'
    anchor = snippet['anchor'].replace('\r\n', '\n')
    hits = text.count(anchor)
    if hits == 1:
        return 'anchor-ok'
    return 'anchor-missing(%d)' % hits


def check_repo(fufu: Path) -> None:
    if not fufu.is_dir():
        raise SystemExit('FuFuCode 工作树不存在：%s' % fufu)
    missing = [rel for rel in REQUIRED_FILES if not (fufu / rel).is_file()]
    if missing:
        raise SystemExit('目标不像是 FuFuCode 工作树（缺少 %s）：%s' % (', '.join(missing), fufu))


def copy_sources(fufu: Path, dry: bool) -> int:
    copied = 0
    for source_dir, target_rel in SOURCE_SETS:
        if not source_dir.is_dir():
            raise SystemExit('集成源目录不存在：%s' % source_dir)
        target_dir = fufu / target_rel
        files = sorted(source_dir.glob('*.cs'))
        if not files:
            raise SystemExit('集成源目录里没有 .cs：%s' % source_dir)
        if not dry:
            target_dir.mkdir(parents=True, exist_ok=True)
        for source in files:
            target = target_dir / source.name
            if target.is_file() and target.read_bytes() == source.read_bytes():
                continue
            copied += 1
            if not dry:
                shutil.copyfile(source, target)
    return copied


def remove_copied_sources(fufu: Path, dry: bool) -> int:
    removed = 0
    for source_dir, target_rel in SOURCE_SETS:
        target_dir = fufu / target_rel
        if not target_dir.is_dir():
            continue
        expected = {p.name for p in source_dir.glob('*.cs')}
        for entry in sorted(target_dir.iterdir()):
            if entry.is_file() and entry.name in expected:
                removed += 1
                if not dry:
                    entry.unlink()
            elif entry.is_file():
                say('  保留非本脚本复制的文件：%s' % entry)
        if not dry and target_dir.is_dir() and not any(target_dir.iterdir()):
            target_dir.rmdir()
    chrix_root = fufu / TARGET_PREFIX
    if not dry and chrix_root.is_dir() and not any(chrix_root.iterdir()):
        chrix_root.rmdir()
    return removed


def cmd_apply(fufu: Path, dry: bool) -> int:
    check_repo(fufu)
    say('[chrix-host] %s → %s' % ('dry-run' if dry else 'apply', fufu))
    copied = copy_sources(fufu, dry)
    say('  sources: %d 个文件%s' % (copied, ' 将被写入/更新' if dry else ' 已写入/更新'))
    changed = 0
    for snippet in SNIPPETS:
        state = apply_snippet(fufu, snippet, dry)
        if state == 'inserted':
            changed += 1
        say('  snippet %-40s %s' % (snippet['id'], 'inserted' if state == 'inserted' and not dry else state))
    say('  完成：sources %d 个文件，snippets %d 处新增。' % (copied, changed))
    say('  下一步（由主代理执行）：dotnet build <FuFuCode>/src/FuFuCode.Daemon/FuFuCode.Daemon.csproj -c Release')
    say('  运行时开关：FUFUCODE_CHRIX=1（默认关闭，未设置时行为与未集成一致）。')
    return 0


def cmd_revert(fufu: Path, dry: bool) -> int:
    check_repo(fufu)
    say('[chrix-host] %s → %s' % ('dry-run revert' if dry else 'revert', fufu))
    removed = 0
    for snippet in reversed(SNIPPETS):
        state = revert_snippet(fufu, snippet, dry)
        if state == 'removed':
            removed += 1
        say('  snippet %-40s %s' % (snippet['id'], state))
    files = remove_copied_sources(fufu, dry)
    say('  完成：移除 snippets %d 处、集成源文件 %d 个。' % (removed, files))
    return 0


def cmd_status(fufu: Path) -> int:
    check_repo(fufu)
    say('[chrix-host] status → %s' % fufu)
    clean = True
    for source_dir, target_rel in SOURCE_SETS:
        expected = sorted(p.name for p in source_dir.glob('*.cs'))
        target_dir = fufu / target_rel
        present = sorted(p.name for p in target_dir.glob('*.cs')) if target_dir.is_dir() else []
        same = 0
        if target_dir.is_dir():
            for name in expected:
                target = target_dir / name
                if target.is_file() and target.read_bytes() == (source_dir / name).read_bytes():
                    same += 1
        state = 'absent' if not present else ('applied' if same == len(expected) and len(present) == len(expected) else 'differs')
        if state not in ('absent', 'applied'):
            clean = False
        say('  %-40s %s (%d/%d 一致)' % (target_rel, state, same, len(expected)))
    for snippet in SNIPPETS:
        state = snippet_state(fufu, snippet)
        if state not in ('applied', 'anchor-ok'):
            clean = False
        say('  snippet %-40s %s' % (snippet['id'], state))
    say('  状态：%s' % ('一致' if clean else '不一致（见上）'))
    return 0 if clean else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Apply/revert the opt-in chrix host integration into a FuFuCode worktree.')
    parser.add_argument('action', choices=['apply', 'revert', 'status'])
    parser.add_argument('--fufucode', required=True, help='path to the FuFuCode worktree (must contain src/FuFuCode.Fumo)')
    parser.add_argument('--dry-run', action='store_true', help='check anchors / report what would change, write nothing')
    args = parser.parse_args(argv)
    fufu = Path(args.fufucode).resolve()
    try:
        if args.action == 'apply':
            return cmd_apply(fufu, args.dry_run)
        if args.action == 'revert':
            return cmd_revert(fufu, args.dry_run)
        return cmd_status(fufu)
    except Drift as error:
        say('ERROR: %s' % error)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
