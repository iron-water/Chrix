#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Drop guest-root privileges to an explicit numeric uid/gid.

The WHP Linux guest boots its init and test harness as root, while PostgreSQL
refuses to run as root and the HTTP order service must not keep root either.
Both therefore drop to an explicit numeric uid/gid before doing work.

Only the credentials of the current process change: no host account,
/etc/passwd, /etc/group or other system file is read or modified. That keeps
this helper safe inside a guest and in the WSL reference self-test.
"""
from __future__ import annotations

import argparse
import os
import sys


def parse_id(text: str) -> int:
    try:
        value = int(text, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid numeric id: {text!r}") from exc
    if value < 0 or value > 2**31 - 1:
        raise argparse.ArgumentTypeError(f"numeric id out of range: {text!r}")
    return value


def drop_privileges(uid: int | None, gid: int | None) -> bool:
    """Switch this process to ``uid:gid``. Return True when credentials changed.

    * both None -> no-op (False)
    * exactly one None -> ValueError
    * not root: only a no-op is allowed (target must equal the current ids)
    * root: setgroups([]) + setgid + setuid, then verify the ids and that root
      cannot be regained.
    """
    if uid is None and gid is None:
        return False
    if uid is None or gid is None:
        raise ValueError("uid and gid must be given together")
    if uid < 0 or gid < 0:
        raise ValueError("uid and gid must be non-negative")
    if os.geteuid() == 0:
        if uid == 0 and gid == 0:
            return False
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    elif (os.geteuid(), os.getegid()) != (uid, gid):
        raise PermissionError(
            f"cannot drop privileges to uid={uid} gid={gid} from "
            f"uid={os.geteuid()} gid={os.getegid()}: not root"
        )
    if (os.geteuid(), os.getegid(), os.getuid(), os.getgid()) != (uid, gid, uid, gid):
        raise RuntimeError("privilege drop did not take effect")
    if uid != 0:
        try:
            os.setuid(0)
        except OSError:
            pass
        else:
            raise RuntimeError("privilege drop was reversible: root could be regained")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uid", type=parse_id, required=True)
    parser.add_argument("--gid", type=parse_id, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="optional command after --")
    args = parser.parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    try:
        changed = drop_privileges(args.uid, args.gid)
    except (ValueError, PermissionError, RuntimeError) as exc:
        print(f"privdrop: {exc}", file=sys.stderr)
        return 1
    if not command:
        print(f"privdrop: uid={os.geteuid()} gid={os.getegid()} changed={changed}")
        return 0
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        print(f"privdrop: exec {command[0]}: {exc}", file=sys.stderr)
        return 127


if __name__ == "__main__":
    sys.exit(main())
