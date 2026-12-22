# SPDX-License-Identifier: GPL-2.0-or-later
"""Isolated home for CLI session tests, including the on-demand daemon."""
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import time


@contextmanager
def session_fixture(prefix: str, worker: Path, manifest: Path):
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        root = Path(tmp)
        home = root / 'home'
        env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith(('CHRIX_', 'KW_', 'UNKERNEL_'))}
        env.update(CHRIX_HOME=str(home), CHRIX_RUNTIME=str(worker), CHRIX_ASSETS=str(manifest),
                   CHRIX_DAEMON_IDLE_SECONDS='1')
        try:
            yield root, env
        finally:
            # Never remove the service's delete-on-close lease. Older runtimes
            # without chrixd have no lease and incur no extra wait.
            lease = home / '.chrixd.lock'
            deadline = time.monotonic() + 12
            while lease.exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError(f'private session daemon did not release {lease}')
                time.sleep(0.1)
