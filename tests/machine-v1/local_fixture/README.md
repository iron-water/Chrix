# Local fixture for the real Machine API v1 contract (G3 share/port)

This directory is **test-only** and lives under the `fake` ownership of `tests/machine-v1/`.
It never ships and is not a product entrypoint. It supplies the real authorization
prerequisite that the G3 real `share.*` / `port.*` contract needs when
`tests/machine-v1/run_real.py` drives an isolated `chrixd`:

* `share_grant/` — a tiny .NET 11 reflection helper (`ShareGrant.csproj` + `Program.cs`).
  It loads the real `chrix.dll` from the isolated apphost directory and calls the product's
  internal `Chrix.Product.LiveGrants.ApproveShare` (or `ListShares` / `ListPermissions`).
  Only `ApproveShare` is invoked here: the public `share.add` RPC must still perform the
  production `LiveGrants.BindShare`, so the contract never bypasses the product authorization
  path. The helper refuses any `--home` or `--host` outside the explicit `--root` test
  temporary root (and rejects reparse points on that path), so it cannot be pointed at a
  user's real `CHRIX_HOME` or an arbitrary host directory.

`tests/machine-v1/contract_test.py` builds this helper inside the isolated temporary root
handed over by `run_real.py` (`CHRIX_CONTRACT_*` environment variables), then:

* creates a trusted, online machine through the private isolated local CLI
  (`chrix create NAME trusted --arch amd64 --ram 512`; no `--offline`, no host option);
* explicitly calls `machine.start` before `port.publish`/`port.list`/`port.unpublish`
  (a running, network-enabled machine instance is required by the product);
* pre-approves one host directory under that temporary root for the single active 9P slot
  (`/mnt/host` or `/mnt/a`..`/mnt/z`), then lets the contract `share.add`/`share.list`/
  `share.remove` calls bind, list and detach it.

Without the `run_real.py` handoff the real share/port tests skip with an explicit message
instead of guessing a host directory or touching a non-isolated `CHRIX_HOME`; an incomplete
or invalid handoff fails the test. Errors are never downgraded to success.

## Single-slot gap

The mainline product currently exposes one host 9P share slot per machine instance
(`/mnt/host` or `/mnt/a`..`/mnt/z`; a second active binding conflicts). The real contract
branch therefore asserts the single-slot behavior and notes the gap. The original
multi-mount assertions (`/mnt/data` + `/mnt/rw`) remain unchanged in fake mode.
