#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the checked-in Machine API contract (stdlib only)."""

import argparse
import json
from pathlib import Path


OUTPUT = Path(__file__).with_name("openrpc.json")
SCHEMAS = {}
METHODS = []
NOTIFICATIONS = []
ERRORS = {
    "ParseError": {"code": -32700, "message": "Parse error"},
    "InvalidRequest": {"code": -32600, "message": "Invalid Request"},
    "MethodNotFound": {"code": -32601, "message": "Method not found"},
    "InvalidParams": {"code": -32602, "message": "Invalid params"},
    "InternalError": {"code": -32603, "message": "Internal error"},
    "NotInitialized": {"code": -32001, "message": "Initialize this connection first"},
    "VersionMismatch": {"code": -32002, "message": "Unsupported protocol major"},
    "Unsupported": {"code": -32003, "message": "Unsupported capability or operation"},
    "NotFound": {"code": -32004, "message": "Resource not found"},
    "Conflict": {"code": -32005, "message": "Resource or state conflict"},
}


def ref(name):
    return {"$ref": f"#/components/schemas/{name}"}


def string(description=None, **keywords):
    return {"type": "string", **({"description": description} if description else {}), **keywords}


def integer(minimum=0, maximum=2**53 - 1, **keywords):
    return {"type": "integer", "minimum": minimum, "maximum": maximum, **keywords}


def enum(*values, **keywords):
    return string(enum=list(values), **keywords)


def array(items, **keywords):
    return {"type": "array", "items": items, **keywords}


def obj(properties, required=(), *, closed=False, **keywords):
    schema = {"type": "object", "properties": properties}
    if required:
        schema["required"] = list(required)
    if closed:
        schema["additionalProperties"] = False
    return {**schema, **keywords}


def all_fields(properties, **keywords):
    return obj(properties, properties, **keywords)


def put(name, schema):
    if name in SCHEMAS:
        raise ValueError(f"duplicate component: {name}")
    SCHEMAS[name] = schema
    return ref(name)


def error_refs(names):
    return [{"$ref": f"#/components/errors/{name}"} for name in dict.fromkeys(names)]


def rpc(name, summary, description, params, result, *, required=(),
        params_ref=None, requires=(), conditional=(), errors=(), work="P0", stream_params=None,
        instance_guard=None, **param_constraints):
    stem = "".join(part[0].upper() + part[1:] for part in name.split("."))
    if instance_guard is None:
        # Imported params declare their own guard explicitly; machine.create targets a new name.
        instance_guard = params_ref is None and name != "machine.create" and params.get("name") == NAME
    if instance_guard and params_ref is None:
        params = {**params, "expectedId": INSTANCE_ID}
        if "name" not in required:
            param_constraints.setdefault("allOf", []).append({
                "if": {"required": ["expectedId"]}, "then": {"required": ["name"]},
            })
    if params_ref is None:
        params_ref = put(f"{stem}Params", obj(params, required, closed=True, **param_constraints))
    method_errors = ["InvalidParams", "InternalError"]
    if name != "initialize":
        method_errors.extend(("NotInitialized", "Unsupported"))
    if instance_guard:
        method_errors.extend(("NotFound", "Conflict"))
    entry = {
        "name": name,
        "summary": summary,
        "description": description,
        "paramStructure": "by-name",
        "params": [
            {"name": key, "required": key in required, "schema": schema}
            for key, schema in params.items()
        ],
        "result": {"name": "result", "required": True, "schema": result},
        "errors": error_refs([*method_errors, *errors]),
        "tags": [{"name": name.split(".", 1)[0]}, {"name": work}],
        "x-chrix-params-schema": params_ref,
        "x-chrix-work-item": work,
        "x-chrix-requires": list(requires),
    }
    if instance_guard:
        entry["x-chrix-instance-bound"] = True
    if conditional:
        entry["x-chrix-capability-conditions"] = list(conditional)
    if stream_params is None:
        stream_params = {field: direction for field, direction in
                         (("stdin", "upload"), ("stdout", "download"), ("stderr", "download"))
                         if field in params}
    if stream_params:
        entry["x-chrix-stream-params"] = stream_params
    METHODS.append(entry)


def notification(name, description, params, *, work):
    NOTIFICATIONS.append({
        "name": name,
        "direction": "serverToClient",
        "description": description,
        "params": params,
        "workItem": work,
    })


BOOL = {"type": "boolean"}
TRUE = {"type": "boolean", "const": True}
NAME = put("MachineName", string(
    "A portable machine identifier (not a path).",
    pattern=r"^[a-z][a-z0-9-]{0,39}(?![\s\S])",
    **{"not": {"enum": ["con", "prn", "aux", "nul", *[f"com{i}" for i in range(1, 10)], *[f"lpt{i}" for i in range(1, 10)]]}},
))
ARCH = put("Architecture", enum("amd64", "arm64"))
CPUS = put("CpuCount", integer(1, 2**31 - 1, description="Requested vCPU count; server admission limits apply."))
RAM = put("RamMiB", integer(1, 2**31 - 1, description="Guest RAM in MiB; server admission limits apply."))
IMAGE = put("ImageId", string("Image catalog identifier, not a host path, credential, or signed URL.", minLength=1, maxLength=256))
STATE = put("MachineState", enum("stopped", "starting", "running", "paused", "stopping", "failed"))
ID128_PATTERN = r"^[0-9a-f]{32}(?![\s\S])"
INSTANCE_ID = put("InstanceId", string(
    "Opaque nonzero registration identity. Stable across start/stop; never reused after delete/recreate.",
    pattern=ID128_PATTERN, **{"not": {"const": "0" * 32}},
))
CONFIG_REVISION = put("MachineRevision", string(
    "Opaque version of the machine configuration. Not a permission or lifecycle token.",
    pattern=r"^[0-9a-f]{64}(?![\s\S])"))
MACHINE = put("Machine", obj({
    "name": NAME, "instanceId": INSTANCE_ID, "arch": ARCH, "cpus": CPUS, "ramMiB": RAM,
    "image": IMAGE, "live": BOOL, "state": STATE, "revision": CONFIG_REVISION,
}, required=("name", "instanceId", "arch", "cpus", "ramMiB", "image", "live", "state")))
CAPABILITY = put("CapabilityName", string("An extensible case-sensitive capability identifier.", minLength=1, maxLength=128))
TOKEN = put("Token", string(minLength=1, maxLength=128))
STREAM_ID = put("StreamId", string("Opaque one-use reservation on this control connection.", minLength=1, maxLength=128))
PIPE_NAME = put("PipeName", string("A bare local pipe name (without the Windows path prefix).",
                                  pattern=r"^[^/\\\u0000-\u001f\u007f]{1,256}(?![\s\S])"))
DIRECTION = put("StreamDirection", enum("upload", "download"))
STREAM = put("OpenedStream", all_fields({"streamId": STREAM_ID, "pipeName": PIPE_NAME}))
GUEST_PATH = put("GuestPath", string("Absolute Linux guest path, not a host path.", pattern=r"^/[^\u0000]*(?![\s\S])", maxLength=4096))
TIMEOUT = put("TimeoutMs", integer(1, 2**31 - 1, description="Time limit in milliseconds."))
ARG = string(pattern=r"^[^\u0000]*(?![\s\S])")
ARGV = put("Argv", array(ARG, minItems=1, description="Guest program and argument vector; argv[0] must be nonempty. No implicit shell.",
                         **{"not": {"items": [{"const": ""}]}}))
CORRELATION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}(?![\s\S])"
EXEC_ID = put("ExecutionId", string("Execution identifier scoped to a machine instance.", pattern=CORRELATION_PATTERN))
TASK_ID = put("TaskId", string("Non-secret task correlation identifier scoped to a machine instance.", pattern=CORRELATION_PATTERN))
EXEC_RESULT = put("ExitResult", all_fields({"exit": integer(0, 255)}))

RESOURCE = ("NotFound", "Conflict")
LIVE = {"param": "live", "equals": True, "requires": ["liveFork"]}
ARM = {"param": "arch", "equals": "arm64", "requires": ["arch.arm64"]}
EXEC_PARAMS = {
    "name": NAME, "argv": ARGV, "cwd": GUEST_PATH, "timeoutMs": TIMEOUT,
    "executionId": EXEC_ID, "stdin": STREAM_ID, "stdout": STREAM_ID, "stderr": STREAM_ID,
    "taskId": TASK_ID,
}

rpc("initialize", "Negotiate the connection's protocol major",
    "Send this before any other call. Major 1 is supported; any other syntactically valid major returns -32002. "
    "On success, capabilities are fixed for this connection. Repeating major 1 returns the same result.",
    {"major": integer()}, put("InitializeResult", all_fields({
        "major": {"type": "integer", "const": 1}, "capabilities": array(CAPABILITY, uniqueItems=True),
    })), required=("major",), errors=("VersionMismatch",))

rpc("machine.create", "Register a new stopped machine",
    "Resolve defaults for omitted fields and return the effective machine record. Omitted arch selects the "
    "baseline amd64; omitted live selects false. image selects a compatible catalog entry or the server default. "
    "An existing name conflicts; create never replaces a machine or starts it.",
    {"name": NAME, "arch": ARCH, "cpus": CPUS, "ramMiB": RAM, "image": IMAGE, "live": BOOL},
    MACHINE, required=("name",), conditional=(ARM, LIVE), errors=RESOURCE)
rpc("machine.list", "List registered machines",
    "Return a point-in-time registry view, including stopped machines; an empty registry yields {machines: []}.",
    {}, put("MachineList", all_fields({"machines": array(MACHINE)})))
rpc("machine.get", "Get a registered machine", "Return its effective configuration and current lifecycle state.",
    {"name": NAME}, MACHINE, required=("name",), errors=("NotFound",))
rpc("machine.configure", "Patch the configuration of a stopped machine",
    "Omitted fields remain unchanged. name identifies the machine and is not renamed. arch and image cannot be "
    "changed by this call; use a new machine. At least one configurable field is required. "
    "With machineRevision, expectedRevision is checked atomically under the configuration lease; "
    "stale values return -32005 without changing the machine. Always pair it with expectedId. "
    "Without this capability the server must not accept expectedRevision.",
    {"name": NAME, "cpus": CPUS, "ramMiB": RAM, "live": BOOL, "expectedRevision": CONFIG_REVISION}, MACHINE,
    required=("name",), conditional=(LIVE,), errors=RESOURCE,
    anyOf=[{"required": [key]} for key in ("cpus", "ramMiB", "live")])
rpc("machine.start", "Start the registered machine",
    "Start a stopped machine and return after it can accept operations. If already running, return it unchanged. "
    "A paused machine is not resumed by start; use the applicable controlled resume operation.",
    {"name": NAME}, MACHINE, required=("name",), errors=RESOURCE)
rpc("machine.stop", "Stop the registered machine",
    "Return after it is stopped. If already stopped, return it unchanged. The registration and persistent data remain.",
    {"name": NAME}, MACHINE, required=("name",), errors=RESOURCE)
rpc("machine.delete", "Delete a stopped machine",
    "Remove its registration and machine-owned data. Do not delete any other machine or host share. "
    "A non-stopped machine or a dependent resource returns -32005 without removing the machine.",
    {"name": NAME}, put("MachineDeleteResult", all_fields({"deleted": TRUE})), required=("name",), errors=RESOURCE)

rpc("stream.open", "Reserve a raw data stream",
    "Open a single-use local pipe for upload (client writes) or download (server writes). Connect to it "
    "before referencing streamId on this control connection. The stream is not a JSON-RPC endpoint.",
    {"direction": DIRECTION}, STREAM, required=("direction",), errors=("Conflict",))
rpc("stream.close", "Release an unconnected raw stream reservation",
    "Close an unconnected reservation owned by this connection. A connected but unclaimed reservation returns -32005; "
    "close its data handle and let it expire, or close the control connection. Claimed streams finish with their operation "
    "and are no longer available to stream.close; unknown, expired, consumed or foreign reservations return -32004.",
    {"streamId": STREAM_ID}, put("StreamCloseResult", all_fields({"closed": TRUE})),
    required=("streamId",), errors=RESOURCE)

rpc("exec.run", "Run an argv vector and wait for it to exit",
    "Start a guest process, not a host shell. Supply executionId to address it concurrently through exec.cancel. "
    "stdin is an upload; stdout and stderr are separate downloads. Omitted stdin means EOF, omitted output is "
    "discarded, and omitted cwd and timeoutMs use the guest/service defaults. A nonzero guest exit is a successful RPC; "
    "signal termination is 128 + signal. An execution deadline that terminates the process is exit 124.",
    EXEC_PARAMS, EXEC_RESULT, required=("name", "argv"), errors=RESOURCE)
rpc("exec.cancel", "Cancel a running guest execution",
    "Request termination; cancelled is false if already complete. The waiting run/wait still receives the final exit "
    "after output is finalized. An unknown executionId is not found.",
    {"name": NAME, "executionId": EXEC_ID}, put("CancelResult", all_fields({"cancelled": BOOL})),
    required=("name", "executionId"), errors=RESOURCE)


# Shared result and paging types. A cursor resumes the same scope/filter, not a different query.
CURSOR = put("Cursor", string("Opaque continuation cursor; omit on the first page.", minLength=1, maxLength=512))
PAGE = {"cursor": CURSOR, "limit": integer(1, 100, description="Maximum entries; the server may return fewer to stay below the frame limit.")}
TIMESTAMP = put("UtcTimestamp", string("UTC timestamp in RFC 3339 format.", format="date-time"))
BYTES = put("ByteCount", integer(description="Nonnegative byte count, exactly representable by all SDKs."))
REMOVED = put("RemovedResult", all_fields({"removed": TRUE}))
CLOSED = put("ClosedResult", all_fields({"closed": TRUE}))
STARTED_EXEC = put("StartedExecution", all_fields({"executionId": EXEC_ID}))
EXEC_KEY = {"name": NAME, "executionId": EXEC_ID}

rpc("exec.spawn", "Start a guest process and return its execution identifier",
    "Use the same stream directions and argument rules as exec.run. Beginning the operation claims its streams; "
    "continue pumping them after this response. The service assigns executionId if omitted.",
    EXEC_PARAMS, STARTED_EXEC, required=("name", "argv"), requires=("execAsync",), errors=RESOURCE)
rpc("exec.wait", "Wait for a spawned guest process to exit",
    "Return its final exit after output EOF. The service retains completed results for a bounded period. "
    "timeoutMs bounds the wait, not the execution; an elapsed wait returns -32005 and the client may wait again.",
    {**EXEC_KEY, "timeoutMs": TIMEOUT}, EXEC_RESULT, required=EXEC_KEY, requires=("execAsync",), errors=RESOURCE)
rpc("exec.signal", "Send a POSIX signal to a guest execution",
    "Send a guest signal to the execution, never to a host process. Use exec.wait or the pending exec.run to observe exit.",
    {**EXEC_KEY, "signal": integer(1, 64)}, put("SignalResult", all_fields({"sent": TRUE})),
    required=(*EXEC_KEY, "signal"), requires=("execAsync",), errors=RESOURCE)

PTY_ID = put("PtyId", string("An opaque terminal identifier within a machine instance.", minLength=1, maxLength=128))
PTY_SIZE = {"cols": integer(1, 65535), "rows": integer(1, 65535)}
PTY_KEY = {"name": NAME, "ptyId": PTY_ID}
rpc("pty.open", "Open a guest pseudo-terminal",
    "Connect stdin upload and stdout download before the call. stdout contains the terminal byte stream, including "
    "stderr. Omitted argv starts the default guest shell. Use exec.wait for the exit and pty.resize for geometry changes.",
    {"name": NAME, "argv": ARGV, "cwd": GUEST_PATH, "timeoutMs": TIMEOUT, "taskId": TASK_ID,
     **PTY_SIZE, "stdin": STREAM_ID, "stdout": STREAM_ID},
    put("OpenedPty", all_fields({"ptyId": PTY_ID, "executionId": EXEC_ID})),
    required=("name", "cols", "rows", "stdin", "stdout"), requires=("pty",), errors=RESOURCE)
rpc("pty.resize", "Set a guest terminal's geometry", "Geometry is expressed in character cells.",
    {**PTY_KEY, **PTY_SIZE}, put("PtySize", all_fields(PTY_SIZE)), required=(*PTY_KEY, *PTY_SIZE),
    requires=("pty",), errors=RESOURCE)
rpc("pty.close", "Close a guest terminal",
    "Hang up the terminal and complete the streams. Retrieve the process exit with exec.wait while it is retained.",
    PTY_KEY, CLOSED, required=PTY_KEY, requires=("pty",), errors=RESOURCE)

FILE_KIND = put("FileKind", enum("file", "directory", "symlink", "other"))
FILE_INFO = put("FileInfo", obj({"path": GUEST_PATH, "kind": FILE_KIND, "sizeBytes": BYTES, "modifiedAt": TIMESTAMP},
                               ("path", "kind")))
FS_KEY = {"name": NAME, "path": GUEST_PATH}
rpc("fs.stat", "Get guest filesystem metadata", "Report link metadata without following the final symbolic link.",
    FS_KEY, FILE_INFO, required=FS_KEY, requires=("guestFs",), errors=RESOURCE)
rpc("fs.list", "List a guest directory",
    "Return direct entries with absolute guest paths, not their file contents. Continue with the returned cursor if present.",
    {**FS_KEY, **PAGE}, put("DirectoryListing", obj({"entries": array(FILE_INFO), "cursor": CURSOR}, ("entries",))),
    required=FS_KEY, requires=("guestFs",), errors=RESOURCE)
rpc("fs.read", "Download binary file contents from a guest",
    "streamId is a download; the server writes bytes then closes it. Offset defaults to 0 and length defaults to EOF. "
    "The count is the number of raw bytes successfully sent, including zero for an empty read.",
    {**FS_KEY, "streamId": STREAM_ID, "offsetBytes": BYTES, "lengthBytes": BYTES},
    put("FileReadResult", all_fields({"bytesRead": BYTES})),
    required=(*FS_KEY, "streamId"), requires=("guestFs",), errors=RESOURCE, stream_params={"streamId": "download"})
rpc("fs.write", "Upload binary contents to a guest file",
    "streamId is an upload; client EOF ends the file. An existing path conflicts unless overwrite is true. "
    "If expectedBytes is present, require exactly that length. Publish only on successful completion; a failed "
    "transfer must not replace the old file.",
    {**FS_KEY, "streamId": STREAM_ID, "overwrite": BOOL, "expectedBytes": BYTES},
    put("FileWriteResult", all_fields({"bytesWritten": BYTES})),
    required=(*FS_KEY, "streamId"), requires=("guestFs",), errors=RESOURCE, stream_params={"streamId": "upload"})

TAG = put("SnapshotTag", {**SCHEMAS["MachineName"], "description": "A checkpoint name local to its source machine."})
SNAPSHOT_KIND = put("SnapshotKind", enum("cold", "live"))
SNAPSHOT_KEY = {"name": NAME, "tag": TAG}
SNAPSHOT = put("Snapshot", all_fields({**SNAPSHOT_KEY, "arch": ARCH, "kind": SNAPSHOT_KIND, "createdAt": TIMESTAMP}))
SNAPSHOT_REQUIRES = ("snapshots",)
LIVE_KIND = {"param": "kind", "equals": "live", "requires": ["liveFork"]}
BRANCH_NODE = put("BranchNode", obj({"name": NAME, "parent": NAME, "tag": TAG, "kind": SNAPSHOT_KIND}, ("name",)))
rpc("snapshot.checkpoint", "Store a named checkpoint",
    "A cold checkpoint is of a stopped machine's disks; a live checkpoint includes running state. If kind is omitted, "
    "use live for a running live machine and cold for a stopped machine. Unsupported live state never silently downgrades.",
    {**SNAPSHOT_KEY, "kind": SNAPSHOT_KIND}, SNAPSHOT, required=SNAPSHOT_KEY,
    requires=SNAPSHOT_REQUIRES, conditional=(LIVE_KIND,), errors=RESOURCE)
rpc("snapshot.list", "List checkpoints of a machine", "Return checkpoint descriptions without reading raw snapshot bytes.",
    {"name": NAME, **PAGE}, put("SnapshotList", obj({"snapshots": array(SNAPSHOT), "cursor": CURSOR}, ("snapshots",))),
    required=("name",), requires=SNAPSHOT_REQUIRES, errors=("NotFound",))
rpc("snapshot.fork", "Fork current state into a new machine",
    "target must be an unused name. Explicit kind cold requires a stopped source, does not require liveFork and never "
    "stops or resumes the source implicitly. A cold child is stopped with no copied process state. A live child resumes. "
    "With tag, persist a checkpoint of the fork point; without tag, no user-visible checkpoint is retained. Use "
    "snapshot.restore for an existing tag. Shares retain their authorized host directories, permission "
    "references are copied, and host ports are not inherited.",
    {"name": NAME, "target": NAME, "tag": TAG, "kind": SNAPSHOT_KIND}, MACHINE,
    required=("name", "target"), requires=SNAPSHOT_REQUIRES, conditional=(LIVE_KIND,), errors=RESOURCE)
rpc("snapshot.restore", "Restore a saved checkpoint into a new machine",
    "target must be an unused name. expectedId, if supplied, guards the source name, not the new target. "
    "Use the saved kind; live restore requires liveFork. Live state is valid only "
    "on the original host, for the same Windows user and matching runtime. Revalidate share identity and all permission "
    "references before publishing the new machine. onPortConflict defaults to fail; allocate selects an available "
    "host port instead, visible via port.list. A changed host directory must fail rather than be substituted.",
    {**SNAPSHOT_KEY, "target": NAME, "onPortConflict": enum("fail", "allocate")}, MACHINE,
    required=(*SNAPSHOT_KEY, "target"), requires=SNAPSHOT_REQUIRES, errors=RESOURCE)
rpc("snapshot.drop", "Delete a named checkpoint",
    "Delete the checkpoint only; an in-use checkpoint conflicts. Branch machines are independently registered.",
    SNAPSHOT_KEY, REMOVED, required=SNAPSHOT_KEY, requires=SNAPSHOT_REQUIRES, errors=RESOURCE)
rpc("snapshot.tree", "Query a machine's branch tree",
    "Return a flat list of branch nodes under name, including the root, with parent links. With name omitted, "
    "return the visible forest. Root nodes have no parent; an omitted tag indicates no persistent fork checkpoint.",
    {"name": NAME, **PAGE}, put("BranchTree", obj({"nodes": array(BRANCH_NODE), "cursor": CURSOR}, ("nodes",))),
    requires=SNAPSHOT_REQUIRES, errors=("NotFound",))

# P1: authorization is enforced by the service; Machine API registers references, not credentials.
HOST_PATH = put("HostPath", string("Absolute path on the service host, not in the guest.", minLength=1, maxLength=4096,
                                  pattern=r"^[^\u0000]+(?![\s\S])"))
SHARE_MODE = put("ShareMode", enum("ro", "rw"))
SHARE_ID = put("ShareId", string(minLength=1, maxLength=128))
SHARE = put("Share", all_fields({"shareId": SHARE_ID, "hostPath": HOST_PATH, "path": GUEST_PATH, "mode": SHARE_MODE}))
rpc("share.add", "Attach an authorized host directory",
    "hostPath is the authorized host directory; path is its guest mount point. Default to ro. Register the directory "
    "identity for revalidation on restore. A shared directory is not part of guest copy-on-write state.",
    {"name": NAME, "hostPath": HOST_PATH, "path": GUEST_PATH, "mode": SHARE_MODE}, SHARE,
    required=("name", "hostPath", "path"), requires=("hostShares",), errors=RESOURCE, work="P1")
rpc("share.list", "List effective host shares", "Return each share's resolved host path, guest mount point and mode.",
    {"name": NAME, **PAGE}, put("ShareList", obj({"shares": array(SHARE), "cursor": CURSOR}, ("shares",))),
    required=("name",), requires=("hostShares",), errors=("NotFound",), work="P1")
rpc("share.remove", "Unregister a host share",
    "Detach the share from this machine; do not delete the host directory.",
    {"name": NAME, "shareId": SHARE_ID}, REMOVED, required=("name", "shareId"),
    requires=("hostShares",), errors=RESOURCE, work="P1")

PORT_ID = put("PortId", string(minLength=1, maxLength=128))
IP = put("HostIp", string("Canonical, concrete IPv4 unicast address; no wildcard or DNS name.", format="ipv4"))
TCP_UDP = put("PortProtocol", enum("tcp", "udp"))
PORT_NUMBER = integer(1, 65535)
PORT = put("PublishedPort", all_fields({"portId": PORT_ID, "hostIp": IP, "hostPort": PORT_NUMBER,
                                        "guestPort": PORT_NUMBER, "protocol": TCP_UDP}))
rpc("port.publish", "Publish a guest port through the host",
    "Default to 127.0.0.1 and TCP. hostPort 0 requests an allocated port. Non-loopback or privileged binds need "
    "explicit authorization; a wildcard is not allowed. An occupied fixed port conflicts. Bindings belong to "
    "a machine instance.",
    {"name": NAME, "hostIp": IP, "hostPort": integer(0, 65535), "guestPort": PORT_NUMBER, "protocol": TCP_UDP},
    PORT, required=("name", "hostPort", "guestPort"), requires=("portForward",), errors=RESOURCE, work="P1")
rpc("port.list", "List a machine's port publications", "Return the effective bound host addresses and ports.",
    {"name": NAME, **PAGE}, put("PortList", obj({"ports": array(PORT), "cursor": CURSOR}, ("ports",))),
    required=("name",), requires=("portForward",), errors=("NotFound",), work="P1")
rpc("port.unpublish", "Remove a port publication", "Affects only the named machine's binding.",
    {"name": NAME, "portId": PORT_ID}, REMOVED, required=("name", "portId"),
    requires=("portForward",), errors=RESOURCE, work="P1")

GRANT_REF = put("GrantRef", string("Opaque registry reference, not a token, secret locator, endpoint or host path.",
                                  pattern=ID128_PATTERN, **{"not": {"const": "0" * 32}}))
PERMISSION_REF = put("PermissionReference", all_fields({
    "kind": enum("hostCommands", "egress", "sharedMemory", "compute"), "grantRef": GRANT_REF,
}, closed=True))
PERMISSION_REFS = array(PERMISSION_REF, uniqueItems=True, maxItems=256)
PERMISSIONS = put("Permissions", all_fields({"grants": PERMISSION_REFS}))
rpc("permissions.get", "Get a machine's permission references",
    "Return references, never the underlying host credentials, tokens, policy contents, or handles.",
    {"name": NAME}, PERMISSIONS, required=("name",), requires=("hostPermissions",), errors=("NotFound",), work="P1")
rpc("permissions.configure", "Bind or revoke authorized permission references",
    "Replace the referenced set atomically; an empty list revokes it. This call cannot create authority: resolve every "
    "reference against current host policy and reject invalid or unauthorized bindings. Restore and fork reissue only "
    "currently authorized grants, never old credentials.",
    {"name": NAME, "grants": PERMISSION_REFS}, PERMISSIONS, required=("name", "grants"),
    requires=("hostPermissions",), errors=RESOURCE, work="P1")


# G1a projection is guest -> authorized host view, not a P1 host -> guest share.
MOUNT_PATH = put("WorkspaceGuestPath", string("Canonical absolute guest directory beneath /, not a host path.",
    pattern=r"^/(?!\.{1,2}(?:/|$))[^/\\\u0000-\u001f\u007f]+(?:/(?!\.{1,2}(?:/|$))[^/\\\u0000-\u001f\u007f]+)*(?![\s\S])",
    maxLength=4096))
MOUNT = put("WorkspaceProjection", all_fields({
    "name": NAME, "instanceId": INSTANCE_ID, "path": MOUNT_PATH, "hostPath": HOST_PATH,
    "backend": enum("projfs", "cloudfiles"), "mounted": TRUE,
}))
rpc("fs.mount", "Project an authorized guest workspace directory onto the host",
    "The machine must already be running. path is the guest directory; omitted hostPath selects a service-owned "
    "projection root. An explicit hostPath must be an authorized dedicated projection location and must not be "
    "substituted. Omitted backend means auto (choose an available backend); no host feature installation or "
    "privilege elevation. Reconcile an identical mount; conflicting roots or settings require unmount first. "
    "There is one projection per instance. Report the actual projection and backend, not a placeholder; "
    "projections are not inherited "
    "by fork/restore and do not grant the guest access to unrelated host directories.",
    {"name": NAME, "path": MOUNT_PATH, "hostPath": HOST_PATH, "backend": enum("auto", "projfs", "cloudfiles")},
    MOUNT, required=("name", "path"), requires=("workspaceProjection",), errors=RESOURCE, work="P2")
rpc("fs.umount", "Remove this machine's workspace projection",
    "Detach the matching projection and release its handles without deleting source guest files or an unrelated host "
    "directory. Already unmounted is success ({mounted:false}); a stale expectedId is not.",
    {"name": NAME}, put("WorkspaceUnmounted", all_fields({"mounted": {"type": "boolean", "const": False}})),
    required=("name",), requires=("workspaceProjection",), errors=RESOURCE, work="P2")

# Advanced SDK parity: binary payloads stay on connection-owned raw streams.
HTTP_PATH = put("GuestHttpPath", string("An HTTP origin-form path on this guest's IPv4 loopback; no URL or authority.",
    pattern=r"^/(?!/)[\x21-\x22\x24-\x5b\x5d-\x7e]{0,2047}(?![\s\S])"))
HTTP_METHOD = put("GuestHttpMethod", enum("GET", "HEAD", "POST", "PUT", "DELETE"))
HTTP_HEADERS = put("GuestHttpHeaders", {"type": "object", "maxProperties": 128,
    "additionalProperties": string(pattern=r"^[^\r\n]*(?![\s\S])", maxLength=8192),
    "propertyNames": string(pattern=r"^[a-z0-9!#$%&'*+.^_`|~-]+(?![\s\S])",
                            **{"not": {"enum": ["set-cookie", "set-cookie2"]}})})
HTTP_RESULT = put("GuestFetchResult", all_fields({
    "status": integer(100, 599), "statusText": string(maxLength=8192), "headers": HTTP_HEADERS,
    "bodyBytes": integer(0, 65536),
}))
rpc("guest.fetch", "Exchange a bounded HTTP request with this guest's own loopback service",
    "Connect only to 127.0.0.1:port inside the named guest over its authorized relay. No host TCP listener, external "
    "URLs, arbitrary headers, redirects, or fallback to host networking. method defaults to GET; GET/HEAD take no "
    "stdin. Otherwise stdin carries at most 32768 request body bytes. The decoded response body goes to stdout "
    "(discarded if omitted); HTTP errors still return status metadata. Timeout defaults to 15000 ms.",
    {"name": NAME, "port": PORT_NUMBER, "path": HTTP_PATH, "method": HTTP_METHOD,
     "timeoutMs": integer(1000, 30000), "stdin": STREAM_ID, "stdout": STREAM_ID}, HTTP_RESULT,
    required=("name", "port", "path"), requires=("guestFetch",), errors=RESOURCE,
    **{"if": {"required": ["stdin"]},
       "then": {"required": ["method"], "properties": {"method": {"enum": ["POST", "PUT", "DELETE"]}}}})

REGION = put("ShmRegionName", string(pattern=r"^[A-Za-z0-9._-]{1,64}(?![\s\S])"))
REGION_KEY = {"name": NAME, "region": REGION}
REGION_SIZE = integer(1, 4 * 1024 * 1024)
GENERATION = integer(1, description="Region generation observed by this operation.")
REGION_INFO = put("ShmRegion", all_fields({
    "region": REGION, "sizeBytes": REGION_SIZE, "writable": BOOL, "generation": GENERATION,
}))
SHM_SLICE = {**REGION_KEY, "offsetBytes": integer(0, 4 * 1024 * 1024),
             "lengthBytes": integer(0, 65536), "streamId": STREAM_ID}
rpc("shm.list", "List a machine's authorized shared-memory regions",
    "Return region metadata only, never addresses, HANDLEs, the guest RAM mapping, or binary contents.",
    {"name": NAME}, put("ShmRegionList", all_fields({"regions": array(REGION_INFO, maxItems=16)})),
    required=("name",), requires=("shm",), errors=RESOURCE)
rpc("shm.create", "Create a bounded broker-owned region",
    "Requires a current sharedMemory grant. Allocate a zeroed region; writable is guest-write permission "
    "and defaults to true only within the approved grant. Fail on a duplicate name or capacity conflict.",
    {**REGION_KEY, "sizeBytes": REGION_SIZE, "writable": BOOL}, REGION_INFO,
    required=(*REGION_KEY, "sizeBytes"), requires=("shm",), errors=RESOURCE)
rpc("shm.stat", "Get metadata for an authorized region", "An unknown, closed, or revoked region is not accessible.",
    REGION_KEY, REGION_INFO, required=REGION_KEY, requires=("shm",), errors=RESOURCE)
rpc("shm.read", "Read a bounded slice of an authorized region",
    "Read exactly lengthBytes from offsetBytes within the region, then send the snapshot to a download stream. "
    "The generation corresponds to the returned bytes.",
    SHM_SLICE, put("ShmReadResult", all_fields({"bytesRead": integer(0, 65536), "generation": GENERATION})),
    required=SHM_SLICE, requires=("shm",), errors=RESOURCE, stream_params={"streamId": "download"})
rpc("shm.write", "Write an authorized region slice",
    "Receive exactly lengthBytes over an upload stream through EOF. Validate size, offset, current grant and "
    "instance before committing; a partial or overlong transfer never mutates the region.",
    SHM_SLICE, put("ShmWriteResult", all_fields({"bytesWritten": integer(0, 65536), "generation": GENERATION})),
    required=SHM_SLICE, requires=("shm",), errors=RESOURCE, stream_params={"streamId": "upload"})
rpc("shm.close", "Close and zero a broker-owned region",
    "Remove only the named region from this machine. Closing or revoking a grant invalidates access.",
    REGION_KEY, CLOSED, required=REGION_KEY, requires=("shm",), errors=RESOURCE)

COMMAND_ALIAS = put("HostCommandAlias", string(pattern=r"^[A-Za-z0-9_+][A-Za-z0-9._+-]{0,63}(?![\s\S])"))
CALL_ID = put("HostCommandCallId", string("An opaque one-use callback identity bound to the claiming connection.",
                                        minLength=1, maxLength=128))
ACCEPTED = put("AcceptedResult", all_fields({"accepted": TRUE}))
CALLBACK_FIELDS = {"callId": CALL_ID, "command": COMMAND_ALIAS, "argv": array(ARG, maxItems=32),
                   "cwd": GUEST_PATH, "stdinBytes": integer(0, 65536)}
HOST_CALLBACK = put("HostCommandCallback", obj({"pending": BOOL, **CALLBACK_FIELDS}, ("pending",),
    **{"if": {"properties": {"pending": {"const": True}}}, "then": {"required": list(CALLBACK_FIELDS)},
       "else": {"not": {"anyOf": [{"required": [key]} for key in CALLBACK_FIELDS]}}}))
rpc("hostCommands.list", "List the machine's effective approved host-command aliases",
    "Bindings are configured through permissions.configure using existing hostCommands grant references. "
    "Only approved aliases are listed; no executable paths, handler code, or host secrets are returned.",
    {"name": NAME}, put("HostCommandList", all_fields({"commands": array(COMMAND_ALIAS, uniqueItems=True, maxItems=32)})),
    required=("name",), requires=("hostCommands",), errors=RESOURCE)
rpc("hostCommands.poll", "Claim the next pending callback for a preauthorized host handler",
    "Poll only a callback binding already authorized for this machine and control client; grantRef is not a bearer. "
    "streamId is a download carrying the guest's callback stdin, at most 64 KiB. Complete the stream even if "
    "pending is false. argv and cwd are guest-supplied data, not host commands or a host working directory. "
    "No method in this namespace accepts executable paths or creates host authority.",
    {"name": NAME, "grantRef": GRANT_REF, "streamId": STREAM_ID, "timeoutMs": integer(50, 5000)},
    HOST_CALLBACK, required=("name", "grantRef", "streamId"), requires=("hostCommands",),
    errors=RESOURCE, stream_params={"streamId": "download"})
rpc("hostCommands.reply", "Complete a claimed callback with bounded results",
    "Supply exit and optional stdout/stderr uploads (at most 64 KiB each). Only the claiming control connection "
    "and original machine instance/run can reply; after timeout, close, revocation, or reply the claim is invalid. "
    "This is a response to a pending authorized callback, not an invocation of a host executable.",
    {"name": NAME, "callId": CALL_ID, "exit": integer(0, 255), "stdout": STREAM_ID, "stderr": STREAM_ID},
    ACCEPTED, required=("name", "callId", "exit"), requires=("hostCommands",), errors=RESOURCE,
    stream_params={"stdout": "upload", "stderr": "upload"})

SESSION_ID = put("ExecSessionId", string("Opaque lease for one connection, machine instance, and guest run.",
                                        minLength=1, maxLength=128))
SESSION = put("ExecSession", all_fields({"sessionId": SESSION_ID, "instanceId": INSTANCE_ID, "persistentShell": BOOL}))
SESSION_KEY = {"name": NAME, "sessionId": SESSION_ID}
SESSION_EXIT = put("SessionExitResult", obj({"exit": integer(0, 255), "elapsedMs": integer()}, ("exit",)))
rpc("session.open", "Open a guest execution session",
    "A persistent guest shell (default true) retains its working directory and environment across session.exec. "
    "The lease is scoped to this control connection and current guest run; it never stops or owns the machine.",
    {"name": NAME, "persistentShell": BOOL}, SESSION,
    required=("name",), requires=("execSessions",), errors=RESOURCE)
rpc("session.status", "Get a guest session's effective state",
    "Do not reconnect to an expired session or silently choose a different guest run.",
    SESSION_KEY, SESSION, required=SESSION_KEY, requires=("execSessions",), errors=RESOURCE)
rpc("session.exec", "Execute shell text inside the already-bound guest",
    "This compatibility method is explicitly guest shell text, not a host shell and not exec.run argv. "
    "persistentShell, when provided, selects persistent or one-shot guest shell behavior for this call. "
    "Concurrent operations against the same persistent shell may conflict. Optional stdin is an upload; "
    "stdout/stderr are downloads. Supply a fresh executionId to enable exec.cancel.",
    {key: value for key, value in {**EXEC_PARAMS, **SESSION_KEY,
        "command": string(pattern=r"^[^\u0000]+(?![\s\S])", maxLength=3900), "persistentShell": BOOL}.items()
     if key != "argv"}, SESSION_EXIT, required=(*SESSION_KEY, "command"), requires=("execSessions",), errors=RESOURCE)
rpc("session.run", "Run literal argv inside an existing guest execution session",
    "Use the session's bound guest, without shell interpretation. abi defaults to native; non-native ABI requires "
    "explicit backend support for that machine. Use the same raw streams and cancellation rules as exec.run.",
    {**EXEC_PARAMS, **SESSION_KEY, "abi": enum("native", "amd64", "i386")}, SESSION_EXIT,
    required=(*SESSION_KEY, "argv"), requires=("execSessions",), errors=RESOURCE)
rpc("session.close", "Release a guest execution session",
    "Releases this session and its persistent guest shell without stopping the machine. Closing the control "
    "connection does the same; a retired or foreign session ID is not found.",
    SESSION_KEY, CLOSED, required=SESSION_KEY, requires=("execSessions",), errors=RESOURCE)

CLI_ARGV = put("CliArgv", array(ARG, minItems=1, maxItems=128,
    description="First token is an allowlisted Chrix operation selector, not a host executable.",
    allOf=[{"items": [string(pattern=r"^[a-z][a-z0-9-]{0,63}(?![\s\S])")]}]))
rpc("cli.invoke", "Invoke a fixed, controlled Chrix CLI operation",
    "Compatibility only, not an alternate authorization path. Dispatch internally through a service-owned allowlist of "
    "Chrix operations and validate each operation's argument grammar and resource scope. cwd is a virtual path in the "
    "authorized workspace, not a process cwd or Windows path. Never resolve argv[0] through PATH, start a caller-chosen "
    "program, forward to a shell, allow plugins/expansion, or invoke host administration. Reuse the same admissions "
    "as typed methods, reject unsupported selectors and use finite budgets. Only the referenced raw streams carry I/O.",
    {"argv": CLI_ARGV, "cwd": GUEST_PATH, "stdin": STREAM_ID, "stdout": STREAM_ID, "stderr": STREAM_ID},
    EXEC_RESULT, required=("argv", "cwd", "stdout", "stderr"), requires=("cliCompat",), errors=RESOURCE)
rpc("mcp.open", "Open a fixed local Chrix MCP stdio session",
    "Bridge the fixed, policy-filtered Chrix MCP entrypoint, not arbitrary MCP servers, plugins or host commands. "
    "When name is supplied, bind this endpoint to the authorized current machine instance and recheck identity for "
    "machine actions; without name, expose only read-only unscoped metadata. Both raw streams are required; they "
    "carry the inner MCP stdio protocol, including its own handshake. Return the exit after that session ends.",
    {"name": NAME, "stdin": STREAM_ID, "stdout": STREAM_ID}, EXEC_RESULT, required=("stdin", "stdout"),
    requires=("mcpCompat",), errors=RESOURCE, instance_guard=False)

# P5 uses the same catalog IDs that machine.create accepts.
IMAGE_INFO = put("Image", obj({"image": IMAGE, "arch": ARCH, "label": string(minLength=1, maxLength=256),
                                "description": string(maxLength=1024), "default": BOOL},
                               ("image", "arch", "label")))
rpc("image.list", "List images available through the machine registry",
    "Omit arch to include all supported guest architectures. Availability is catalog metadata; this call does not pull an image.",
    {"arch": ARCH, **PAGE}, put("ImageList", obj({"images": array(IMAGE_INFO), "cursor": CURSOR}, ("images",))),
    requires=("imageCatalog",), conditional=(ARM,), work="P5")
rpc("image.get", "Get an image catalog entry", "Omitted arch selects amd64.",
    {"image": IMAGE, "arch": ARCH}, IMAGE_INFO, required=("image",),
    requires=("imageCatalog",), conditional=(ARM,), errors=("NotFound",), work="P5")

# P3/P4: discover distinct Docker HTTP endpoints without cloning their state into Machine API.
DOCKER_MODE = put("DockerMode", enum("engine", "isolated"))
DOCKER_ENDPOINT = put("DockerEndpoint", all_fields({
    "mode": DOCKER_MODE, "contextName": enum("chrix-engine", "chrix"),
    "endpoint": string("Docker context host URI (a dedicated local npipe endpoint on Windows).", minLength=1, maxLength=512),
}, allOf=[{
    "if": {"properties": {"mode": {"const": "engine"}}},
    "then": {"properties": {"contextName": {"const": "chrix-engine"}}},
    "else": {"properties": {"contextName": {"const": "chrix"}}},
}]))
rpc("docker.endpoints", "Discover the available Docker mode endpoints",
    "List only configured and supported modes. The engine context is chrix-engine; the isolated context is chrix. "
    "Neither changes the Machine API pipe or Docker's default daemon. Negotiate Docker API versions with each endpoint "
    "over its own HTTP transport as specified by ../docker-v1/contract.json.",
    {}, put("DockerEndpoints", all_fields({"endpoints": array(DOCKER_ENDPOINT, maxItems=2)})), work="P3")
CONTAINER = put("DockerContainer", obj({
    "containerId": TOKEN, "names": array(string(minLength=1, maxLength=256), maxItems=16),
    "image": string(minLength=1, maxLength=512), "state": string(minLength=1, maxLength=64), "name": NAME,
}, ("containerId", "names", "image", "state")))
rpc("docker.containers", "Read a bounded container view for one Docker mode",
    "The engine view is fetched from the guest dockerd; the isolated view is fetched from chrixd's isolated-mode registry. "
    "Optional name in a row identifies its Machine API machine. Omit all (or use false) to list running containers only. "
    "This view is not a second container owner; mutations and Docker version/HTTP errors belong to the Docker endpoint.",
    {"mode": DOCKER_MODE, "all": BOOL, **PAGE},
    put("DockerContainerList", obj({"containers": array(CONTAINER), "cursor": CURSOR}, ("containers",))),
    required=("mode",), conditional=(
        {"param": "mode", "equals": "engine", "requires": ["dockerEngine"]},
        {"param": "mode", "equals": "isolated", "requires": ["dockerIsolated"]},
    ), errors=RESOURCE, work="P5")

rpc("docker.template.markReady", "Signal readiness for an isolated-mode container",
    "Accept a manual readiness signal only for an authorized running container in isolated mode. Recheck owner, "
    "placement and running state. This is not a Docker HTTP route and success is not proof of template capture. "
    "Do not bypass ingress, mount, snapshot, or retained-state eligibility guards.",
    {"containerId": TOKEN}, ACCEPTED, required=("containerId",), requires=("dockerIsolated",),
    errors=RESOURCE, work="P4")

# P6: only display lifecycle belongs on the public local control pipe.
DISPLAY = put("WaylandStatus", all_fields({
    "name": NAME, "enabled": BOOL, "clipboardText": BOOL,
    "state": enum("disabled", "waiting", "connected"), "features": array(CAPABILITY, uniqueItems=True),
}))
rpc("wayland.status", "Get a machine's Wayland status",
    "Return display configuration and negotiated features for the machine's current relay; features is empty without a relay.",
    {"name": NAME}, DISPLAY, required=("name",), requires=("wayland",), errors=("NotFound",), work="P6")
rpc("wayland.configure", "Set a machine's display preferences",
    "Displaying a guest requires a currently authorized host compositor bound to this machine's run. Enabling does not "
    "grant compositor attachment, clipboard focus, or any host resource right. Clipboard text is off by default. "
    "The guest relay, pixel, input and clipboard channels are defined by ../wayland-v1/wire.json, not by this API.",
    {"name": NAME, "enabled": BOOL, "clipboardText": BOOL}, DISPLAY,
    required=("name", "enabled"), requires=("wayland",), errors=RESOURCE, work="P6")

# P7 keeps the peer event contract as the source. Bundle only the public definitions this API uses,
# rewriting pointers so SDKs and the fake server can consume openrpc.json as a standalone document.
EVENTS_SOURCE = Path(__file__).resolve().parents[1] / "events-v1" / "schema.json"
EVENTS_SPEC = json.loads(EVENTS_SOURCE.read_text(encoding="utf-8"))
IMPORTED_EVENTS = set()
if EVENTS_SPEC["$schema"] != "http://json-schema.org/draft-07/schema#":
    raise ValueError("Machine and events schemas must use the same JSON Schema dialect")
if EVENTS_SPEC["definitions"]["EventCorrelationId"]["pattern"] != CORRELATION_PATTERN:
    raise ValueError("Execution/task identifiers must match the event contract")


def event_schema(pointer):
    prefix = "#/definitions/"
    if not pointer.startswith(prefix) or "/" in pointer[len(prefix):]:
        raise ValueError(f"expected a single event definition pointer, got {pointer}")
    name = pointer.removeprefix(prefix)
    if name in IMPORTED_EVENTS:
        return ref(name)
    IMPORTED_EVENTS.add(name)
    schema = rewrite_event_refs(EVENTS_SPEC["definitions"][name])
    if name == "MachineName":
        if schema != {key: value for key, value in SCHEMAS[name].items() if key != "description"}:
            raise ValueError("Machine name schema differs from the events contract")
    elif name not in SCHEMAS:
        put(name, schema)
    elif SCHEMAS[name] != schema:
        raise ValueError(f"event schema conflicts with local definition: {name}")
    return ref(name)


def rewrite_event_refs(value):
    if isinstance(value, dict):
        return {key: event_schema(child)["$ref"] if key == "$ref" else rewrite_event_refs(child)
                for key, child in value.items()}
    if isinstance(value, list):
        return [rewrite_event_refs(child) for child in value]
    return value


def ev(name):
    return event_schema(f"#/definitions/{name}")


def event_rpc(name, summary, description, *, requires=(), errors=(), instance_guard=False):
    method = EVENTS_SPEC["x-chrix-methods"][name]
    params_ref = event_schema(method["params"])
    params_schema = SCHEMAS[params_ref["$ref"].rsplit("/", 1)[1]]
    rpc(name, summary, description, params_schema["properties"], event_schema(method["result"]),
        params_ref=params_ref, required=params_schema.get("required", ()), requires=requires, errors=errors,
        work="P7", instance_guard=instance_guard)


event_rpc("events.subscribe", "Subscribe to ordered event notifications",
          "An optional name selects a machine and kinds selects event kinds. after resumes a captured cursor; otherwise "
          "subscribe at the current head. Entries are sent as events.item notifications after the subscription result. "
          "The subscription is scoped to this control connection. An omitted kinds includes supported kinds only; explicitly "
          "selecting kernel or meter/budget kinds requires kernelEvents or resourceBudgets respectively.",
          requires=("events",), errors=("Conflict",))
event_rpc("events.unsubscribe", "Remove this control connection's subscription",
          "The result is an empty object. The server stops delivering events for that subscription.",
          requires=("events",), errors=("NotFound",))
event_rpc("events.query", "Read retained events in cursor order",
          "Without after, start at the beginning of the retained segment. Use next as the next after value while hasMore "
          "is true, even for an empty items array. A stream.gap means events were lost or the epoch changed; refresh "
          "affected state instead of treating the journal as complete. The same kind filters as subscribe apply.",
          requires=("events",))
event_rpc("events.configure", "Configure a machine's kernel event capture",
          "Capture is off by default. Omitted writePrefixes or retentionSeconds retain their existing values. "
          "An empty prefix list selects no file writes; / selects all guest paths. Returns the effective name, "
          "enabled, writePrefixes and retentionSeconds; captureRevision belongs to events and private broker state. "
          "When expectedId is supplied, reject a missing name (-32004) or a stale instance (-32005) before modifying "
          "capture policy. Path filters are scoped to the guest and are not access grants.",
          requires=("kernelEvents",), instance_guard=True)
notification("events.item", "An event journal item delivered for a specific active subscription, with no RPC id.",
             ev("EventNotificationParams"), work="P7")
NOTIFICATIONS[-1]["envelope"] = ev("EventNotification")

METRIC_QUERY = {"name": NAME, "taskId": TASK_ID}
METRICS = put("MetricsResult", all_fields({"name": NAME, "runId": ev("EventOpaqueId"), "sample": ev("EventMeterData")}))
rpc("metrics.get", "Read the latest machine or task counters",
    "Omit taskId for machine scope. Counters use exact unsigned decimal strings as in meter.sample: CPU time "
    "(ns), retired instructions, current memory bytes, disk write bytes and network RX/TX bytes. Omitted counters "
    "are unavailable, not zero. runId and task accountingId delimit counter resets.",
    METRIC_QUERY, METRICS, required=("name",), requires=("resourceBudgets",), errors=RESOURCE, work="P7")

BUDGET_KEY = {"name": NAME, "taskId": TASK_ID}
BUDGET_LIMITS = put("BudgetLimits", obj(
    {metric: ev("EventPositiveU64") for metric in EVENTS_SPEC["definitions"]["EventBudgetMetric"]["enum"]},
    closed=True, minProperties=1,
))
BUDGET = put("Budget", obj({
    **BUDGET_KEY, "scope": ev("EventBudgetScope"), "accountingId": ev("EventOpaqueId"),
    "budgetRevision": ev("EventPositiveU64"), "limits": BUDGET_LIMITS, "action": ev("EventBudgetAction"),
}, ("name", "scope", "budgetRevision", "limits", "action"), allOf=[{
    "if": {"properties": {"scope": {"const": "task"}}},
    "then": {"required": ["taskId"]},
    "else": {"not": {"anyOf": [{"required": ["taskId"]}, {"required": ["accountingId"]}]}},
}]))
rpc("budget.set", "Set a machine or task budget",
    "Omit taskId to set the machine budget. Set explicit limits and pause/terminate action; no action is implied "
    "for omitted counters. Task budgets can be armed before starting an execution with that taskId. The daemon "
    "must reject limits it cannot enforce rather than report false success. Budget policy mutations remain subject to caller locks.",
    {**BUDGET_KEY, "limits": BUDGET_LIMITS, "action": ev("EventBudgetAction")}, BUDGET,
    required=("name", "limits", "action"), requires=("resourceBudgets",), errors=RESOURCE, work="P7")
rpc("budget.get", "Get a configured machine or task budget",
    "Return the effective budget and revision. accountingId is present for an active bound task.",
    BUDGET_KEY, BUDGET, required=("name",), requires=("resourceBudgets",), errors=RESOURCE, work="P7")
rpc("budget.clear", "Remove a configured budget", "Clear the policy without resuming a workload paused by enforcement.",
    BUDGET_KEY, REMOVED, required=("name",), requires=("resourceBudgets",), errors=RESOURCE, work="P7")
rpc("budget.resume", "Resume a budget-paused workload", "Resume only after the current budget admits the workload.",
    BUDGET_KEY, put("BudgetResumeResult", all_fields({"resumed": TRUE})),
    required=("name",), requires=("resourceBudgets",), errors=RESOURCE, work="P7")

RECORDING = put("Recording", all_fields({**SNAPSHOT_KEY, "state": enum("recording", "ready", "failed")}))
rpc("replay.record", "Start a deterministic single-vCPU recording",
    "Capture external inputs into a local recording with an unused tag. Unsupported or conflicting runtime state "
    "must be rejected. The control API never carries the recorded input bytes.",
    SNAPSHOT_KEY, RECORDING, required=SNAPSHOT_KEY, requires=("replay",), errors=RESOURCE, work="P7")
rpc("replay.stop", "Finalize a deterministic recording", "On success the recording is ready to replay.",
    SNAPSHOT_KEY, RECORDING, required=SNAPSHOT_KEY, requires=("replay",), errors=RESOURCE, work="P7")
rpc("replay.start", "Replay a finished recording in a new machine",
    "Read a ready recording and start a compatible single-vCPU target under an unused name. Playback injects "
    "recorded inputs, not new external inputs, and must not repeat host writes or external requests.",
    {**SNAPSHOT_KEY, "target": NAME}, MACHINE, required=(*SNAPSHOT_KEY, "target"),
    requires=("replay",), errors=RESOURCE, work="P7")
rpc("replay.list", "List recordings of a machine", "Return metadata only; not logs or captured inputs.",
    {"name": NAME, **PAGE}, put("RecordingList", obj({"recordings": array(RECORDING), "cursor": CURSOR}, ("recordings",))),
    required=("name",), requires=("replay",), errors=("NotFound",), work="P7")
rpc("replay.drop", "Delete a recording", "An active recording or replay conflicts with deletion.",
    SNAPSHOT_KEY, REMOVED, required=SNAPSHOT_KEY, requires=("replay",), errors=RESOURCE, work="P7")


CAPABILITIES = {
    "execAsync": {"workItem": "P0", "requires": [], "description": "Spawn, wait and signal for guest executions."},
    "pty": {"workItem": "P0", "requires": ["execAsync"], "description": "Interactive guest terminal I/O and resize."},
    "guestFs": {"workItem": "P0", "requires": [], "description": "Guest file metadata and raw upload/download."},
    "snapshots": {"workItem": "P0", "requires": [], "description": "Cold checkpoints, branches and restore."},
    "guestFetch": {"workItem": "P0", "requires": [], "description": "Bounded HTTP access only to the named guest's own loopback service."},
    "shm": {"workItem": "P0", "requires": ["hostPermissions"], "description": "Approved broker-owned shared-memory regions, not a guest RAM mapping."},
    "hostCommands": {"workItem": "P0", "requires": ["hostPermissions"], "description": "Preauthorized aliases and connection-bound host callbacks."},
    "execSessions": {"workItem": "P0", "requires": [], "description": "Guest execution sessions, including persistent guest shells."},
    "cliCompat": {"workItem": "P0", "requires": [], "description": "A fixed allowlisted Chrix CLI entrypoint with raw stdio."},
    "mcpCompat": {"workItem": "P0", "requires": [], "description": "A fixed policy-scoped Chrix MCP stdio endpoint."},
    "liveFork": {"workItem": "P1", "requires": ["snapshots"], "description": "Live machine, checkpoint, fork and restore for supported guest architectures."},
    "hostShares": {"workItem": "P1", "requires": [], "description": "Authorized host directory shares."},
    "portForward": {"workItem": "P1", "requires": [], "description": "Guest port publication through the host."},
    "hostPermissions": {"workItem": "P1", "requires": [], "description": "Binding of existing host-policy references."},
    "dockerEngine": {"workItem": "P3", "requires": ["liveFork", "hostShares", "portForward"], "description": "Guest-owned Docker engine endpoint."},
    "dockerIsolated": {"workItem": "P4", "requires": ["liveFork", "hostShares", "portForward"], "description": "Host-owned Docker endpoint, independent of enabling the engine endpoint."},
    "imageCatalog": {"workItem": "P5", "requires": [], "description": "Machine image discovery for selectors and create wizards."},
    "workspaceProjection": {"workItem": "P2", "requires": [], "description": "Authorized ProjFS/Cloud Files guest workspace projection to the host."},
    "wayland": {"workItem": "P6", "requires": [], "description": "Host-side display sessions for guest Wayland applications."},
    "events": {"workItem": "P7", "requires": [], "description": "Lifecycle event subscriptions and retained queries."},
    "kernelEvents": {"workItem": "P7", "requires": ["events"], "description": "Kernel event sources, filters and retention settings."},
    "resourceBudgets": {"workItem": "P7", "requires": ["events"], "description": "Machine/task metrics queries, budget enforcement and sample/outcome events."},
    "replay": {"workItem": "P7", "requires": ["liveFork"], "description": "Single-vCPU record and replay; verified independently of events and budgets."},
    "machineRevision": {"workItem": "P0", "requires": [], "description": "Machine receipts include revision; machine.configure supports compare-and-set of topology and live mode, not permissions."},
    "arch.arm64": {"workItem": "P8", "requires": [], "description": "ARM64 guest support, not a Windows-on-Arm host capability."},
}
WORK_ITEMS = {
    "P0": {"gate": "G2", "dependsOn": [], "purpose": "Single registry owner, transport, machine control, SDK/CLI/MCP parity"},
    "P1": {"gate": "G3", "dependsOn": ["P8"], "purpose": "Live checkpoints, host shares, ports and permission references"},
    "P2": {"gate": "G4", "dependsOn": ["P0"], "purpose": "Guest workspace projection, workspace-scoped provider, and caller-side lock enforcement"},
    "P3": {"gate": "G5", "dependsOn": ["P1"], "purpose": "Guest-owned Docker engine"},
    "P4": {"gate": "G6", "dependsOn": ["P3"], "purpose": "Host-owned Docker isolation"},
    "P5": {"gate": "G7", "dependsOn": ["P0"], "purpose": "Machine/terminal/branch/metrics/Docker views over this API"},
    "P6": {"gate": "G7", "dependsOn": ["P5"], "purpose": "Guest Wayland and host display lifecycle"},
    "P7": {"gate": "G8", "dependsOn": ["P0"], "purpose": "Event filtering and retention, metering and budgets; replay is verified separately"},
    "P8": {"gate": "G3", "dependsOn": [], "purpose": "Architecture-neutral interfaces, ARM64 compatibility"},
}


JSON_RPC = {"type": "string", "const": "2.0"}
RPC_ID = put("RpcId", {"type": ["string", "number", "null"],
                      "description": "Use a distinct string or safe integer per pending call; avoid fractional and null IDs."})
RPC_REQUEST = put("RpcRequest", obj({"jsonrpc": JSON_RPC, "id": RPC_ID,
                                   "method": string(minLength=1), "params": {"type": "object"}},
                                  ("jsonrpc", "method")))
RPC_SUCCESS = put("RpcSuccess", all_fields({"jsonrpc": JSON_RPC, "id": RPC_ID, "result": {"type": "object"}},
                                          **{"not": {"required": ["error"]}}))
RPC_ERROR = put("RpcError", all_fields({"jsonrpc": JSON_RPC, "id": RPC_ID, "error": obj(
    {"code": integer(-(2**31), 2**31 - 1), "message": string(minLength=1), "data": {}}, ("code", "message"),
)}, **{"not": {"required": ["result"]}}))


def document():
    return {
        "openrpc": "1.3.2",
        "info": {
            "title": "Chrix Machine API", "version": "1.0.0",
            "description": "G1 protocol contract; a declaration is not proof that a backend implements a capability.",
        },
        "methods": METHODS,
        "components": {"schemas": SCHEMAS, "errors": ERRORS},
        "x-chrix-protocol-major": 1,
        "x-chrix-schema-dialect": "http://json-schema.org/draft-07/schema#",
        "x-chrix-transport": {
            "rpc": "JSON-RPC 2.0", "batch": False, "params": "by-name", "initializeMethod": "initialize",
            "envelopes": {"request": RPC_REQUEST, "success": RPC_SUCCESS, "error": RPC_ERROR},
            "requestChecks": ["requestEnvelope", "knownMethod", "handshake", "parameterSchema", "capabilities",
                              "instancePrecondition", "resourceAndOperationChecks"],
            "localPipe": {
                "defaultName": "chrix-<SID>", "clientOverride": "pipeName", "currentUserOnly": True,
                "transmissionMode": "byte", "lengthPrefixBytes": 4, "lengthPrefixType": "uint32",
                "lengthPrefixByteOrder": "littleEndian", "encoding": "UTF-8", "minFrameBytes": 1, "maxFrameBytes": 262144,
            },
            "streams": {
                "openMethod": "stream.open", "closeMethod": "stream.close", "connectionBound": True,
                "singleUse": True, "timeLimited": True, "connectBeforeOperation": True,
                "framing": "raw", "uploadEofBy": "client", "downloadEofBy": "server", "pipeNameForm": "bareName",
                "errorCodes": {"unknownExpiredConsumedOrForeign": -32004, "notConnectedOrDuplicateReference": -32005,
                               "closeConnectedUnclaimed": -32005, "wrongDirection": -32602},
            },
        },
        "x-chrix-instance-guard": {
            "machineKey": "name", "receiptField": "instanceId", "param": "expectedId",
            "missingCode": -32004, "mismatchCode": -32005,
            "check": "Resolve and compare under the same registry/instance operation before claiming streams or mutating state.",
        },
        "x-chrix-capabilities": CAPABILITIES,
        "x-chrix-work-items": WORK_ITEMS,
        "x-chrix-notifications": NOTIFICATIONS,
        "x-chrix-event-kind-capabilities": EVENTS_SPEC["x-chrix-event-kind-capabilities"],
        "x-chrix-private-vsock": {"wayland": {"hostCid": 2, "hostPort": 4044}, "docker": {"hostCid": 2, "hostPort": 4045}},
        "x-chrix-related-contracts": {
            "P1": "../live-v1/checkpoint.schema.json", "P2": "../provider-v1/", "P3": "../docker-v1/contract.json",
            "P4": "../docker-v1/contract.json", "P6": "../wayland-v1/wire.json", "P7": "../events-v1/schema.json",
        },
    }


def verify(document):
    """Check relationships not covered by a single method's JSON Schema."""
    def resolve(reference):
        if not reference.startswith("#/"):
            raise ValueError(f"non-local reference: {reference}")
        value = document
        for token in reference[2:].split("/"):
            value = value[token.replace("~1", "/").replace("~0", "~")]
        return value

    def check_refs(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "$ref":
                    resolve(child)
                else:
                    check_refs(child)
        elif isinstance(value, list):
            for child in value:
                check_refs(child)

    def check_dependencies(entries, dependency_key, active, checked, name):
        if name in active:
            raise ValueError(f"cyclic dependency: {name}")
        if name not in checked:
            for dep in entries[name][dependency_key]:
                check_dependencies(entries, dependency_key, active | {name}, checked, dep)
            checked.add(name)

    check_refs(document)
    for entries, key in ((CAPABILITIES, "requires"), (WORK_ITEMS, "dependsOn")):
        checked = set()
        for name in entries:
            check_dependencies(entries, key, set(), checked, name)
    if not set(document["x-chrix-event-kind-capabilities"].values()) <= CAPABILITIES.keys():
        raise ValueError("events map refers to an unknown capability")
    seen = set()
    for method in METHODS:
        name = method["name"]
        if name in seen or method["x-chrix-work-item"] not in WORK_ITEMS:
            raise ValueError(f"duplicate RPC or bad work item: {name}")
        seen.add(name)
        params = resolve(method["x-chrix-params-schema"]["$ref"])
        descriptors = method["params"]
        if ({p["name"]: p["schema"] for p in descriptors} != params["properties"] or
                {p["name"] for p in descriptors if p["required"]} != set(params.get("required", ()))):
            raise ValueError(f"parameter descriptors disagree with object schema: {name}")
        has_guard = "expectedId" in params["properties"]
        if has_guard != method.get("x-chrix-instance-bound", False):
            raise ValueError(f"expectedId and instance-bound metadata disagree: {name}")
        if has_guard and (params["properties"]["expectedId"] != INSTANCE_ID or
                          "expectedId" in params.get("required", ())):
            raise ValueError(f"expectedId must be an optional InstanceId: {name}")
        requires = set(method["x-chrix-requires"])
        for condition in method.get("x-chrix-capability-conditions", ()):
            if condition["param"] not in params["properties"]:
                raise ValueError(f"condition on undeclared parameter: {name}")
            requires.update(condition["requires"])
        if not requires <= CAPABILITIES.keys():
            raise ValueError(f"unknown capability requirement: {name}")
        for field, direction in method.get("x-chrix-stream-params", {}).items():
            if params["properties"].get(field) != STREAM_ID or direction not in ("upload", "download"):
                raise ValueError(f"invalid raw stream mapping: {name}.{field}")
    if {name for name in seen if name.startswith("events.")} != EVENTS_SPEC["x-chrix-methods"].keys():
        raise ValueError("event RPC methods differ from the sibling contract")
    for item in NOTIFICATIONS:
        if item["name"] in seen:
            raise ValueError(f"notification collides with another method: {item['name']}")
        seen.add(item["name"])
        properties = resolve(item["envelope"]["$ref"])["properties"]
        if properties["method"]["const"] != item["name"] or properties["params"] != item["params"]:
            raise ValueError(f"notification envelope differs from declaration: {item['name']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify without rewriting the checked-in contract")
    args = parser.parse_args()
    wire = document()
    verify(wire)
    expected = json.dumps(wire, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_bytes() != expected.encode("utf-8"):
            parser.exit(1, "openrpc.json is stale; run build_openrpc.py\n")
    else:
        OUTPUT.write_text(expected, encoding="utf-8", newline="\n")
    print(f"{OUTPUT.name}: {len(METHODS)} methods, {len(SCHEMAS)} schemas, {len(NOTIFICATIONS)} notifications")


if __name__ == "__main__":
    main()
