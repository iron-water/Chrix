#!/usr/bin/env python3
"""Read-only wire-v1 fixture checker; no sockets, Wayland object engine or native dependencies."""
import io
import json
import struct
from pathlib import Path


HERE = Path(__file__).resolve().parent


def need(test, tag):
    if not test:
        raise ValueError(tag)


def unique_pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicateJsonKey")
        result[key] = value
    return result


def load(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)


SPEC = load("wire.json")
L = SPEC["limits"]
STATUS = SPEC["status"]
FEATURE = SPEC["features"]
REQUIRED = sum(FEATURE[k] for k in SPEC["requiredFeatures"])
WIDTH = {"u16": 2, "u32": 4, "u64": 8}
REPLY = SPEC["reply"]["id"]


def by_id(table):
    indexed = {entry["id"]: (name, entry) for name, entry in SPEC[table].items()}
    need(len(indexed) == len(SPEC[table]), "duplicateId")
    return indexed


REQUESTS, EVENTS, FDS = map(by_id, ("requests", "events", "fdKinds"))


class Cursor:
    def __init__(self, data):
        self.data = memoryview(data)
        self.at = 0

    def take(self, size):
        need(0 <= size <= len(self.data) - self.at, "truncated")
        start = self.at
        self.at += size
        return self.data[start:self.at].tobytes()

    def done(self):
        need(self.at == len(self.data), "trailingBytes")


def local(field, record):
    return record[field] if isinstance(field, str) else field


def constant(value):
    return L[value] if isinstance(value, str) else value


def read_record(name, cursor):
    record = {}
    for field in SPEC["records"][name]:
        kind = field["type"]
        if kind in WIDTH:
            val = int.from_bytes(cursor.take(WIDTH[kind]), "little")
            need(val == field.get("const", val), "reserved")
            need(val >= constant(field.get("min", val)) and val <= constant(field.get("max", val)), "fieldRange")
        elif kind == "bytes":
            val = cursor.take(local(field["length"], record))
            need("constHex" not in field or val.hex() == field["constHex"], "magic")
        else:
            val = [read_record(kind, cursor) for _ in range(local(field["count"], record))]
        record[field["name"]] = val
    return record


def write_record(name, record):
    result = bytearray()
    for field in SPEC["records"][name]:
        val, kind = record[field["name"]], field["type"]
        if kind in WIDTH:
            result += val.to_bytes(WIDTH[kind], "little")
        elif kind == "bytes":
            need(len(val) == local(field["length"], record), "encoderLength")
            result += val
        else:
            need(len(val) == local(field["count"], record), "encoderCount")
            for item in val:
                result += write_record(kind, item)
    return bytes(result)


def verify_body(name, body, direction):
    if name == "wayland":
        data = body["message"]
        obj, size_op = struct.unpack_from("<II", data)
        need(obj != 0 and size_op >> 16 == len(data) and len(data) % 4 == 0, "waylandHeader")
        for fd in body["fds"]:
            need(fd["kind"] in FDS, "fdKind")
            fd_name, rule = FDS[fd["kind"]]
            need(direction == rule["direction"] and size_op & 0xFFFF == rule["opcode"], "fdDirectionOrOpcode")
            if rule["inline"]:
                need(fd["id"] == 0 and fd["inlineBytes"] > 0, "fdInline")
            else:
                need(fd["id"] > 0 and not fd["inlineBytes"], "fdReference")
            if fd_name == "keymap":
                need(len(data) == 16 and struct.unpack_from("<II", data, 8) == (1, fd["inlineBytes"]), "keymapSize")
                need(fd["data"].endswith(b"\0") and b"\0" not in fd["data"][:-1], "keymapText")
                try:
                    fd["data"][:-1].decode("utf-8")
                except UnicodeError as error:
                    raise ValueError("keymapText") from error
            elif fd_name == "shmPool":
                need(len(data) == 16 and 0 < struct.unpack_from("<i", data, 12)[0] <= L["poolBytes"], "poolSize")
    elif name == "pixelData":
        status, count = body["status"], body["byteCount"]
        need((status == STATUS["ok"] and count > 0) or (status == STATUS["badBuffer"] and count == 0), "pixelStatus")
    elif name == "clipboardData":
        flag, count = body["flags"], body["byteCount"]
        allowed = SPEC["clipboardFlags"]
        need((flag == allowed["data"] and count > 0) or (flag in (allowed["end"], allowed["cancel"]) and count == 0), "clipboardFlags")
        need(count <= L["clipboardBytes"] - body["offset"], "clipboardRange")
    elif name == "clientClosed":
        names = ("denied", "limit", "unsupported", "badState", "badBuffer", "closed")
        need(body["reason"] in {STATUS[k] for k in names}, "closeReason")


def read_length(prefix):
    size = int.from_bytes(prefix, "little")
    need(SPEC["frame"]["minBytes"] <= size <= SPEC["frame"]["maxBytes"], "frameLength")
    return size


def decode(data, direction):
    stream = Cursor(data)
    cursor = Cursor(stream.take(read_length(stream.take(4))))
    stream.done()
    header = read_record(SPEC["frame"]["header"], cursor)
    events = []
    if direction == "hostToGuest":
        need(header["kind"] == REPLY and header["major"] == SPEC["major"], "replyHeader")
        name = "reply"
        body = read_record(SPEC["reply"]["record"], cursor)
        need(body["status"] in STATUS.values() and body["status"] != STATUS["closed"], "replyStatus")
        need(body["status"] == STATUS["ok"] or not (body["eventCount"] or body["features"]), "errorPayload")
        need(body["features"] & ~sum(FEATURE.values()) == 0, "replyFeatures")
        for _ in range(body[SPEC["reply"]["subrecordCountField"]]):
            event = read_record(SPEC["reply"]["subrecord"], cursor)
            need(event["kind"] in EVENTS, "eventKind")
            evname, entry = EVENTS[event["kind"]]
            payload = Cursor(event["payload"])
            fields = read_record(entry["record"], payload)
            payload.done()
            verify_body(evname, fields, direction)
            events.append({"head": event, "name": evname, "body": fields})
    else:
        need(direction == "guestToHost" and header["kind"] in REQUESTS, "requestKind")
        name, entry = REQUESTS[header["kind"]]
        need((header["clientId"] == 0) == (entry["scope"] == "session"), "scope")
        need(name == "hello" or header["major"] == SPEC["major"], "requestMajor")
        body = read_record(entry["record"], cursor)
        verify_body(name, body, direction)
    cursor.done()
    return {"header": header, "name": name, "body": body, "events": events}


def encode(decoded):
    head, body = decoded["header"], decoded["body"]
    frame = write_record(SPEC["frame"]["header"], head)
    if head["kind"] == REPLY:
        frame += write_record(SPEC["reply"]["record"], body)
        for event in decoded["events"]:
            fields = event["head"] | {"payload": write_record(EVENTS[event["head"]["kind"]][1]["record"], event["body"])}
            frame += write_record(SPEC["reply"]["subrecord"], fields)
    else:
        frame += write_record(REQUESTS[head["kind"]][1]["record"], body)
    return len(frame).to_bytes(4, "little") + frame


class Trace:
    """Check only the exchanges in a fixture, not a fake compositor or peer."""

    def __init__(self):
        self.seq, self.epoch, self.features, self.last_id = 1, 0, 0, 0
        self.terminated = False
        self.clients = set()
        self.reads = {}

    def require_feature(self, kind, body, entry):
        feature = entry.get("feature")
        need(feature is None or self.features & FEATURE[feature], "unnegotiatedFeature")
        if kind == "wayland":
            for fd in body["fds"]:
                fd_feature = FDS[fd["kind"]][1].get("feature")
                need(fd_feature is None or self.features & FEATURE[fd_feature], "unnegotiatedFeature")

    def exchange(self, req, rep):
        q, a, name = req["header"], rep["header"], req["name"]
        status, features = rep["body"]["status"], rep["body"]["features"]
        cid = q["clientId"]
        need(not self.terminated and (name == "hello") == (self.seq == 1), "helloOrder")
        need(q["seq"] == a["seq"] == self.seq and a["clientId"] == cid, "sequence")
        need(q["epoch"] == self.epoch and (name == "hello" or a["epoch"] == self.epoch), "staleEpoch")
        need(name == "poll" or not rep["events"], "unexpectedEvents")
        self.seq += 1
        if name == "hello":
            if q["major"] != SPEC["major"]:
                need(status == STATUS["versionMismatch"], "versionMismatch")
            if status == STATUS["ok"]:
                need(a["epoch"] != 0 and features & REQUIRED == REQUIRED and not features & ~req["body"]["features"], "helloChoice")
                self.epoch, self.features = a["epoch"], features
            else:
                need(a["epoch"] == 0, "failedHelloEpoch")
                self.terminated = True
            return
        need(features == 0, "unexpectedFeatures")
        if status == STATUS["ok"]:
            self.require_feature(name, req["body"], REQUESTS[q["kind"]][1])
        if name == "openClient":
            need(cid > self.last_id, "clientReuse")
            self.last_id = cid
            if status == STATUS["ok"]:
                need(len(self.clients) < L["clientsPerSession"], "clientLimit")
                self.clients.add(cid)
        elif name == "poll":
            for event in rep["events"]:
                peer = event["head"]["clientId"]
                need(peer in self.clients, "closedClientEvent")
                self.require_feature(event["name"], event["body"], EVENTS[event["head"]["kind"]][1])
                if event["name"] == "readPixels":
                    entry = event["body"]
                    key = peer, entry["readId"]
                    need(key not in self.reads, "duplicateRead")
                    self.reads[key] = entry["byteCount"]
                elif event["name"] == "clientClosed":
                    self.drop(peer)
        elif cid not in self.clients:
            need(status == STATUS["noClient"], "unknownClient")
        elif status == STATUS["ok"]:
            if name == "closeClient":
                self.drop(cid)
            elif name == "pixelData":
                body = req["body"]
                key = cid, body["readId"]
                need(key in self.reads, "unknownPixelRead")
                expected = self.reads.pop(key)
                need(body["status"] == STATUS["badBuffer"] or body["byteCount"] == expected, "pixelReplyLength")

    def drop(self, client):
        self.clients.remove(client)
        self.reads = {key: val for key, val in self.reads.items() if key[0] != client}


def buffer_span(args):
    pool, offset, width, height, stride, fmt = args
    if (fmt not in SPEC["pixelFormats"].values() or not 0 < pool <= L["poolBytes"]
            or not 1 <= width <= L["bufferDimension"] or not 1 <= height <= L["bufferDimension"]
            or not 4 * width <= stride <= L["bufferStrideBytes"] or offset % 4 or stride % 4):
        return None
    span = stride * height
    return span if 0 <= offset <= pool and span <= min(pool - offset, L["bufferBytes"]) else None


class Fragmented(io.BytesIO):
    def __init__(self, data, max_read):
        super().__init__(data)
        self.max_read = max_read

    def read(self, count):
        return super().read(min(count, self.max_read))


def exact(stream, size, allow_empty=False):
    data = bytearray()
    while len(data) < size:
        part = stream.read(size - len(data))
        if not part and allow_empty and not data:
            return b""
        need(part, "truncated")
        data += part
    return bytes(data)


def stream_frames(stream):
    while prefix := exact(stream, 4, allow_empty=True):
        yield prefix + exact(stream, read_length(prefix))


def verify_spec():
    need(SPEC["format"] == "chrix.wayland.wire/1" and SPEC["byteOrder"] == "little", "format")
    need(SPEC["frame"]["prefix"] == "u32" and SPEC["frame"]["prefixCounts"] == "headerAndPayload", "prefix")
    need(SPEC["frame"]["maxBytes"] + 4 == 256 * 1024, "vsockWindow")
    fields = SPEC["records"][SPEC["frame"]["header"]]
    size = sum(f["length"] if f["type"] == "bytes" else WIDTH[f["type"]] for f in fields)
    need(SPEC["frame"]["minBytes"] == size == 24, "headerWidth")
    need(size + 12 + L["pixelChunkBytes"] <= SPEC["frame"]["maxBytes"], "pixelFitsFrame")
    need(size + 8 + 12 + 8 + 16 + 12 + L["keymapBytes"] <= SPEC["frame"]["maxBytes"], "keymapFitsFrame")
    need(len(set(FEATURE.values())) == len(FEATURE) and all(n > 0 and not n & (n - 1) for n in FEATURE.values()), "features")
    need(len(set(STATUS.values())) == len(STATUS) and REPLY not in REQUESTS, "statusOrReply")
    for entries in SPEC["records"].values():
        seen = set()
        for field in entries:
            name, kind = field["name"], field["type"]
            need(name not in seen, "fieldName")
            if kind not in WIDTH:
                ref = field["length" if kind == "bytes" else "count"]
                need(isinstance(ref, int) or ref in seen, "fieldOrder")
                need(kind == "bytes" or kind in SPEC["records"], "fieldType")
            for limit in ("min", "max"):
                if limit in field:
                    need(constant(field[limit]) >= 0, "fieldLimit")
            seen.add(name)
    for _, entry in (*REQUESTS.values(), *EVENTS.values()):
        need(entry["record"] in SPEC["records"] and ("feature" not in entry or entry["feature"] in FEATURE), "recordOrFeature")


def expect_error(call, error):
    try:
        call()
    except ValueError as failure:
        need(str(failure) == error, f"expected {error}; got {failure}")
    else:
        raise ValueError(f"expected {error}; accepted")


def check_fields(actual, expected):
    if isinstance(expected, dict):
        for k, v in expected.items():
            check_fields(actual[k], v)
    elif isinstance(expected, list):
        need(len(actual) == len(expected), "fixtureArrayLength")
        for a, e in zip(actual, expected):
            check_fields(a, e)
    else:
        value = actual.hex() if isinstance(actual, bytes) else actual
        if isinstance(actual, int) and isinstance(expected, str) and expected.startswith("0x"):
            expected = int(expected, 16)
        need(value == expected, f"expected {expected!r}; got {value!r}")


def main():
    verify_spec()
    fixtures = load("vectors.json")
    wires, frames = {}, {}
    for name, vec in fixtures["frames"].items():
        wire = bytes.fromhex(vec["hex"])
        decoded = decode(wire, vec["direction"])
        check_fields(decoded, vec["expect"])
        need(encode(decoded) == wire, f"roundtrip: {name}")
        wires[name], frames[name] = wire, decoded
    for vec in fixtures["invalidFrames"]:
        wire = bytearray(wires[vec["from"]])
        if "truncate" in vec:
            del wire[-vec["truncate"]:]
        else:
            patch = bytes.fromhex(vec["hex"])
            start = vec["at"]
            need(0 <= start <= len(wire) - len(patch), "fixturePatchRange")
            wire[start:start + len(patch)] = patch
        expect_error(lambda: decode(wire, fixtures["frames"][vec["from"]]["direction"]), vec["error"])
    for vec in fixtures["streams"]:
        expected = [wires[k] for k in vec["frames"]]
        stream = Fragmented(b"".join(expected), vec["maxRead"])
        need(list(stream_frames(stream)) == expected, "fragmentedStream")
    for vec in fixtures["traces"]:
        state = Trace()
        for pair in vec["exchanges"]:
            state.exchange(*(frames[key] for key in pair))
        if "reject" in vec:
            expect_error(lambda: state.exchange(*(frames[key] for key in vec["reject"])), vec["error"])
        else:
            need(not state.clients and not state.reads, "unclosedTrace")
    for vec in fixtures["buffers"]:
        args = [int(v, 0) if isinstance(v, str) else v for v in vec["args"]]
        need(buffer_span(args) == vec["spanBytes"], f"buffer bounds: {vec['name']}")
    print("PASS wayland-v1: " + ", ".join(f"{len(fixtures[k])} {k}" for k in ("frames", "invalidFrames", "streams", "traces", "buffers")))


if __name__ == "__main__":
    main()
