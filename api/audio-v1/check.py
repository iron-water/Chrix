#!/usr/bin/env python3
"""Read-only audio-v1 wire fixture checker. No sockets, PulseAudio or WASAPI involved.

Validates api/audio-v1/wire.json against vectors.json:
  * spec self-consistency (sizes, limits, feature/status tables)
  * every `frames` vector decodes, matches its expectation and re-encodes byte-identically
  * every `invalidFrames` vector is rejected with the exact reason tag
  * `scripts` replay the exchange rules (sequence, epoch, feature choice, render window, revocation)
"""
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


class WireError(ValueError):
    pass


def need(condition, tag):
    if not condition:
        raise WireError(tag)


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
FORMAT = SPEC["formats"]
REPLY = SPEC["reply"]["kind"]
REQ = {name: entry["id"] for name, entry in SPEC["requests"].items()}
EVENT = {name: entry["id"] for name, entry in SPEC["events"].items()}
EVENT_BY_ID = {entry["id"]: name for name, entry in SPEC["events"].items()}
REQ_BY_ID = {entry["id"]: name for name, entry in SPEC["requests"].items()}
MAGIC = b"AUD1"
HEADER_BYTES = SPEC["frame"]["headerBytes"]
MIN_FRAME = SPEC["frame"]["minBytes"]
MAX_FRAME = SPEC["frame"]["maxBytes"]
REPLY_FIXED = SPEC["reply"]["fixedBytes"]
HELLO_REPLY = SPEC["reply"]["helloBytes"]
EVENT_HEADER = 8


def u16(data, at):
    return struct.unpack_from("<H", data, at)[0]


def u32(data, at):
    return struct.unpack_from("<I", data, at)[0]


def u64(data, at):
    return struct.unpack_from("<Q", data, at)[0]


class Reader:
    def __init__(self, data):
        self.data = data
        self.at = 0

    def take(self, size):
        need(0 <= size <= len(self.data) - self.at, "truncated")
        out = self.data[self.at:self.at + size]
        self.at += size
        return out

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def done(self):
        need(self.at == len(self.data), "trailingBytes")


def in_range(value, name):
    return L[name[0]] <= value <= L[name[1]]


def decode_header(frame):
    need(len(frame) >= HEADER_BYTES, "truncated")
    need(frame[:4] == MAGIC, "magic")
    major, kind, seq, reserved = struct.unpack_from("<HHII", frame, 4)
    epoch = u64(frame, 16)
    need(reserved == 0, "reserved")
    need(seq >= 1, "seq")
    need(major >= 1, "major")
    return {"major": major, "kind": kind, "seq": seq, "reserved": reserved, "epoch": epoch}


def decode_hello(reader):
    body = {"rate": reader.u32(), "channels": reader.u16(), "format": reader.u16(),
            "features": reader.u32(), "chunkFrames": reader.u32()}
    need(in_range(body["rate"], ("rateMin", "rateMax")), "fieldRange")
    need(1 <= body["channels"] <= L["channelsMax"], "fieldRange")
    need(body["format"] in FORMAT.values(), "fieldRange")
    need(1 <= body["features"] <= sum(FEATURE.values()), "fieldRange")
    need(in_range(body["chunkFrames"], ("chunkFramesMin", "chunkFramesMax")), "fieldRange")
    reader.done()
    return body


def decode_hello_reply(reader):
    body = {"rate": reader.u32(), "channels": reader.u16(), "format": reader.u16(),
            "chunkFrames": reader.u32(), "renderFrames": reader.u32(), "captureFrames": reader.u32()}
    need(in_range(body["rate"], ("rateMin", "rateMax")), "fieldRange")
    need(1 <= body["channels"] <= L["channelsMax"], "fieldRange")
    need(body["format"] in FORMAT.values(), "fieldRange")
    need(in_range(body["chunkFrames"], ("chunkFramesMin", "chunkFramesMax")), "fieldRange")
    need(in_range(body["renderFrames"], ("renderFramesMin", "renderFramesMax")), "fieldRange")
    need(0 <= body["captureFrames"] <= L["captureFramesMax"], "fieldRange")
    return body


def decode_event(kind, payload):
    reader = Reader(payload)
    if kind == EVENT["captureData"]:
        need(len(payload) % 2 == 0, "sampleAlign")
        need(1 <= len(payload) <= L["captureBytesMax"], "fieldRange")
        return {"name": "captureData", "body": {"pcm": payload.hex()}}
    if kind == EVENT["stopped"]:
        status = reader.u16()
        reserved = reader.u16()
        need(reserved == 0, "reserved")
        reader.done()
        need(status in STATUS.values(), "statusRange")
        return {"name": "stopped", "body": {"status": status}}
    raise WireError("eventKind")


def decode_reply(frame, reader, header, hello):
    need(header["kind"] == REPLY, "replyKind")
    need(len(reader.data) >= REPLY_FIXED, "truncated")
    status = reader.u16()
    count = reader.u16()
    value = reader.u32()
    need(status in STATUS.values(), "statusRange")
    need(count <= L["eventsPerReply"], "fieldRange")
    if status != STATUS["ok"]:
        need(count == 0, "errorPayload")
        need(value == 0 or status == STATUS["limit"], "errorPayload")
    events = []
    if hello:
        if status != STATUS["ok"]:
            need(header["epoch"] == 0, "failedHelloEpoch")
            reader.done()
            return {"status": status, "eventCount": count, "value": value}, events
        need(count == 0, "helloEvents")
        need(len(reader.data) - reader.at == HELLO_REPLY - REPLY_FIXED, "helloLength")
        body = {"status": status, "eventCount": count, "value": value}
        body.update(decode_hello_reply(reader))
        reader.done()
        return body, events
    need(header["epoch"] != 0, "epoch")
    for _ in range(count):
        need(len(reader.data) - reader.at >= EVENT_HEADER, "truncated")
        kind = reader.u16()
        reserved = reader.u16()
        size = reader.u32()
        need(reserved == 0, "reserved")
        need(kind in EVENT_BY_ID, "eventKind")
        event = decode_event(kind, reader.take(size))
        events.append({"head": {"kind": kind, "reserved": reserved, "bytes": size}, **event})
    reader.done()
    return {"status": status, "eventCount": count, "value": value}, events


def decode(data, direction, hello=False):
    need(direction in ("guestToHost", "hostToGuest"), "direction")
    need(len(data) >= 4, "truncated")
    size = u32(data, 0)
    need(MIN_FRAME <= size <= MAX_FRAME, "frameLength")
    need(len(data) - 4 == size, "truncated" if len(data) - 4 < size else "trailingBytes")
    frame = data[4:]
    header = decode_header(frame)
    reader = Reader(frame[HEADER_BYTES:])
    if direction == "hostToGuest":
        body, events = decode_reply(frame, reader, header, hello)
        return {"name": "reply", "header": header, "body": body, "events": events}
    need(header["kind"] in REQ_BY_ID, "requestKind")
    name = REQ_BY_ID[header["kind"]]
    need(name == "hello" or header["major"] == SPEC["major"], "requestMajor")
    if name == "hello":
        body = decode_hello(reader)
    elif name == "play":
        pcm = reader.data[reader.at:]
        need(len(pcm) > 0, "playEmpty")
        need(len(pcm) <= L["playBytesMax"], "playLength")
        need(len(pcm) % 2 == 0, "sampleAlign")
        body = {"pcm": reader.take(len(pcm)).hex(), "frames": len(pcm) // 4}
    else:
        body = {}
        reader.done()
    return {"name": name, "header": header, "body": body, "events": []}


def encode(decoded):
    header = decoded["header"]
    frame = MAGIC + struct.pack("<HHIIQ", header["major"], header["kind"], header["seq"],
                                header["reserved"], header["epoch"])
    body = decoded["body"]
    if decoded["name"] == "reply":
        frame += struct.pack("<HHI", body["status"], body["eventCount"], body["value"])
        if "rate" in body:
            frame += struct.pack("<IHHIII", body["rate"], body["channels"], body["format"],
                                 body["chunkFrames"], body["renderFrames"], body["captureFrames"])
        for event in decoded["events"]:
            payload = bytes.fromhex(event["body"]["pcm"]) if event["name"] == "captureData" else \
                struct.pack("<HH", event["body"]["status"], 0)
            frame += struct.pack("<HHI", event["head"]["kind"], event["head"]["reserved"], len(payload)) + payload
    elif decoded["name"] == "hello":
        frame += struct.pack("<IHHII", body["rate"], body["channels"], body["format"],
                             body["features"], body["chunkFrames"])
    elif decoded["name"] == "play":
        frame += bytes.fromhex(body["pcm"])
    return struct.pack("<I", len(frame)) + frame


def subset(expected, actual, path=""):
    if isinstance(expected, dict):
        need(isinstance(actual, dict), "shape:" + path)
        for key, value in expected.items():
            need(key in actual, "missing:" + path + "/" + key)
            subset(value, actual[key], path + "/" + key)
    elif isinstance(expected, list):
        need(isinstance(actual, list) and len(expected) == len(actual), "length:" + path)
        for index, (want, got) in enumerate(zip(expected, actual)):
            subset(want, got, path + "/" + str(index))
    else:
        need(expected == actual, f"mismatch:{path}:{expected!r}!={actual!r}")


def verify_spec():
    need(SPEC["format"] == "chrix.audio.wire/1" and SPEC["byteOrder"] == "little", "format")
    need(HEADER_BYTES == 24 and MIN_FRAME == HEADER_BYTES, "headerWidth")
    need(MAX_FRAME + 4 == 256 * 1024, "vsockWindow")
    need(REPLY_FIXED == 8 and HELLO_REPLY == REPLY_FIXED + 20, "replyWidth")
    need(SPEC["frame"]["header"][0]["const"] == 0x31445541, "magicConst")
    need(bytes.fromhex(SPEC["frame"]["header"][0]["constHex"]) == MAGIC, "magicHex")
    need(L["playBytesMax"] == L["playFramesMax"] * 4, "playFrames")
    need(L["captureBytesMax"] == L["captureFramesMax"] * 4, "captureFrames")
    need(L["chunkFramesMin"] < L["chunkFramesMax"] <= L["playFramesMax"], "chunkFrames")
    need(L["renderFramesMin"] <= L["renderFramesMax"], "renderFrames")
    need(L["eventsPerReply"] >= 1 and len(set(FEATURE.values())) == len(FEATURE), "features")
    need(all(bit > 0 and not bit & (bit - 1) for bit in FEATURE.values()), "featureBits")
    need(len(set(STATUS.values())) == len(STATUS), "statusUnique")
    need(REPLY not in REQ.values() and 0 not in REQ.values(), "requestIds")
    need(HEADER_BYTES + REPLY_FIXED + EVENT_HEADER + L["captureBytesMax"] <= MAX_FRAME, "oneCaptureFitsReply")
    need(HEADER_BYTES + L["playBytesMax"] <= MAX_FRAME, "playFitsFrame")
    need(HEADER_BYTES + HELLO_REPLY <= MAX_FRAME, "helloFitsFrame")


class Session:
    """Client-side replay of the exchange rules (mirrors AudioEndpoint + guest relay)."""

    def __init__(self, initial_epoch):
        self.seq = 0
        self.epoch = 0
        self.features = 0
        self.free = None
        self.state = "new"
        self.initial_epoch = initial_epoch

    def step(self, request, reply):
        name = request["name"]
        q, a, rb = request["header"], reply["header"], reply["body"]
        self.seq += 1
        need(q["seq"] == self.seq and a["seq"] == self.seq, "sequence")
        need(q["kind"] == REQ[name], "requestKind")
        if name == "hello":
            need(self.state == "new" and q["epoch"] == 0, "helloOrder")
            if rb["status"] == STATUS["ok"]:
                need(a["epoch"] == int(self.initial_epoch, 16) != 0, "epochAssigned")
                need(rb["value"] != 0 and rb["value"] & ~request["body"]["features"] == 0, "featureChoice")
                need(rb["rate"] == request["body"]["rate"] and rb["channels"] == request["body"]["channels"], "formatEcho")
                self.epoch, self.features = a["epoch"], rb["value"]
                self.free = rb["renderFrames"] if rb["value"] & FEATURE["playback"] else None
                self.state = "open"
            else:
                need(a["epoch"] == 0, "failedHelloEpoch")
                self.state = "failed"
            return
        need(self.state == "open", "stateOrder")
        need(q["epoch"] == self.epoch and a["epoch"] == self.epoch, "staleEpoch")
        need(rb["status"] != STATUS["versionMismatch"], "statusForSession")
        if name == "play":
            frames = request["body"]["frames"]
            need(self.features & FEATURE["playback"], "unnegotiatedFeature")
            if rb["status"] == STATUS["ok"]:
                need(frames <= self.free, "windowOverrun")
                self.free = rb["value"]
                need(self.free == self.free, "freeFrames")
            else:
                need(rb["status"] == STATUS["limit"], "playStatus")
                need(rb["value"] == self.free, "limitKeepsWindow")
            return
        if name == "poll":
            need(rb["status"] == STATUS["ok"], "pollStatus")
            for event in reply["events"]:
                if event["name"] == "captureData":
                    need(self.features & FEATURE["capture"], "unnegotiatedFeature")
                if event["name"] == "stopped":
                    need(event["body"]["status"] in (STATUS["revoked"], STATUS["unavailable"], STATUS["stopped"]), "stopReason")
                    self.state = "closed"
            return
        if name == "bye":
            need(rb["status"] == STATUS["ok"], "byeStatus")
            self.state = "closed"
            return
        raise WireError("unknownRequest")


def main():
    verify_spec()
    vectors = load("vectors.json")
    need(vectors["format"] == SPEC["format"], "vectorFormat")
    frames, invalid = vectors["frames"], vectors["invalidFrames"]
    decoded = {}
    for name, vector in frames.items():
        direction = vector["direction"]
        data = bytes.fromhex(vector["hex"].replace(" ", ""))
        want = vector["expect"]
        got = decode(data, direction, hello=bool(vector.get("hello")))
        check = {key: value for key, value in want.items() if key != "hello"}
        subset(check, got, name)
        need(encode(got) == data, "roundTrip:" + name)
        decoded[name] = got
    for name, vector in invalid.items():
        data = bytes.fromhex(vector["hex"].replace(" ", ""))
        hello = bool(vector.get("hello"))
        try:
            decode(data, vector["direction"], hello=hello)
        except WireError as error:
            need(str(error) == vector["error"], f"invalidTag:{name}:{error}!={vector['error']}")
        else:
            raise WireError("acceptedInvalid:" + name)
    # helloReplyEvents carries the hello flag so the codec rejects events on a hello reply.
    for script_name, script in vectors["scripts"].items():
        session = Session(script["initialEpoch"])
        for index, step in enumerate(script["session"]):
            request = decoded[step["request"]]
            reply = decoded[step["reply"]]
            session.step(request, reply)
            expect = step.get("expect", {})
            if "status" in expect:
                need(STATUS[expect["status"]] == reply["body"]["status"], f"scriptStatus:{script_name}:{index}")
            if "freeFrames" in expect:
                need(reply["body"]["value"] == expect["freeFrames"], f"scriptFree:{script_name}:{index}")
            if "events" in expect:
                need(len(reply["events"]) == expect["events"], f"scriptEvents:{script_name}:{index}")
            if "captureBytes" in expect:
                need(sum(len(bytes.fromhex(e["body"]["pcm"])) for e in reply["events"] if e["name"] == "captureData") == expect["captureBytes"],
                     f"scriptCapture:{script_name}:{index}")
            if "state" in expect:
                need(session.state == expect["state"], f"scriptState:{script_name}:{index}")
            if "features" in expect:
                need(session.features == expect["features"], f"scriptFeatures:{script_name}:{index}")
        need(session.state in ("closed", "failed"), "scriptEnd:" + script_name)
    print(f"audio-v1 OK: {len(frames)} frames, {len(invalid)} invalid, {len(vectors['scripts'])} scripts")


if __name__ == "__main__":
    main()
