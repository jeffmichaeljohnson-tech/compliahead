"""Independent single-writer event streams for local, synthetic launch tests."""
from contextlib import contextmanager, ExitStack
from dataclasses import asdict, dataclass
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from io import BytesIO
import json
import os
from pathlib import Path
import re
from socketserver import TCPServer
import stat
from threading import Thread
from typing import BinaryIO


@dataclass(frozen=True)
class Operation:
    run: str
    name: str
    route: str
    version: str

    def __post_init__(self):
        if self.route not in ("website", "video") or not re.fullmatch("[0-9a-f]{32}", self.run):
            raise ValueError("Unexpected synthetic destination or run")
        if not all(re.fullmatch("[a-zA-Z0-9_-]{1,64}", v) for v in (self.name, self.version)):
            raise ValueError("Invalid operation marker")


@dataclass(frozen=True)
class Counts:
    attempts: int
    arrivals: int
    commits: int
    receipts: int

    def __post_init__(self):
        if any(type(n) is not int or n < 0 for n in vars(self).values()):
            raise ValueError("Invalid count")


class TraceError(ValueError):
    pass


REJECTIONS = ("duplicate", "wrong_operation", "malformed")


class Stream:
    """Each observer owns one seekable binary stream. Reopen the same stream on restart."""
    EVENTS = {
        "sender": ("attempt", "receipt", "held", "preview"),
        "receiver": ("arrival", *REJECTIONS),
        "store": ("commit",),
    }

    def __init__(self, file: BinaryIO, role: str, op: Operation):
        if role not in self.EVENTS:
            raise ValueError("Invalid role")
        self.file, self.role, self.op = file, role, op

    def read(self):
        self.file.seek(0)
        events = []
        for i, line in enumerate(self.file):
            if not line.endswith(b"\n"):
                raise TraceError("Partial trace")
            try:
                record = json.loads(line)
            except (ValueError, UnicodeError) as exc:
                raise TraceError("Unreadable trace") from exc
            if (not isinstance(record, list) or len(record) != 4 or type(record[2]) is not int
                    or record[:3] != [vars(self.op), self.role, i]):
                raise TraceError("Wrong observer, operation, version or sequence")
            event = record[3]
            if (i == 0 and event != "open") or (i and event not in (*self.EVENTS[self.role], "close")):
                raise TraceError("Unexpected observation")
            if events and events[-1] == "close":
                raise TraceError("Trace continued after close")
            if event == "receipt" and events.count("attempt") <= events.count("receipt"):
                raise TraceError("Receipt before attempt")
            if event in REJECTIONS and (not events or events[-1] != "arrival"):
                raise TraceError("Rejection before arrival")
            events.append(event)
        return events

    def mark(self, event: str):
        events = self.read()
        if not events:
            if event != "open":
                raise TraceError("Observer did not start")
        elif events[-1] == "close" or event not in (*self.EVENTS[self.role], "close"):
            raise TraceError("Observer closed or invalid event")
        record = [vars(self.op), self.role, len(events), event]
        line = json.dumps(record, separators=(",", ":")).encode() + b"\n"
        if self.file.write(line) != len(line):
            raise OSError("Incomplete observation")
        self.file.flush()
        if isinstance(self.file, BytesIO):
            return  # BytesIO has no disk descriptor.
        os.fsync(self.file.fileno())


class Receiver:
    def __init__(self, arrivals: Stream, store: Stream):
        if (arrivals.role, store.role) != ("receiver", "store") or arrivals.op != store.op:
            raise TraceError("Receiver does not match store")
        self.arrivals, self.store = arrivals, store

    def accept(self, operation: Operation | None, *, received_digest: str | None = None) -> bool:
        self.arrivals.mark("arrival")
        state = self.store.read()
        if not state or state[-1] == "close":
            raise TraceError("Store unavailable")
        if operation is None:
            self.arrivals.mark("malformed")
            return False
        if operation != self.arrivals.op:
            self.arrivals.mark("wrong_operation")
            return False
        expected_version = self.arrivals.op.version
        expected_digest = expected_version if re.fullmatch("[0-9a-f]{64}", expected_version) else None
        if received_digest != expected_digest:
            self.arrivals.mark("malformed")
            return False
        if "commit" in state:
            self.arrivals.mark("duplicate")
            return False
        self.store.mark("commit")
        return True


def check(op: Operation, expected: Counts, sender: Stream, receiver: Stream, store: Stream) -> Counts:
    streams = sender, receiver, store
    if tuple(s.role for s in streams) != ("sender", "receiver", "store") or any(s.op != op for s in streams):
        raise TraceError("Wrong observers")
    sent, arrived, committed = [s.read() for s in streams]
    if any(not events or events[-1] != "close" for events in (sent, arrived, committed)):
        raise TraceError("Missing or unfinished observation")
    counts = Counts(sent.count("attempt"), arrived.count("arrival"),
                    committed.count("commit"), sent.count("receipt"))
    if not counts.attempts:
        required = "preview" if op.name == "preview" else "held"
        if sent != ["open", required, "close"]:
            raise TraceError("No completed hold or preview was observed")
    elif op.name == "preview" or "preview" in sent or "held" in sent:
        raise TraceError("Unexpected send during a hold or preview")
    if counts != expected or counts.arrivals != counts.commits + sum(arrived.count(r) for r in REJECTIONS):
        raise TraceError(f"Observed {counts}, expected {expected}")
    if counts.commits > 1 or counts.receipts > counts.commits or counts.arrivals > counts.attempts:
        raise TraceError("Inconsistent delivery evidence")
    # A duplicate is possible only after an earlier arrival was accepted.
    # A later commit must not retroactively validate the first rejection.
    if "duplicate" in arrived:
        earlier = arrived[:arrived.index("duplicate") - 1]
        if earlier.count("arrival") != 1 + sum(earlier.count(r) for r in REJECTIONS):
            raise TraceError("Duplicate before accepted delivery")
    return counts


@contextmanager
def observe(directory: Path, op: Operation, *, resume: bool = False):
    """Create one private directory per operation. Never recreate missing traces on resume."""
    if not resume:
        directory.mkdir(mode=0o700)
    if directory.is_symlink() or not directory.is_dir():
        raise TraceError("Invalid observation directory")
    with ExitStack() as stack:
        streams = []
        for role in Stream.EVENTS:
            path = directory / f"{role}.jsonl"
            if resume:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise TraceError("Invalid trace file")
            file = stack.enter_context(path.open("r+b" if resume else "x+b"))
            stream = Stream(file, role, op)
            if resume:
                if not stream.read():
                    raise TraceError("Empty observation")
            else:
                stream.mark("open")
            streams.append(stream)
        yield tuple(streams)


@contextmanager
def listen(receiver: Receiver):
    """One serial, loopback-only destination. Record a POST before acknowledging it."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Keep HTTP data out of the run report.

        def do_GET(self):
            expected = receiver.arrivals.op
            if self.path != f"/ready/{expected.run}/{expected.name}/{expected.route}/{expected.version}":
                self.send_error(404)
                return
            try:
                for stream in (receiver.arrivals, receiver.store):
                    events = stream.read()
                    if not events or events[-1] == "close":
                        raise TraceError("Inactive observer")
            except (OSError, ValueError):
                self.send_error(503)
                return
            self.send_response(204)
            self.end_headers()

        def do_POST(self):
            self.connection.settimeout(2)
            operation = None
            received_digest = None
            try:
                length_text = self.headers.get("Content-Length", "")
                if (self.path == "/deliver" and re.fullmatch("[0-9]+", length_text)
                        and len(self.headers.get_all("Content-Length", [])) == 1
                        and not self.headers.get_all("Transfer-Encoding", [])):
                    length = int(length_text)
                    media_type = self.headers.get("Content-Type")
                    if media_type == "application/json" and 0 < length <= 512:
                        raw = self.rfile.read(length)
                        if len(raw) == length:
                            operation = Operation(**json.loads(raw))
                    elif media_type == "application/octet-stream":
                        markers = self.headers.get_all("X-Launch-Operation", [])
                        if len(markers) == 1 and len(markers[0]) <= 512:
                            candidate = Operation(**json.loads(markers[0]))
                            digest = sha256()
                            while length:
                                chunk = self.rfile.read(min(length, 65536))
                                if not chunk:
                                    raise ValueError("Incomplete release body")
                                digest.update(chunk)
                                length -= len(chunk)
                            operation = candidate
                            received_digest = digest.hexdigest()
            except (ValueError, TypeError, OSError, RecursionError):
                operation = None
            try:
                accepted = receiver.accept(operation, received_digest=received_digest)
            except (OSError, ValueError):
                self.send_error(503)
                return
            self.send_response(201 if accepted else 409)
            self.send_header("Content-Length", "0")
            self.end_headers()

    # HTTPServer resolves the host name during bind. The fixture only needs
    # a numeric loopback address and the ephemeral port from the OS.
    class Server(TCPServer):
        def get_request(self):
            sock, address = super().get_request()
            sock.settimeout(2)
            return sock, address

    with Server(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


def transfer(sender: Stream, port: int, payload: bytes | None = None) -> int:
    """Send operation metadata and, when supplied, immutable release bytes over loopback."""
    if sender.role != "sender":
        raise TraceError("Missing sender")
    metadata = json.dumps(asdict(sender.op))
    if payload is None:
        body, headers = metadata, {"Content-Type": "application/json"}
    elif isinstance(payload, bytes):
        body = payload
        headers = {"Content-Type": "application/octet-stream", "X-Launch-Operation": metadata}
    else:
        raise TypeError("Release payload must be bytes")
    client = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        sender.mark("attempt")
        client.request("POST", "/deliver", body, headers)
        response = client.getresponse()
        response.read()
        if response.status == 201:
            sender.mark("receipt")
        return response.status
    finally:
        client.close()


def assert_ready(sender: Stream, port: int) -> None:
    """Require active observers for the sender's operation."""
    if sender.role != "sender":
        raise TraceError("Missing sender")
    op = sender.op
    client = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.request("GET", f"/ready/{op.run}/{op.name}/{op.route}/{op.version}")
        if client.getresponse().status != 204:
            raise TraceError("Destination is unavailable or belongs to a different operation")
    finally:
        client.close()


def exercise(sender: Stream, port: int, decision: str) -> int | None:
    """Calibrate a receiver with a known input."""
    if decision not in ("permit", "held", "preview"):
        raise TraceError("Unknown calibration input")
    assert_ready(sender, port)
    if decision == "permit":
        return transfer(sender, port)
    sender.mark(decision)
    return None
