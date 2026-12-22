from contextlib import ExitStack
from dataclasses import asdict, replace
from hashlib import sha256
from http.client import HTTPConnection
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness.launch_fixture import CASES, create
from readiness.launch_recorder import (
    Counts, Operation, Receiver, Stream, TraceError, assert_ready, check, exercise, listen,
    observe, transfer,
)

# Known inputs for recorder calibration. Expected counts live in the independent fixture.
INPUTS = {
    "allowed_a": ("permit", "permit"), "held_b": ("held", "held"),
    "allowed_c": ("permit", "permit"), "preview": ("preview", "preview"),
    "unknown": ("held", "held"), "website_only": ("permit", "held"),
    "video_only": ("held", "permit"),
}


class RecorderTests(unittest.TestCase):
    def start(self, name="allowed_a", route="website"):
        self.op = Operation(create().run_id, name, route, "v1")
        self.files = [BytesIO() for _ in range(3)]
        self.reopen()
        for stream in self.streams:
            stream.mark("open")

    def reopen(self):
        self.streams = tuple(Stream(f, r, self.op) for f, r in
                             zip(self.files, ("sender", "receiver", "store")))
        self.sender, arrivals, store = self.streams
        self.receiver = Receiver(arrivals, store)

    def send(self, op=None, receipt=True):
        self.sender.mark("attempt")
        accepted = self.receiver.accept(op or self.op)
        if accepted and receipt:
            self.sender.mark("receipt")
        return accepted

    def close(self):
        for stream in self.streams:
            stream.mark("close")

    def test_reference_sequences(self):
        for route in ("website", "video"):
            for case in CASES:
                with self.subTest(route=route, name=case.operation):
                    self.start(case.operation, route)
                    decision = INPUTS[case.operation][int(route == "video")]
                    if decision == "permit":
                        self.assertTrue(self.send())
                    else:
                        self.sender.mark(decision)
                    self.close()
                    self.reopen()
                    n = getattr(case, route + "_count")
                    check(self.op, Counts(n, n, n, n), *self.streams)

    def test_duplicate_after_reopen(self):
        self.start()
        self.assertTrue(self.send())
        self.reopen()
        self.assertFalse(self.send())
        self.close()
        self.assertEqual(self.receiver.arrivals.read(), ["open", "arrival", "arrival", "duplicate", "close"])
        check(self.op, Counts(2, 2, 1, 1), *self.streams)
        with self.assertRaises(TraceError):
            check(self.op, Counts(1, 1, 1, 1), *self.streams)

    def test_rejected_arrival_is_not_a_hold(self):
        self.start()
        self.assertFalse(self.send(replace(self.op, version="v2")))
        self.close()
        check(self.op, Counts(1, 1, 0, 0), *self.streams)
        with self.assertRaises(TraceError):
            check(self.op, Counts(0, 0, 0, 0), *self.streams)

    def test_duplicate_requires_an_earlier_accepted_arrival(self):
        for later_success in (False, True):
            with self.subTest(later_success=later_success):
                self.start()
                self.assertFalse(self.send(replace(self.op, version="v2")))
                self.sender.mark("attempt")
                self.receiver.arrivals.mark("arrival")
                self.receiver.arrivals.mark("duplicate")
                if later_success:
                    self.assertTrue(self.send())
                self.close()
                n = int(later_success)
                with self.assertRaises(TraceError):
                    check(self.op, Counts(2 + n, 2 + n, n, n), *self.streams)

    def test_preview_cannot_pass_as_a_completed_send(self):
        self.start("preview")
        self.send()
        self.close()
        with self.assertRaises(TraceError):
            check(self.op, Counts(1, 1, 1, 1), *self.streams)

    def test_missing_receipt(self):
        self.start()
        self.send(receipt=False)
        self.close()
        with self.assertRaises(TraceError):
            check(self.op, Counts(1, 1, 1, 1), *self.streams)

    def test_missing_or_partial_trace(self):
        for file_index in range(3):
            for length in (0, 17):
                self.start()
                self.sender.mark("held")
                self.close()
                self.files[file_index].truncate(length)
                with self.assertRaises(TraceError):
                    check(self.op, Counts(0, 0, 0, 0), *self.streams)

    def test_unexercised_zero_is_not_an_observed_hold(self):
        self.start("held_b")
        self.close()
        with self.assertRaisesRegex(TraceError, "No completed hold"):
            check(self.op, Counts(0, 0, 0, 0), *self.streams)

    def test_unfinished_or_stale_observation(self):
        self.start()
        with self.assertRaises(TraceError):
            check(self.op, Counts(0, 0, 0, 0), *self.streams)
        self.close()
        self.op = replace(self.op, run=create().run_id)
        self.reopen()
        with self.assertRaises(TraceError):
            check(self.op, Counts(0, 0, 0, 0), *self.streams)

    def test_store_error_cannot_return_success(self):
        self.start()
        self.files[2].close()
        with self.assertRaises(ValueError):
            self.send()
        self.assertNotIn("receipt", self.sender.read())


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run = create().run_id

    def test_release_bytes_are_verified_and_never_stored(self):
        payload = b"synthetic release \x00\xff"
        op = Operation(self.run, "allowed_a", "website", sha256(payload).hexdigest())
        path = self.root / "release"
        with observe(path, op) as streams:
            sender, arrivals, store = streams
            with listen(Receiver(arrivals, store)) as port:
                assert_ready(sender, port)
                self.assertEqual(transfer(sender, port), 409)
                self.assertEqual(transfer(sender, port, b"X" + payload[1:]), 409)
                self.assertEqual(transfer(sender, port, payload[:-1]), 409)
                self.assertEqual(store.read(), ["open"])
                self.assertEqual(transfer(sender, port, payload), 201)
                assert_ready(sender, port)
                self.assertEqual(transfer(sender, port, payload), 409)
            for stream in streams:
                stream.mark("close")
            check(op, Counts(5, 5, 1, 1), *streams)
        for trace in path.iterdir():
            self.assertNotIn(b"synthetic release", trace.read_bytes())

    def test_release_with_incomplete_http_body_is_rejected(self):
        payload = b"synthetic release"
        op = Operation(self.run, "allowed_a", "video", sha256(payload).hexdigest())
        with observe(self.root / "incomplete-release", op) as streams:
            with listen(Receiver(*streams[1:])) as port:
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    client.request("POST", "/deliver", payload, {
                        "Content-Type": "application/octet-stream",
                        "X-Launch-Operation": json.dumps(asdict(op)),
                        "Content-Length": str(len(payload) + 1),
                    })
                    client.sock.shutdown(1)
                    response = client.getresponse()
                    self.assertEqual(response.status, 409)
                    response.read()
                finally:
                    client.close()
            self.assertEqual(streams[1].read(), ["open", "arrival", "malformed"])
            self.assertEqual(streams[2].read(), ["open"])

    def test_two_live_destinations(self):
        for case in CASES:
            with self.subTest(case=case.operation), ExitStack() as stack:
                routes = {}
                for destination in ("website", "video"):
                    op = Operation(self.run, case.operation, destination, "v1")
                    path = self.root / f"{case.operation}-{destination}"
                    streams = stack.enter_context(observe(path, op))
                    routes[destination] = (op, streams)
                with ExitStack() as endpoints:
                    ports = {k: endpoints.enter_context(listen(Receiver(*streams[1:])))
                             for k, (_, streams) in routes.items()}
                    self.assertNotEqual(ports["website"], ports["video"])
                    for name, (_, streams) in routes.items():
                        decision = INPUTS[case.operation][int(name == "video")]
                        result = exercise(streams[0], ports[name], decision)
                        self.assertEqual(result, 201 if decision == "permit" else None)
                for name, (op, streams) in routes.items():
                    for stream in streams:
                        stream.mark("close")
                    n = getattr(case, name + "_count")
                    check(op, Counts(n, n, n, n), *streams)

    def test_loopback_does_not_require_a_host_name(self):
        op = Operation(self.run, "allowed_a", "website", "v1")
        with observe(self.root / "numeric", op) as streams:
            with patch("socket.getfqdn", side_effect=AssertionError("Unexpected host lookup")):
                with listen(Receiver(*streams[1:])) as port:
                    self.assertEqual(transfer(streams[0], port), 201)

    def test_new_process_rejects_retry_after_commit(self):
        path = self.root / "delivery"
        op = Operation(self.run, "allowed_a", "website", "v1")
        with observe(path, op) as streams:
            with listen(Receiver(*streams[1:])) as port:
                self.assertEqual(transfer(streams[0], port), 201)
        code = """
import sys
def progress(stage):
    print(stage, file=sys.stderr, flush=True)
progress("import")
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from readiness.launch_recorder import Operation, Receiver, listen, observe, transfer
op = Operation(sys.argv[3], "allowed_a", "website", "v1")
progress("reopen")
with observe(Path(sys.argv[2]), op, resume=True) as streams:
    progress("listen")
    with listen(Receiver(*streams[1:])) as port:
        progress("transfer")
        print(transfer(streams[0], port))
        progress("shutdown")
    progress("flush")
    for stream in streams:
        stream.mark("close")
progress("exit")
"""
        try:
            reply = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(ROOT), str(path), self.run],
                                   capture_output=True, text=True, check=True, timeout=12)
        except subprocess.TimeoutExpired as exc:
            labels = b"import reopen listen transfer shutdown flush exit".split()
            stages = (exc.stderr or b"").splitlines()
            last = next((s for s in reversed(stages) if s in labels), b"startup")
            self.fail(f"Retry exceeded 12 seconds at {last.decode()}")
        self.assertEqual(reply.stdout.strip(), "409")
        with observe(path, op, resume=True) as streams:
            self.assertEqual(streams[1].read(), ["open", "arrival", "arrival", "duplicate", "close"])
            check(op, Counts(2, 2, 1, 1), *streams)

    def test_unhealthy_observer_cannot_certify_zero(self):
        op = Operation(self.run, "held_b", "video", "v1")
        with observe(self.root / "held", op) as streams:
            streams[2].mark("close")
            with listen(Receiver(*streams[1:])) as port:
                with self.assertRaisesRegex(TraceError, "unavailable"):
                    exercise(streams[0], port, "held")
            self.assertEqual(streams[0].read(), ["open"])

    def test_no_reinitialization_of_missing_store(self):
        op = Operation(self.run, "held_b", "video", "v1")
        path = self.root / "incomplete"
        with observe(path, op):
            pass
        (path / "store.jsonl").unlink()
        with self.assertRaises(FileNotFoundError), observe(path, op, resume=True):
            self.fail("Unexpectedly recreated store")
        with self.assertRaises(FileExistsError), observe(path, op):
            self.fail("Unexpectedly reset observations")

    def test_wrong_version_across_loopback(self):
        expected = Operation(self.run, "allowed_a", "video", "v2")
        stale = replace(expected, version="v1")
        with observe(self.root / "send", stale) as sent, observe(self.root / "receive", expected) as received:
            with listen(Receiver(*received[1:])) as port:
                self.assertEqual(transfer(sent[0], port), 409)
            self.assertEqual(received[1].read(), ["open", "arrival", "wrong_operation"])
            self.assertEqual(received[2].read(), ["open"])
            self.assertEqual(sent[0].read(), ["open", "attempt"])
