#!/usr/bin/env python3

from __future__ import annotations

import importlib.util
import pathlib
import socket
import struct
import tempfile
import unittest
from unittest import mock


REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
SERVER_PATH = REPOSITORY.parent / "ota-server" / "server.py"


def load_server():
    if not SERVER_PATH.is_file():
        return None
    spec = importlib.util.spec_from_file_location("ota_server", SERVER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ota_server = load_server()


class FakeSocket:
    """Stands in for a socket: records what was sent and hands out canned reads."""

    def __init__(self, reads=()):
        self.reads = list(reads)
        self.sent = b""
        self.closed = False

    def settimeout(self, value):
        pass

    def recv(self, size, flags=0):
        if self.reads:
            return self.reads.pop(0)
        return b""

    def sendall(self, data):
        self.sent += data

    def close(self):
        self.closed = True

    def shutdown(self, how):
        pass


def client_hello(sni, alpn=()):
    """A minimal TLS ClientHello carrying an SNI and optional ALPN names."""

    def extension(kind, body):
        return struct.pack(">HH", kind, len(body)) + body

    name = sni.encode("ascii")
    sni_body = struct.pack(">H", len(name) + 3) + b"\x00" + struct.pack(">H", len(name)) + name
    alpn_body = b""
    if alpn:
        names = b"".join(bytes([len(item)]) + item.encode("ascii") for item in alpn)
        alpn_body = struct.pack(">H", len(names)) + names
    extensions = extension(0, sni_body)
    if alpn_body:
        extensions += extension(16, alpn_body)
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack(">H", 2)
        + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    message = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message


@unittest.skipIf(ota_server is None, "the OTA server is not part of this checkout")
class OtaServerTest(unittest.TestCase):
    def setUp(self):
        self.logged: list[str] = []
        patcher = mock.patch.object(ota_server, "log", self.logged.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def serve(self, payload, headers, method="GET"):
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "firmware.zip"
            path.write_bytes(payload)
            tls = FakeSocket()
            with mock.patch.object(ota_server, "FIRMWARE", str(path)):
                ota_server.serve_zip(tls, method, headers)
        return tls.sent

    @staticmethod
    def split(sent):
        head, _, body = sent.partition(b"\r\n\r\n")
        return head.decode("latin-1").split("\r\n"), body

    def test_a_single_range_answers_with_that_range(self) -> None:
        payload = bytes(range(256))
        head, body = self.split(self.serve(payload, {"range": "bytes=10-19"}))
        self.assertEqual(head[0], "HTTP/1.1 206 Partial Content")
        self.assertIn("Content-Range: bytes 10-19/256", head)
        self.assertEqual(body, payload[10:20])

    def test_several_ranges_answer_with_the_whole_file(self) -> None:
        payload = bytes(range(256))
        head, body = self.split(self.serve(payload, {"range": "bytes=0-99,200-299"}))
        self.assertEqual(head[0], "HTTP/1.1 200 OK")
        self.assertFalse(
            [line for line in head if line.lower().startswith("content-range")],
            head,
        )
        self.assertEqual(body, payload)

    def test_a_suffix_range_answers_with_the_end_of_the_file(self) -> None:
        payload = bytes(range(256))
        head, body = self.split(self.serve(payload, {"range": "bytes=-10"}))
        self.assertEqual(head[0], "HTTP/1.1 206 Partial Content")
        self.assertIn("Content-Range: bytes 246-255/256", head)
        self.assertEqual(body, payload[-10:])

    def test_a_range_past_the_end_is_rejected(self) -> None:
        head, _ = self.split(self.serve(bytes(range(64)), {"range": "bytes=999-1000"}))
        self.assertEqual(head[0], "HTTP/1.1 416 Range Not Satisfiable")
        self.assertIn("Content-Range: bytes */64", head)

    def test_the_local_address_check_knows_loopback_from_a_remote_address(self) -> None:
        self.assertTrue(ota_server.address_is_local("127.0.0.1"))
        self.assertFalse(ota_server.address_is_local("192.0.2.1"))

    def test_a_name_that_resolves_to_a_local_address_is_reported(self) -> None:
        info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with mock.patch.object(ota_server.socket, "getaddrinfo", return_value=info):
            self.assertEqual(
                ota_server.self_address_for("portalupdates.facebook.com"), "127.0.0.1"
            )

    def test_a_name_that_resolves_elsewhere_is_not_reported(self) -> None:
        info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))]
        with mock.patch.object(ota_server.socket, "getaddrinfo", return_value=info):
            self.assertIsNone(ota_server.self_address_for("graph.facebook.com"))

    def test_a_name_that_does_not_resolve_is_left_to_the_connect(self) -> None:
        with mock.patch.object(
            ota_server.socket, "getaddrinfo", side_effect=socket.gaierror
        ):
            self.assertIsNone(ota_server.self_address_for("graph.facebook.com"))

    def test_a_passthrough_name_that_resolves_to_this_pc_is_refused(self) -> None:
        raw = FakeSocket([client_hello("graph.facebook.com", ("h2", "http/1.1"))])
        with (
            mock.patch.object(ota_server, "self_address_for", return_value="192.0.2.9"),
            mock.patch.object(ota_server.socket, "create_connection") as connect,
        ):
            ota_server.handle(raw, ("192.0.2.7", 12345))
        connect.assert_not_called()
        self.assertTrue(raw.closed)
        self.assertTrue(
            [line for line in self.logged if "passthrough refused" in line],
            self.logged,
        )

    def test_a_passthrough_name_elsewhere_still_connects(self) -> None:
        raw = FakeSocket([client_hello("graph.facebook.com", ("h2", "http/1.1"))])
        upstream = FakeSocket()
        with (
            mock.patch.object(ota_server, "self_address_for", return_value=None),
            mock.patch.object(
                ota_server.socket, "create_connection", return_value=upstream
            ) as connect,
        ):
            ota_server.handle(raw, ("192.0.2.7", 12345))
        connect.assert_called_once_with(ota_server.UPSTREAM, timeout=15)
        self.assertFalse(
            [line for line in self.logged if "passthrough refused" in line],
            self.logged,
        )

    def test_the_proxy_refuses_a_name_that_resolves_to_this_pc(self) -> None:
        tls = FakeSocket()
        with (
            mock.patch.object(ota_server, "self_address_for", return_value="192.0.2.9"),
            mock.patch.object(ota_server.http.client, "HTTPSConnection") as connection,
        ):
            ota_server.proxy(tls, "graph.facebook.com", "GET", "/x", {}, b"")
        connection.assert_not_called()
        self.assertTrue(tls.sent.startswith(b"HTTP/1.1 502 Bad Gateway"))
        self.assertTrue(
            [line for line in self.logged if "proxy refused" in line],
            self.logged,
        )

    def test_the_proxy_connects_to_the_name_the_client_used(self) -> None:
        tls = FakeSocket()
        response = mock.Mock()
        response.status = 200
        response.reason = "OK"
        response.read.return_value = b"hello"
        response.getheaders.return_value = []
        with (
            mock.patch.object(ota_server, "self_address_for", return_value=None),
            mock.patch.object(ota_server.http.client, "HTTPSConnection") as factory,
        ):
            factory.return_value.getresponse.return_value = response
            ota_server.proxy(tls, "portalupdates.facebook.com", "GET", "/other", {}, b"")
        self.assertEqual(factory.call_args.args[0], "portalupdates.facebook.com")
        self.assertEqual(factory.call_args.args[1], 443)
        self.assertEqual(factory.return_value.request.call_args.args, ("GET", "/other"))
        self.assertIn(b"hello", tls.sent)

    def test_the_mitm_hands_the_connection_name_to_the_proxy(self) -> None:
        raw = FakeSocket()
        tls = FakeSocket(
            [b"GET /other HTTP/1.1\r\nHost: portalupdates.facebook.com\r\n\r\n"]
        )
        info = {"sni": "portalupdates.facebook.com", "alpn": "http/1.1"}
        with (
            mock.patch.object(
                ota_server.ssl.SSLContext, "wrap_socket", return_value=tls
            ),
            mock.patch.object(ota_server, "proxy") as proxy,
        ):
            ota_server.handle_mitm(raw, ("192.0.2.7", 12345), info)
        proxy.assert_called_once()
        self.assertEqual(proxy.call_args.args[1], "portalupdates.facebook.com")

    def test_the_module_docstring_matches_what_a_no_h2_connection_does(self) -> None:
        doc = ota_server.__doc__ or ""
        self.assertIn("forwarded to the real host", doc)
        self.assertNotIn("so that traffic does not reach the real host", doc)


if __name__ == "__main__":
    unittest.main()
