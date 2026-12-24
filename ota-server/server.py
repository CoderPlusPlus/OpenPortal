#!/usr/bin/env python3
"""Serve the old Portal firmware to a device that has been pointed here by DNS.

The Portal's otad daemon asks portalupdates.facebook.com for an update manifest.
This server answers that one name with a manifest for the old firmware and hands
out the firmware zip, so the device rolls back through its own update path.
A connection to graph.facebook.com is passed through to the real host when the
client offers h2. Without it the connection is taken over here so the OTA paths
can be answered, and every other request is forwarded to the real host; only a
client that refuses the self-signed certificate this server presents never gets
that far. A name that resolves to this PC is refused instead, because the
outbound connection would come straight back here: a passthrough connection is
closed with no reply, and a proxied request is answered 502 Bad Gateway.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))

FIRMWARE_NAME = "aloha-1041515800015050.zip"
FIRMWARE_SHA256 = "0287084025af63af4063afe2022e81a9bba52d4bd32f011614a441da5ca4297c"
DEFAULT_FIRMWARE = os.path.join(HERE, "firmware", FIRMWARE_NAME)
CERT = os.path.join(HERE, "server-cert.pem")
KEY = os.path.join(HERE, "server-key.pem")
LOG = os.path.join(HERE, "ota-server.log")

LISTEN_ADDR = "0.0.0.0"
DEFAULT_PORT = 443
DEFAULT_CLAIMED_VERSION = 1041552900018051

UPSTREAM_HOST = "graph.facebook.com"
UPSTREAM = (UPSTREAM_HOST, 443)
SERVE_HOSTS = ("portalupdates.facebook.com",)
PAYLOAD_HOST = "portalupdates.facebook.com"
PAYLOAD_PATH = "/old-ota.zip"
OTA_PATHS = ("/mobile_release_updates", "/firmware_ota_update")
RELEASE_CHANNEL_ID = "606454806863784"
UPDATE_INTERVAL = 1440
PROPERTY_KEYS = ("FILE_HASH", "FILE_SIZE", "METADATA_HASH", "METADATA_SIZE")
# Hop-by-hop headers belong to one connection and must not be passed on; the
# response's own Content-Length is dropped too, because the length sent is the
# one this server actually writes. A HEAD reply has no body, so there the
# upstream's length is kept: it still describes the resource.
HOP_BY_HOP = ("connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
              "te", "trailer", "transfer-encoding", "upgrade", "content-length")
MAX_BODY_BYTES = 16 * 1024 * 1024

LOG_LOCK = threading.Lock()
RESPONSE = b""
FIRMWARE = DEFAULT_FIRMWARE


def log(line):
    stamp = datetime.datetime.now().isoformat(timespec="seconds")
    with LOG_LOCK:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (stamp, line))
    print("%s %s" % (stamp, line), flush=True)


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(8 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_payload_properties(zf):
    try:
        raw = zf.read("payload_properties.txt")
    except KeyError:
        sys.exit("error: the zip has no payload_properties.txt in it, so it is not an OTA payload zip.")
    values = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    missing = [key for key in PROPERTY_KEYS if key not in values]
    if missing:
        sys.exit("error: payload_properties.txt has no %s in it." % ", ".join(missing))
    for key in ("FILE_SIZE", "METADATA_SIZE"):
        if not values[key].isdigit():
            sys.exit("error: payload_properties.txt has a %s that is not a whole number: %r" % (key, values[key]))
    return values


def firmware_facts(path):
    if not os.path.isfile(path):
        sys.exit(
            "error: firmware zip not found: %s\n"
            "Put %s in the firmware folder next to this script, or pass --firmware <path>.\n"
            "OpenPortal does not provide the firmware file; search archive.org for \"%s\" to find it."
            % (path, FIRMWARE_NAME, FIRMWARE_NAME)
        )
    try:
        with zipfile.ZipFile(path) as zf:
            props = read_payload_properties(zf)
            try:
                info = zf.getinfo("payload.bin")
            except KeyError:
                sys.exit("error: the zip has no payload.bin in it, so it is not an OTA payload zip.")
            header_offset = info.header_offset
            payload_bytes = info.file_size
            stored = info.compress_type == zipfile.ZIP_STORED
    except zipfile.BadZipFile:
        sys.exit("error: %s is not a zip file." % path)
    if not stored:
        sys.exit("error: payload.bin is compressed inside this zip, so the device cannot read it "
                 "as a byte range at the payload offset.")
    with open(path, "rb") as fh:
        fh.seek(header_offset)
        local = fh.read(30)
    if local[:4] != b"PK\x03\x04":
        sys.exit("error: no local file header for payload.bin at offset %d in %s." % (header_offset, path))
    name_len, extra_len = struct.unpack_from("<HH", local, 26)
    facts = {
        "file_hash": props["FILE_HASH"],
        "file_size": int(props["FILE_SIZE"]),
        "metadata_hash": props["METADATA_HASH"],
        "metadata_size": int(props["METADATA_SIZE"]),
        "payload_offset": header_offset + 30 + name_len + extra_len,
        "payload_bytes": payload_bytes,
        "zip_size": os.path.getsize(path),
        "zip_sha256": sha256_of(path),
    }
    return facts


def build_manifest(facts, claimed_version):
    install_options = json.dumps({
        "headers": (
            "FILE_HASH=%s\nFILE_SIZE=%d\nMETADATA_HASH=%s\nMETADATA_SIZE=%d\n"
            % (facts["file_hash"], facts["file_size"], facts["metadata_hash"], facts["metadata_size"])
        ),
        "payload_size": facts["file_size"],
        "payload_offset": facts["payload_offset"],
        "payload": "file:///data/ota_package/update.zip",
    })
    return json.dumps({
        "update_interval": UPDATE_INTERVAL,
        "ota": [{
            "client_action": "1",
            "download_uri": "https://%s%s" % (PAYLOAD_HOST, PAYLOAD_PATH),
            "target_version": claimed_version,
            "base_version": claimed_version,
            "install_options": install_options,
            "file_size": facts["zip_size"],
            "release_channel_id": RELEASE_CHANNEL_ID,
            "file_checksum": facts["zip_sha256"],
        }],
    }).encode("utf-8")


def client_hello_message(data):
    """The first complete handshake message in the TLS record stream.

    b"" when the stream is not a TLS handshake, None when it is not all there
    yet. A handshake message may be split across records, so the records are
    walked until the message is whole.
    """
    pos = 0
    message = b""
    while True:
        if len(data) < pos + 5:
            return None
        if data[pos] != 0x16:
            return b""
        length = int.from_bytes(data[pos + 3:pos + 5], "big")
        if len(data) < pos + 5 + length:
            return None
        message += data[pos + 5:pos + 5 + length]
        pos += 5 + length
        if len(message) >= 4:
            if message[0] != 0x01:
                return b""
            wanted = int.from_bytes(message[1:4], "big")
            if len(message) >= 4 + wanted:
                return message[:4 + wanted]


def peek_client_hello(raw, timeout=15):
    """The client's ClientHello, read without taking it from the socket.

    b"" when the stream is not a TLS handshake, or None when one did not arrive
    whole within the timeout. The whole message is waited for, because the SNI
    it carries decides whether this server answers or the real host does.
    """
    deadline = time.monotonic() + timeout
    data = b""
    while True:
        try:
            data = raw.recv(65536, socket.MSG_PEEK)
        except OSError:
            return None
        if not data:
            return None
        message = client_hello_message(data)
        if message is not None:
            return message
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.02)


def parse_client_hello(data):
    out = {"sni": None, "alpn": None, "ciphers": None}
    try:
        if len(data) < 4 + 2 + 32 + 1 or data[0] != 0x01:
            return out
        p = 4 + 2 + 32
        sid = data[p]
        p += 1 + sid
        cs = int.from_bytes(data[p:p + 2], "big")
        out["ciphers"] = cs // 2
        p += 2 + cs
        cm = data[p]
        p += 1 + cm
        ext_len = int.from_bytes(data[p:p + 2], "big")
        p += 2
        end = p + ext_len
        while p + 4 <= end and p + 4 <= len(data):
            et = int.from_bytes(data[p:p + 2], "big")
            el = int.from_bytes(data[p + 2:p + 4], "big")
            body = data[p + 4:p + 4 + el]
            if et == 0 and len(body) > 5:
                nlen = int.from_bytes(body[3:5], "big")
                out["sni"] = body[5:5 + nlen].decode("ascii", "replace")
            elif et == 16 and len(body) > 2:
                names = []
                q = 2
                while q < len(body):
                    ln = body[q]
                    names.append(body[q + 1:q + 1 + ln].decode("ascii", "replace"))
                    q += 1 + ln
                out["alpn"] = ",".join(names)
            p += 4 + el
    except Exception:
        pass
    return out


def address_is_local(address):
    """True when this machine owns the address, which a bind attempt answers directly.

    An address this host cannot open a socket for is not treated as local: a
    connection to it could not be opened either.
    """
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        probe = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        probe.bind((address, 0))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def self_address_for(host, port=443):
    """The address host resolves to that this machine owns, or None.

    The passthrough and the proxy open their outbound connections by name, so a
    name that resolves back to this machine would connect the server to itself
    and relay the same handshake on without end. A name the resolver cannot use,
    such as one that will not encode, has no address here.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return None
    for info in infos:
        address = info[4][0]
        if address_is_local(address):
            return address
    return None


def pump(src, dst):
    try:
        while True:
            chunk = src.recv(65536)
            if not chunk:
                break
            dst.sendall(chunk)
    except Exception:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                s.close()
            except Exception:
                pass


def read_chunked_body(tls, buf):
    # Decodes a chunked body; the caller sends it on with its real length.
    body = b""
    while True:
        while b"\r\n" not in buf:
            chunk = tls.recv(4096)
            if not chunk:
                return None
            buf += chunk
        line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            return None
        if size < 0 or len(body) + size > MAX_BODY_BYTES:
            return None
        while len(buf) < size + 2:
            chunk = tls.recv(4096)
            if not chunk:
                return None
            buf += chunk
        body += buf[:size]
        buf = buf[size + 2:]
        if size == 0:
            return body


def read_request(tls):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = tls.recv(4096)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > 65536:
            return None
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    body = rest
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = read_chunked_body(tls, rest)
        if body is None:
            return None
        headers.pop("transfer-encoding", None)
    elif "content-length" in headers:
        try:
            wanted = int(headers["content-length"])
        except ValueError:
            return None
        if wanted < 0 or wanted > MAX_BODY_BYTES:
            return None
        while len(body) < wanted:
            chunk = tls.recv(min(65536, wanted - len(body)))
            if not chunk:
                break
            body += chunk
        if len(body) < wanted:
            return None
        body = body[:wanted]
    return parts[0], parts[1], headers, body


def serve_json(tls, method):
    tls.sendall((
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n" % len(RESPONSE)
    ).encode("latin-1"))
    if method != "HEAD":
        tls.sendall(RESPONSE)
    log("SERVED ota json (%d bytes)" % len(RESPONSE))


def parse_byte_range(spec, size):
    """The (start, end) one byte-range-spec asks for, or None when it is invalid.

    A byte-range-spec needs its dash, so "5" is invalid rather than the
    open-ended "5-". The caller ignores an invalid spec and serves the whole
    file; a spec that is valid but starts past the end of the file is answered
    416 by the caller.
    """
    first, dash, last = spec.partition("-")
    if not dash:
        return None
    if first:
        if not first.isdecimal() or (last and not last.isdecimal()):
            return None
        start = int(first)
        if not last:
            return start, size - 1
        end = int(last)
        if end < start:
            return None
        return start, end
    if last.isdecimal():
        return max(0, size - int(last)), size - 1
    return None


def serve_zip(tls, method, headers):
    size = os.path.getsize(FIRMWARE)
    start, end = 0, size - 1
    status = "200 OK"
    extra = ""
    rng = headers.get("range")
    if rng and rng.startswith("bytes="):
        specs = [spec.strip() for spec in rng[6:].split(",") if spec.strip()]
        if len(specs) > 1:
            # Several ranges at once: the whole file is sent, so the client gets all of
            # them. A server may answer a Range request with the full representation;
            # one range alone would leave the client to ask again for the rest.
            log("old-ota.zip: %d ranges asked for, sending the whole file" % len(specs))
        else:
            spec = specs[0] if specs else ""
            parsed = parse_byte_range(spec, size)
            if parsed is None:
                # An invalid spec is ignored rather than refused, as HTTP requires:
                # the whole file is sent.
                log("old-ota.zip: invalid range %s ignored, sending the whole file" % rng)
            else:
                start, end = parsed
                if start >= size:
                    tls.sendall(("HTTP/1.1 416 Range Not Satisfiable\r\n"
                                 "Content-Range: bytes */%d\r\n"
                                 "Content-Length: 0\r\nConnection: close\r\n\r\n" % size).encode())
                    log("REJECTED old-ota.zip range %s" % rng)
                    return
                end = min(end, size - 1)
                status = "206 Partial Content"
                extra = "Content-Range: bytes %d-%d/%d\r\n" % (start, end, size)
    length = end - start + 1
    tls.sendall((
        "HTTP/1.1 %s\r\n%sContent-Type: application/octet-stream\r\n"
        "Accept-Ranges: bytes\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
        % (status, extra, length)
    ).encode("latin-1"))
    if method == "HEAD":
        log("SERVED old-ota.zip %d-%d (HEAD)" % (start, end))
        return
    with open(FIRMWARE, "rb") as fh:
        fh.seek(start)
        remaining = length
        sent = 0
        last_percent = -1
        while remaining > 0:
            chunk = fh.read(min(1024 * 1024, remaining))
            if not chunk:
                break
            try:
                tls.sendall(chunk)
            except Exception:
                log("zip send aborted after %d bytes" % (length - remaining))
                return
            remaining -= len(chunk)
            sent += len(chunk)
            percent = 100 * (start + sent) // size
            if percent != last_percent:
                last_percent = percent
                log("SENT old-ota.zip %d/%d (%d%%)" % (start + sent, size, percent))
    log("SERVED old-ota.zip %d-%d (%d bytes)" % (start, end, length))


def send_bad_gateway(tls):
    try:
        tls.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except Exception:
        pass


def proxy(tls, host, method, path, headers, body):
    try:
        loop = self_address_for(host)
        if loop:
            log("proxy refused %s %s %s: it resolves to this PC (%s), so the request would come straight back"
                % (method, path, host, loop))
            send_bad_gateway(tls)
            return
        conn = http.client.HTTPSConnection(host, 443, timeout=30,
                                           context=ssl._create_unverified_context())
        fwd = {k: v for k, v in headers.items()
               if k.lower() not in ("host", "connection", "content-length", "transfer-encoding")}
        if body:
            fwd["Content-Length"] = str(len(body))
        conn.request(method, path, body=body or None, headers=fwd)
        resp = conn.getresponse()
        data = resp.read()
        head = ["HTTP/1.1 %d %s" % (resp.status, resp.reason)]
        for name, value in resp.getheaders():
            if name.lower() in HOP_BY_HOP:
                # A HEAD reply carries no body, so its length still describes the resource.
                if not (method == "HEAD" and name.lower() == "content-length"):
                    continue
            head.append("%s: %s" % (name, value))
        # A 204 or a 304 has no body by definition, and a HEAD reply has none to frame.
        if resp.status not in (204, 304) and method != "HEAD":
            head.append("Content-Length: %d" % len(data))
        head.append("Connection: close")
        tls.sendall(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + data)
        conn.close()
        log("proxied %s %s -> %s %d (%d bytes)" % (method, path, host, resp.status, len(data)))
    except Exception as exc:
        log("proxy error %s %s %s: %r" % (method, path, host, exc))
        send_bad_gateway(tls)


def handle_mitm(raw, addr, info):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    try:
        tls = ctx.wrap_socket(raw, server_side=True)
    except Exception as exc:
        log("MITM handshake fail %s:%d sni=%s: %r" % (addr[0], addr[1], info.get("sni"), exc))
        try:
            raw.close()
        except Exception:
            pass
        return
    try:
        tls.settimeout(120)
        while True:
            req = read_request(tls)
            if req is None:
                break
            method, path, headers, body = req
            log("MITM %s %s sni=%s alpn=%s range=%s"
                % (method, path, info.get("sni"), info.get("alpn"), headers.get("range")))
            if path.startswith(PAYLOAD_PATH):
                serve_zip(tls, method, headers)
            elif path.startswith(OTA_PATHS):
                serve_json(tls, method)
            else:
                proxy(tls, info.get("sni") or UPSTREAM_HOST, method, path, headers, body)
            break
    except Exception as exc:
        log("MITM error %s:%d: %r" % (addr[0], addr[1], exc))
    finally:
        try:
            tls.close()
        except Exception:
            pass


def handle(raw, addr):
    try:
        raw.settimeout(15)
        hello = peek_client_hello(raw)
    except Exception as exc:
        log("peek fail %s:%d: %r" % (addr[0], addr[1], exc))
        try:
            raw.close()
        except Exception:
            pass
        return
    if hello is None:
        log("conn %s:%d: no ClientHello, closing" % (addr[0], addr[1]))
        try:
            raw.close()
        except Exception:
            pass
        return
    info = parse_client_hello(hello)
    sni = (info.get("sni") or "").lower()
    alpn = info.get("alpn") or ""
    offers_h2 = "h2" in alpn.split(",")
    log("conn %s:%d sni=%s alpn=%s ciphers=%s" % (addr[0], addr[1], sni, alpn, info.get("ciphers")))

    mitm = False
    why = ""
    if sni in SERVE_HOSTS:
        mitm, why = True, "serve-host"
    elif sni == UPSTREAM_HOST and not offers_h2:
        mitm, why = True, "no-h2"
    if mitm:
        log("route MITM (%s) %s:%d sni=%s alpn=%s" % (why, addr[0], addr[1], sni, alpn))
        raw.settimeout(None)
        threading.Thread(target=handle_mitm, args=(raw, addr, info), daemon=True).start()
        return

    loop = self_address_for(UPSTREAM_HOST)
    if loop:
        log("passthrough refused %s:%d: %s resolves to this PC (%s), which would connect the server to itself"
            % (addr[0], addr[1], UPSTREAM_HOST, loop))
        try:
            raw.close()
        except Exception:
            pass
        return
    try:
        upstream = socket.create_connection(UPSTREAM, timeout=15)
    except Exception as exc:
        log("passthrough connect fail %s:%d: %r" % (addr[0], addr[1], exc))
        try:
            raw.close()
        except Exception:
            pass
        return
    raw.settimeout(None)
    threading.Thread(target=pump, args=(raw, upstream), daemon=True).start()
    threading.Thread(target=pump, args=(upstream, raw), daemon=True).start()


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Serve the old Portal firmware over the device's own OTA path.")
    parser.add_argument("--firmware", default=DEFAULT_FIRMWARE,
                        help="firmware zip to serve (default: %(default)s)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help="port to listen on (default: %(default)s)")
    parser.add_argument("--claimed-version", type=int, default=DEFAULT_CLAIMED_VERSION,
                        help="version the manifest claims (default: %(default)s)")
    return parser.parse_args(argv)


def main(argv=None):
    global RESPONSE, FIRMWARE
    args = parse_args(argv)
    for path in (CERT, KEY):
        if not os.path.isfile(path):
            sys.exit("error: %s is missing; it belongs next to this script." % path)
    FIRMWARE = os.path.abspath(args.firmware)
    facts = firmware_facts(FIRMWARE)
    RESPONSE = build_manifest(facts, args.claimed_version)

    log("firmware %s" % FIRMWARE)
    log("derived payload_offset=%d payload_bytes=%d" % (facts["payload_offset"], facts["payload_bytes"]))
    log("derived FILE_HASH=%s" % facts["file_hash"])
    log("derived FILE_SIZE=%d" % facts["file_size"])
    log("derived METADATA_HASH=%s" % facts["metadata_hash"])
    log("derived METADATA_SIZE=%d" % facts["metadata_size"])
    log("derived file_size=%d file_checksum=%s" % (facts["zip_size"], facts["zip_sha256"]))
    log("claimed target_version=%d release_channel_id=%s" % (args.claimed_version, RELEASE_CHANNEL_ID))
    if facts["zip_sha256"] != FIRMWARE_SHA256:
        log("WARNING: this zip is not the build this server was written for; expected sha256 %s" % FIRMWARE_SHA256)
    if facts["payload_bytes"] != facts["file_size"]:
        log("WARNING: payload_properties.txt says FILE_SIZE=%d but the zip holds %d bytes of payload"
            % (facts["file_size"], facts["payload_bytes"]))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_ADDR, args.port))
    srv.listen(128)
    log("ota server on %s:%d: serve=%s ; graph.facebook.com MITM only when client offers no h2"
        % (LISTEN_ADDR, args.port, ",".join(SERVE_HOSTS)))
    while True:
        client, addr = srv.accept()
        threading.Thread(target=handle, args=(client, addr), daemon=True).start()


if __name__ == "__main__":
    main()
