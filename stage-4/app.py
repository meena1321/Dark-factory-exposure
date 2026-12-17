from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import signal
import sys
import threading
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from dashboard import DASHBOARD_HTML
from engine import ExposureService
from store import DurableStore
from validation import ApiError, parse_json_object, validation_error


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        service: ExposureService,
    ) -> None:
        self.service = service
        self.lock = threading.RLock()
        super().__init__(server_address, handler_cls)


class ExposureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _read_chunked(self) -> bytes:
        chunks: list[bytes] = []
        while True:
            line = self.rfile.readline(65536)
            if not line:
                raise validation_error("incomplete chunked body")
            size_str = line.split(b";", 1)[0].strip()
            try:
                size = int(size_str, 16)
            except ValueError as exc:
                raise validation_error("invalid chunk size") from exc
            if size < 0:
                raise validation_error("invalid chunk size")
            if size == 0:
                while True:
                    trailer = self.rfile.readline(65536)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            data = self.rfile.read(size)
            if len(data) != size:
                raise validation_error("incomplete chunk data")
            chunks.append(data)
            crlf = self.rfile.read(2)
            if crlf != b"\r\n":
                raise validation_error("malformed chunk terminator")
        return b"".join(chunks)

    def _read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding")
        if te and "chunked" in te.lower():
            return self._read_chunked()
        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return b""
        try:
            cl = int(cl_raw)
        except ValueError as exc:
            raise validation_error("invalid Content-Length header") from exc
        if cl < 0 or cl > 64 * 1024 * 1024:
            raise validation_error("Content-Length out of range")
        if cl == 0:
            return b""
        data = self.rfile.read(cl)
        if len(data) != cl:
            raise validation_error("incomplete request body")
        return data

    def _send_json(self, status: int, payload: dict[str, Any] | None) -> None:
        try:
            if status == 204 or payload is None:
                self.send_response(204)
                self.end_headers()
                return
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_html(self, status: int, html_text: str) -> None:
        try:
            body = html_text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _dispatch(self, method: str) -> None:
        server: ExposureHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlsplit(self.path)
        raw_path = parsed.path
        segments = [unquote(seg) for seg in raw_path.split("/")]
        auth_header = self.headers.get("Authorization")
        idem_values = self.headers.get_all("Idempotency-Key")

        try:
            raw_body = self._read_body() if method == "POST" else b""
        except ApiError as err:
            self._send_json(err.status, err.to_dict())
            return

        try:
            if method == "GET":
                if raw_path == "/health":
                    self._send_json(200, {"status": "ok"})
                    return
                if raw_path == "/dashboard":
                    self._send_html(200, DASHBOARD_HTML)
                    return

                with server.lock:
                    svc = server.service
                    if raw_path == "/_test/export":
                        status, resp = svc.test_export()
                    elif raw_path == "/summary":
                        qs = parse_qs(parsed.query, keep_blank_values=True)
                        status, resp = svc.get_summary(auth_header, qs)
                    elif raw_path == "/exposures":
                        qs = parse_qs(parsed.query, keep_blank_values=True)
                        status, resp = svc.get_exposures(auth_header, qs)
                    elif len(segments) == 3 and segments[1] == "advisories":
                        status, resp = svc.get_advisory(auth_header, segments[2])
                    elif len(segments) == 3 and segments[1] == "deployments":
                        qs = parse_qs(parsed.query, keep_blank_values=True)
                        status, resp = svc.get_deployment(auth_header, segments[2], qs)
                    else:
                        raise ApiError(404, "not_found", f"unknown route GET {raw_path}")
                    self._send_json(status, resp)
                    return

            if method == "POST":
                with server.lock:
                    svc = server.service
                    if raw_path == "/_test/reset":
                        body_dict = parse_json_object(raw_body)
                        status, resp_none = svc.test_reset(body_dict)
                        self._send_json(status, resp_none)
                        return
                    if raw_path == "/_test/import":
                        body_dict = parse_json_object(raw_body)
                        status, resp_none = svc.test_import(body_dict)
                        self._send_json(status, resp_none)
                        return
                    if raw_path == "/tokens":
                        status, resp = svc.post_tokens(
                            auth_header, idem_values, raw_path, raw_body, parse_json_object
                        )
                    elif raw_path == "/releases":
                        status, resp = svc.post_releases(
                            auth_header, idem_values, raw_path, raw_body, parse_json_object
                        )
                    elif raw_path == "/yanks":
                        status, resp = svc.post_yanks(
                            auth_header, idem_values, raw_path, raw_body, parse_json_object
                        )
                    elif raw_path == "/advisories":
                        status, resp = svc.post_advisories(
                            auth_header, idem_values, raw_path, raw_body, parse_json_object
                        )
                    elif (
                        len(segments) == 4
                        and segments[1] == "advisories"
                        and segments[3] == "amendments"
                    ):
                        status, resp = svc.post_advisory_amendments(
                            auth_header,
                            segments[2],
                            idem_values,
                            raw_path,
                            raw_body,
                            parse_json_object,
                        )
                    elif (
                        len(segments) == 4
                        and segments[1] == "advisories"
                        and segments[3] == "withdrawal"
                    ):
                        status, resp = svc.post_advisory_withdrawal(
                            auth_header,
                            segments[2],
                            idem_values,
                            raw_path,
                            raw_body,
                            parse_json_object,
                        )
                    elif (
                        len(segments) == 4
                        and segments[1] == "advisories"
                        and segments[3] == "exploited"
                    ):
                        status, resp = svc.post_advisory_exploited(
                            auth_header,
                            segments[2],
                            idem_values,
                            raw_path,
                            raw_body,
                            parse_json_object,
                        )
                    elif raw_path == "/acceptances":
                        status, resp = svc.post_acceptances(
                            auth_header, idem_values, raw_path, raw_body, parse_json_object
                        )
                    elif (
                        len(segments) == 4
                        and segments[1] == "deployments"
                        and segments[3] == "scans"
                    ):
                        status, resp = svc.post_scans(
                            auth_header,
                            segments[2],
                            idem_values,
                            raw_path,
                            raw_body,
                            parse_json_object,
                        )
                    elif (
                        len(segments) == 4
                        and segments[1] == "deployments"
                        and segments[3] == "changes"
                    ):
                        status, resp = svc.post_changes(
                            auth_header,
                            segments[2],
                            idem_values,
                            raw_path,
                            raw_body,
                            parse_json_object,
                        )
                    elif raw_path == "/freezes":
                        status, resp = svc.post_freezes(
                            auth_header, idem_values, raw_path, raw_body, parse_json_object
                        )
                    elif raw_path == "/plans":
                        status, resp = svc.post_plans(
                            auth_header, idem_values, raw_path, raw_body, parse_json_object
                        )
                    else:
                        raise ApiError(404, "not_found", f"unknown route POST {raw_path}")
                    self._send_json(status, resp)
                    return

            raise ApiError(404, "not_found", f"unsupported method {method}")

        except ApiError as err:
            self._send_json(err.status, err.to_dict())
        except Exception as exc:
            print(f"internal error: {exc}", file=sys.stderr, flush=True)
            self._send_json(500, {"error": {"code": "internal_error", "message": "internal error"}})

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/app/data")
    db_path = os.path.join(data_dir, "exposure.db")

    store = DurableStore(db_path)
    service = ExposureService(store)
    httpd = ExposureHTTPServer(("0.0.0.0", port), ExposureHandler, service)

    def _handle_sig(signum: int, frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
