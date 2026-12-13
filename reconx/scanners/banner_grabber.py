from __future__ import annotations

import socket

from reconx.config import WEB_SERVICE_PORTS


class BannerGrabber:
    def __init__(self, timeout: float = 2.0, read_bytes: int = 4096):
        self.timeout = timeout
        self.read_bytes = read_bytes

    def grab(self, address: str, port: int) -> str | None:
        try:
            with socket.create_connection((address, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                probe = self._probe_for(address, port)
                if probe:
                    self._send(sock, probe)
                data = self._read(sock)
                if not data:
                    self._send(sock, b"\r\n")
                    data = self._read(sock)
                if not data:
                    return None
                text = data.decode("latin-1", "replace").strip()
                return text or None
        except OSError:
            return None

    def _probe_for(self, address: str, port: int) -> bytes:
        if port in WEB_SERVICE_PORTS:
            request = (
                f"HEAD / HTTP/1.0\r\n"
                f"Host: {address}\r\n"
                f"User-Agent: ReconX\r\n"
                f"Connection: close\r\n\r\n"
            )
            return request.encode("latin-1", "replace")
        return b""

    @staticmethod
    def _send(sock: socket.socket, payload: bytes) -> None:
        try:
            sock.sendall(payload)
        except OSError:
            pass

    def _read(self, sock: socket.socket) -> bytes:
        try:
            return sock.recv(self.read_bytes)
        except OSError:
            return b""
