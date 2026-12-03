import ipaddress
import os
import socket
import threading
import time
from collections import OrderedDict


class ApiAccess:
    """Resolve only the configured Compose proxy and cap read traffic per peer."""

    def __init__(self):
        self.proxy = os.environ.get("KEYVAULT_PROXY_HOST")
        self.addresses = set()
        self.refresh = 0
        self.buckets = OrderedDict()
        self.lock = threading.Lock()

    def peer(self, environ):
        try:
            peer = ipaddress.ip_address(environ.get("REMOTE_ADDR", ""))
            if self.proxy:
                now = time.monotonic()
                with self.lock:
                    if now >= self.refresh:
                        try:
                            results = socket.getaddrinfo(self.proxy, None, type=socket.SOCK_STREAM)
                            self.addresses = {ipaddress.ip_address(row[4][0]) for row in results}
                        except OSError:
                            self.addresses = set()
                        self.refresh = now + 10
                    trusted = peer in self.addresses
                if trusted:
                    return ipaddress.ip_address(environ.get("HTTP_X_KEYVAULT_PEER", ""))
            return peer
        except ValueError:
            return None

    def allowed(self, peer):
        now = int(time.monotonic()) // 60
        with self.lock:
            slot, count = self.buckets.get(peer, (now, 0))
            count = count + 1 if slot == now else 1
            self.buckets[peer] = now, count
            self.buckets.move_to_end(peer)
            if len(self.buckets) > 4096:
                self.buckets.popitem(last=False)
            return count <= 120
