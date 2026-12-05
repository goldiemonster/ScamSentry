"""Bounded single-process request controls; not a distributed gateway."""
import asyncio
import time
from collections import OrderedDict

from starlette.responses import JSONResponse


class RequestLimits:
    def __init__(self, app, maximum=65536, rate=60, timeout=10, concurrent=32):
        self.app, self.maximum, self.rate = app, maximum, rate
        self.timeout, self.concurrent = timeout, concurrent
        self.clients = OrderedDict()
        self.active = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def reply(status, detail):
            headers = {"Cache-Control": "no-store"}
            if status == 429:
                headers["Retry-After"] = "60"
            await JSONResponse({"detail": detail}, status_code=status,
                               headers=headers)(scope, receive, send)

        # Reject ambiguous credentials before parsing any body.
        if sum(k.lower() == b"authorization" for k, _ in scope.get("headers", [])) > 1:
            return await reply(400, "Invalid request")

        # No awaits between checking and updating counters on the single event loop.
        key = (scope.get("client") or ("unknown",))[0]
        now = time.monotonic()
        while self.clients and next(iter(self.clients.values()))[0] <= now - 60:
            self.clients.popitem(last=False)
        start, count = self.clients.get(key, (now, 0))
        if count >= self.rate or (key not in self.clients and len(self.clients) >= 4096):
            return await reply(429, "Too many requests")
        self.clients[key] = (start, count + 1)
        if self.active >= self.concurrent:
            return await reply(503, "Server busy")
        self.active += 1
        try:
            body = bytearray()
            try:
                # One deadline for the complete body, not a fresh timeout per chunk.
                async with asyncio.timeout(self.timeout):
                    while True:
                        event = await receive()
                        if event["type"] == "http.disconnect":
                            return
                        chunk = event.get("body", b"")
                        if len(body) + len(chunk) > self.maximum:
                            return await reply(413, "Request too large")
                        body.extend(chunk)
                        if not event.get("more_body", False):
                            break
            except TimeoutError:
                return await reply(408, "Request timeout")

            delivered = False

            async def replay():
                nonlocal delivered
                if delivered:
                    return await receive()
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            async def no_cache(event):
                if event["type"] == "http.response.start":
                    event["headers"] = [(k, v) for k, v in event.get("headers", [])
                                        if k.lower() != b"cache-control"] + [(b"cache-control", b"no-store")]
                await send(event)

            await self.app(scope, replay, no_cache)
        finally:
            self.active -= 1
