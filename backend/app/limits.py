"""Bounded single-process request controls; not a distributed gateway."""
import asyncio
import time
from collections import OrderedDict

from starlette.responses import JSONResponse


class RequestLimits:
    def __init__(self, app, maximum=65536, rate=60):
        self.app, self.maximum, self.rate = app, maximum, rate
        self.clients = OrderedDict()
        self.lock = asyncio.Lock()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        async def reply(status, detail):
            await JSONResponse({"detail": detail}, status_code=status,
                               headers={"Cache-Control": "no-store"})(scope, receive, send)
        if scope["path"] != "/health":
            key = (scope.get("client") or ("unknown",))[0]
            now = time.monotonic()
            async with self.lock:
                while self.clients and next(iter(self.clients.values()))[0] <= now - 60:
                    self.clients.popitem(last=False)
                start, count = self.clients.get(key, (now, 0))
                if count >= self.rate:
                    return await reply(429, "Too many requests")
                if key not in self.clients and len(self.clients) >= 4096:
                    return await reply(429, "Too many clients")
                self.clients[key] = (start, count + 1)
        body = bytearray()
        try:
            while True:
                event = await asyncio.wait_for(receive(), timeout=10)
                if event["type"] == "http.disconnect":
                    return
                chunk = event.get("body", b"")
                if len(body) + len(chunk) > self.maximum:
                    return await reply(413, "Request too large")
                body.extend(chunk)
                if not event.get("more_body", False):
                    break
        except asyncio.TimeoutError:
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
                event["headers"] = [(k,v) for k,v in event.get("headers",[]) if k.lower()!=b"cache-control"] + [(b"cache-control",b"no-store")]
            await send(event)
        await self.app(scope, replay, no_cache)
