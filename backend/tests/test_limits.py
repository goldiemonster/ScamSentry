import asyncio

from app.limits import RequestLimits


def scope():
    return {"type": "http", "path": "/health", "client": ("127.0.0.1", 1234)}


def test_total_body_deadline():
    async def scenario():
        async def downstream(scope, receive, send):
            raise AssertionError("Incomplete body reached application")

        async def trickle():
            await asyncio.sleep(0.02)
            return {"type": "http.request", "body": b"x", "more_body": True}

        messages = []

        async def send(event):
            messages.append(event)

        limiter = RequestLimits(downstream, timeout=0.05)
        await asyncio.wait_for(limiter(scope(), trickle, send), timeout=1)
        assert messages[0]["status"] == 408
        assert limiter.active == 0

    asyncio.run(scenario())


def test_concurrency_and_disconnect_release():
    async def scenario():
        started = asyncio.Event()
        release = asyncio.Event()

        async def downstream(scope, receive, send):
            raise AssertionError("Disconnected request reached application")

        async def blocked():
            started.set()
            await release.wait()
            return {"type": "http.disconnect"}

        async def send(event):
            messages.append(event)

        messages = []
        limiter = RequestLimits(downstream, concurrent=1)
        task = asyncio.create_task(limiter(scope(), blocked, send))
        await started.wait()
        await limiter(scope(), blocked, send)
        assert messages[0]["status"] == 503
        release.set()
        await task
        assert limiter.active == 0

    asyncio.run(scenario())
