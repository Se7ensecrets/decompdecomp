"""A heavy tool tells the client it's still going while it runs.

A heavy apply holds its HTTP response open until it answers; a client that hears nothing for minutes drops
the connection mid-apply (a 42-minute header apply did, three times in one day). The beat rides the response's
SSE stream, the way MCP carries progress for a running request.
"""

import asyncio
import time

import pytest

from decompnet.app import tools
from decompnet.network import NetworkError


class Beat:
    def __init__(self):
        self.beats = []

    async def notify(self, method, params):
        self.beats.append((method, params["data"]))


class Silent:
    async def notify(self, method, params):
        raise RuntimeError("no sink")


def test_a_heavy_tool_beats_while_it_runs():
    async def scenario():
        ctx = Beat()

        def work():
            time.sleep(0.2)
            return "done"

        assert await tools._run_beating(ctx, "edit_context", work, beat=0.05) == "done"
        assert ctx.beats, "no beat reached the client"
        assert ctx.beats[0][0] == "notifications/message"
        assert all("edit_context still running" in data for _, data in ctx.beats), ctx.beats

    asyncio.run(scenario())


def test_a_failing_heavy_tool_raises_through_the_beat():
    async def scenario():
        def work():
            raise NetworkError("the edit was rejected")

        with pytest.raises(NetworkError, match="the edit was rejected"):
            await tools._run_beating(Silent(), "edit_context", work, beat=0.05)

    asyncio.run(scenario())
