import asyncio
import json
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

from hottea import realtime
from test_hottea import scenario

CHANNEL = 'private-api-key.fixture'


def test_discovery_rejects_unusable_socket():
    settings = dict(websocket_url='ws://127.0.0.1:8081/app/key',
                    websocket_origin='https://api.hottea.chat', channel_name=CHANNEL)
    with pytest.raises(realtime.RealtimeError):
        realtime.subscription(settings)
    settings['websocket_url'] = 'wss://realtime.hottea.chat/app/key'
    assert realtime.subscription(settings) == (settings['websocket_url'], settings['websocket_origin'], CHANNEL)


def test_real_socket_handshake_wakeup_and_reconnect(scenario):
    s = scenario

    async def routine():
        chat = s.group()
        a = s.adapter()
        a._running = True
        a.next_request = 0
        wire_request = a._request

        async def unpaced(method, path, **kwargs):
            a.next_request = a.next_send = 0
            return await wire_request(method, path, **kwargs)

        a._request = unpaced
        auth = AsyncMock(return_value={'auth': 'app:signature'})
        ready = asyncio.Event()
        first_ingress = asyncio.Event()
        second_ingress = asyncio.Event()
        disconnected = asyncio.Event()
        handled = []
        connections = 0
        original_catch_up = a._catch_up

        async def dispatch(event):
            handled.append(event.text)
            (first_ingress if len(handled) == 1 else second_ingress).set()

        a.handle_message = dispatch

        async def catch_up():
            await original_catch_up()
            ready.set()

        a._catch_up = catch_up

        def notification(sender, message_id, *, channel=CHANNEL):
            return json.dumps({'event': 'hottea', 'channel': channel, 'data': json.dumps({
                'kind': 'message.saved', 'conversation_id': chat, 'sender_id': sender, 'message_id': message_id})})

        async def handler(ws):
            nonlocal connections
            connections += 1
            assert ws.request.headers['Origin'] == 'https://api.hottea.chat'
            assert 'Authorization' not in ws.request.headers
            await ws.send(json.dumps({'event': 'pusher:connection_established', 'data': '{"socket_id":"123.456"}'}))
            assert json.loads(await ws.recv()) == {'event': 'pusher:subscribe', 'data': {'channel': CHANNEL, 'auth': 'app:signature'}}
            await ws.send(json.dumps({'event': 'pusher_internal:subscription_succeeded', 'channel': CHANNEL, 'data': '{}'}))
            if connections == 1:
                await ready.wait()
                assert not handled
                message = s.msg(chat, 1, 'Realtime wakeup')
                await ws.send(notification(s.alice, message, channel='wrong'))
                await ws.send(notification(s.me, str(uuid4())))
                await ws.send(notification(s.other, str(uuid4())))
                await ws.send(notification(s.alice, message))
                await ws.send(notification(s.alice, message))
                await ws.send('{"event":"pusher:ping","data":{}}')
                assert json.loads(await ws.recv())['event'] == 'pusher:pong'
                await first_ingress.wait()
            else:
                await second_ingress.wait()
            await ws.close()
            disconnected.set()

        try:
            async with serve(handler, '127.0.0.1', 0, origins=['https://api.hottea.chat']) as server:
                port = server.sockets[0].getsockname()[1]
                for iteration in range(2):
                    if iteration:
                        s.msg(chat, 2, 'Saved while disconnected')
                    async with connect(f'ws://127.0.0.1:{port}', origin='https://api.hottea.chat') as ws:
                        await realtime.subscribe(ws, CHANNEL, auth)
                        with pytest.raises(ConnectionClosed):
                            await a._socket_sync(ws, CHANNEL)
                    if not iteration:
                        assert [path for method, path in s.calls if path.endswith('/messages')].count(f'/v1/conversations/{chat}/messages') == 2
            assert handled == ['Realtime wakeup', 'Saved while disconnected']
            assert auth.await_count == 2
            auth.assert_awaited_with('POST', '/broadcasting/auth', json={'socket_id': '123.456', 'channel_name': CHANNEL})
        finally:
            a.db.close()
            await a.client.aclose()

    asyncio.run(asyncio.wait_for(routine(), 5))


def test_bad_discovery_falls_back_to_history(scenario):
    s = scenario

    async def routine():
        a = s.adapter()
        a._running = True
        a.interval = 0
        a._request = AsyncMock(return_value={'websocket_url': 'ws://127.0.0.1:8081/app/key',
                                            'websocket_origin': 'https://api.hottea.chat', 'channel_name': CHANNEL})

        async def catch_up():
            a._running = False
        a._catch_up = AsyncMock(side_effect=catch_up)
        try:
            await a._receive()
            a._request.assert_awaited_once_with('GET', '/realtime')
            a._catch_up.assert_awaited_once()
        finally:
            a.db.close()
            await a.client.aclose()

    asyncio.run(asyncio.wait_for(routine(), 3))
