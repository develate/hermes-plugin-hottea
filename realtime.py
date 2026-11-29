"""HotTea's API-key Pusher subscription; frames only signal history changes."""
import asyncio
import ipaddress
import json
import re
from urllib.parse import urlsplit

from websockets.asyncio.client import connect


class RealtimeError(Exception):
    pass


def subscription(settings):
    url, origin, channel = (settings[k] for k in ('websocket_url', 'websocket_origin', 'channel_name'))
    parsed = urlsplit(url)
    host = parsed.hostname or ''
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise RealtimeError('Discovery returned an IP address instead of a public WSS host')
    if (parsed.scheme != 'wss' or '.' not in host or host.endswith(('.localhost', '.local', '.internal'))
            or parsed.username is not None or parsed.password is not None or parsed.fragment):
        raise RealtimeError('Discovery did not advertise a public WSS URL')
    origin_url = urlsplit(origin)
    if (origin_url.scheme != 'https' or not origin_url.hostname or origin_url.username is not None
            or origin_url.path or origin_url.query or origin_url.fragment):
        raise RealtimeError('Invalid HotTea WebSocket origin')
    if not re.fullmatch(r'private-api-key\.[A-Za-z0-9_-]{1,100}', channel):
        raise RealtimeError('Invalid HotTea private channel')
    return url, origin, channel


async def frame(ws):
    while True:
        raw = await ws.recv()
        try:
            message = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if not isinstance(message, dict):
            continue
        event = message.get('event')
        if event == 'pusher:ping':
            await ws.send('{"event":"pusher:pong","data":{}}')
            continue
        if event in ('pusher:error', 'pusher:subscription_error', 'pusher_internal:subscription_error'):
            raise RealtimeError('HotTea rejected the WebSocket subscription')
        return message


def frame_data(message):
    value = message.get('data')
    try:
        value = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


async def subscribe(ws, channel, request):
    opened = await asyncio.wait_for(frame(ws), 10)
    socket_id = frame_data(opened).get('socket_id')
    if opened.get('event') != 'pusher:connection_established' or not isinstance(socket_id, str) or not re.fullmatch(r'\d+\.\d+', socket_id):
        raise RealtimeError('Missing HotTea socket ID')
    signature = (await request('POST', '/broadcasting/auth', json={'socket_id': socket_id, 'channel_name': channel})).get('auth')
    if not isinstance(signature, str) or not signature:
        raise RealtimeError('Missing HotTea subscription authorization')
    await ws.send(json.dumps({'event': 'pusher:subscribe', 'data': {'channel': channel, 'auth': signature}}))
    ready = await asyncio.wait_for(frame(ws), 10)
    if ready.get('event') != 'pusher_internal:subscription_succeeded' or ready.get('channel') != channel:
        raise RealtimeError('HotTea did not confirm the requested channel')
