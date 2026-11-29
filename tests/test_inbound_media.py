import io
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

from gateway.platforms.base import MessageType

from hottea import crypto
from hottea.adapter import APIError
from test_hottea import run_fast, scenario  # noqa: F401 (pytest fixture)


def png():
    out = io.BytesIO()
    Image.new('RGB', (2, 2)).save(out, 'PNG')
    return out.getvalue()


def message(s, chat, seq, kind, mime, data, caption='', *, package_size=None) -> tuple[dict[str, Any], bytes]:
    message_id, media_id = str(uuid4()), str(uuid4())
    sender, recipient = s.k_alice, s.k_me.public_key()
    text_meta = crypto.routing(s.alice, s.me, chat, message_id, kind=kind)
    key_meta = crypto.routing(s.alice, s.me, chat, media_id, kind='media_key')
    header = json.dumps({'v': 1, 'parts': [{'mime': mime, 'bytes': len(data) if package_size is None else package_size}]}).encode()
    plain = len(header).to_bytes(4, 'big') + header + data
    content_aad = json.dumps(['hottea-media', 1, chat, s.alice, media_id, kind], separators=(',', ':')).encode()
    key, iv = bytes(range(32)), bytes(range(12))
    blob = AESGCM(key).encrypt(iv, plain, content_aad)
    descriptor = {'id': media_id, 'kind': kind, 'view_once': False, 'consumed': False,
                  'bytes': len(blob), 'iv': crypto.b64(iv), 'thumbnail_iv': None,
                  'key': crypto.seal_bytes(sender, recipient, key_meta, key)}
    wire = dict(id=message_id, sequence=str(seq), type=kind, sender_id=s.alice, conversation_id=chat,
                envelope=crypto.seal(sender, recipient, text_meta, {'text': caption}), media=descriptor,
                accepted_at='2026-11-22T12:00:00Z')
    s.histories[chat].append(wire)
    return wire, blob


def attach_transport(s, blobs):
    original = s.serve
    def serve(request):
        if request.method == 'GET' and request.url.path.startswith('/v1/media/'):
            s.calls.append(('GET', request.url.path))
            assert request.headers['accept'] == 'application/octet-stream'
            assert request.headers['accept-encoding'] == 'identity'
            target = blobs[request.url.path.rsplit('/', 1)[1]]
            return target() if callable(target) else httpx.Response(200, content=target)
        return original(request)
    s.serve = serve


@pytest.fixture(autouse=True)
def isolated_media_cache(monkeypatch, tmp_path):
    from gateway.platforms import base
    for name in ('IMAGE_CACHE_DIR', 'AUDIO_CACHE_DIR', 'VIDEO_CACHE_DIR'):
        monkeypatch.setattr(base, name, tmp_path / name)
    monkeypatch.setattr(base, 'get_inbound_media_max_bytes', lambda: 128 * 1024**2)


@pytest.mark.parametrize('kind,mime,ext,data,event_type', [
    ('photo', 'image/png', '.png', png(), MessageType.PHOTO),
    ('video', 'video/mp4', '.mp4', b'\0\0\0\x18ftypmp42\0\0\0\0mp42isom', MessageType.VIDEO),
    ('voice', 'audio/mp4', '.m4a', b'\0\0\0\x18ftypM4A \0\0\0\0M4A isom', MessageType.VOICE),
    ('voice', 'audio/webm', '.webm', b'\x1a\x45\xdf\xa3Example WebM payload', MessageType.VOICE),
    ('voice', 'audio/ogg', '.ogg', b'OggSExample Ogg payload', MessageType.VOICE),
], ids=['photo', 'video', 'voice-mp4', 'voice-webm', 'voice-ogg'])
def test_group_routes_decrypted_media(scenario, monkeypatch, kind, mime, ext, data, event_type):
    s = scenario
    async def routine():
        chat = s.group()
        wire, blob = message(s, chat, 1, kind, mime, data, caption='A caption')
        attach_transport(s, {wire['media']['id']: blob})
        a = s.adapter()
        try:
            await a._catch_up()
            await a._catch_up()
            a.handle_message.assert_awaited_once()
            event = a.handle_message.await_args.args[0]
            assert event.source.chat_id == chat
            assert event.text == 'A caption' and event.message_type == event_type
            assert event.media_types == [mime] and event.media_filenames == [f'hottea-{kind}{ext}']
            path = Path(event.media_urls[0])
            assert path.suffix == ext and path.read_bytes() == data
            assert path.stat().st_mode & 0o077 == 0

        finally:
            await a.disconnect()
    run_fast(monkeypatch, routine)


def test_media_only_dm_opens_private_request(scenario, monkeypatch):
    s = scenario
    async def routine():
        chat = s.direct(s.member_alice)
        wire, blob = message(s, chat, 1, 'photo', 'image/png', png())
        attach_transport(s, {wire['media']['id']: blob})
        a = s.adapter()
        try:
            await a._catch_up()
            await a._catch_up()
            a.handle_message.assert_awaited_once()
            event = a.handle_message.await_args.args[0]
            destination = event.source.chat_id
            assert destination != chat and event.text == '' and event.message_type == MessageType.PHOTO
            assert event.media_urls and not a.title_tasks
            assert a._request_group(destination, s.alice) == (wire['id'],)
            meta = crypto.routing(s.me, s.alice, destination, destination, kind='group_info')
            assert crypto.open_envelope(s.k_alice, s.k_me.public_key(), meta, s.info_envelopes[s.alice]) == {'info': '[Photo]'}
            assert s.posts[0][0] == chat  # thread link goes back to the DM
        finally:
            await a.disconnect()
    run_fast(monkeypatch, routine)


@pytest.mark.parametrize('defect,downloads', [
    ('view_once', False), ('consumed', False), ('hidden', False), ('unapproved', False),
    ('wrong_message_aad', False), ('wrong_key_aad', False), ('over_limit', False),
    ('wrong_ciphertext', True), ('wrong_mime', True), ('bad_part_size', True), ('body_too_long', True),
    ('body_too_short', True), ('redirect', True), ('expired', True),
])
def test_unavailable_or_invalid_media_not_dispatched(scenario, monkeypatch, tmp_path, defect, downloads):
    s = scenario
    async def routine():
        chat = s.direct(s.member_other if defect == 'unapproved' else s.member_alice)
        wire, blob = message(s, chat, 1, 'photo', 'video/mp4' if defect == 'wrong_mime' else 'image/png',
                             png(), package_size=123456 if defect == 'bad_part_size' else None)
        media = wire['media']
        if defect in ('view_once', 'consumed'):
            media[defect] = True
        elif defect == 'hidden':
            wire[defect] = True
        elif defect == 'wrong_message_aad':
            wire['envelope']['meta']['type'] = 'text'
        elif defect == 'wrong_key_aad':
            media['key']['meta']['conversation'] = str(uuid4())
        elif defect == 'over_limit':
            from gateway.platforms import base
            monkeypatch.setattr(base, 'get_inbound_media_max_bytes', lambda: 32)
        elif defect == 'wrong_ciphertext':
            blob = b'\xff' + blob[1:]
        elif defect in ('body_too_long', 'body_too_short'):
            body = blob + b'!' if defect == 'body_too_long' else blob[:-1]
            class Chunks(httpx.AsyncByteStream):
                async def __aiter__(self):
                    yield body[:40]
                    yield body[40:]
            blob = lambda: httpx.Response(200, stream=Chunks())
        elif defect == 'redirect':
            blob = lambda: httpx.Response(302, headers={'Location': 'https://example.invalid/media'})
        elif defect == 'expired':
            blob = lambda: httpx.Response(410)
        attach_transport(s, {media['id']: blob})
        a = s.adapter()
        try:
            await a._catch_up()
            await a._catch_up()
            a.handle_message.assert_not_awaited()
            assert s.calls.count(('GET', f"/v1/media/{media['id']}")) == int(downloads)
            assert not any(path.endswith('/groups') for _, path in s.calls)
            assert list(tmp_path.glob('*_CACHE_DIR/*')) == []
            assert a._cursor(chat) == (0 if defect == 'unapproved' else 1)
        finally:
            await a.disconnect()
    run_fast(monkeypatch, routine)


def test_temporary_download_failure_does_not_checkpoint(scenario, monkeypatch):
    s = scenario
    async def routine():
        chat = s.group()
        wire, blob = message(s, chat, 1, 'photo', 'image/png', png())
        blobs = {wire['media']['id']: lambda: httpx.Response(503)}
        attach_transport(s, blobs)
        a = s.adapter()
        try:
            with pytest.raises(APIError, match='503'):
                await a._catch_up()
            assert a._cursor(chat) == 0
            a.handle_message.assert_not_awaited()
            blobs[wire['media']['id']] = blob
            await a._catch_up()
            assert a._cursor(chat) == 1
            a.handle_message.assert_awaited_once()
        finally:
            await a.disconnect()
    run_fast(monkeypatch, routine)
