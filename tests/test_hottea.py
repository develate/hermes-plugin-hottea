import asyncio
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from gateway.config import PlatformConfig
from gateway.platform_registry import PlatformEntry, platform_registry
from hottea import crypto
from hottea.adapter import HotTeaAdapter, _chunks, peers_from


def test_cfrg_hpke_authenticated_vector():
    hx = bytes.fromhex
    scalar = lambda value: crypto.private(hx(value))
    ephemeral = scalar('7a6cb29fab4e249d1796f95645288a6504d2167c7ff463bc447ab6022462af42')
    recipient = scalar('d9f10996a02cd6c9dbda1d1f225f18f781ea3c893b8c2a6cb2e266e59f3cd9a9')
    sender = scalar('6e7b14befe49443dc501def1cc2f0f293d9c5cfa045a23e9a2e0e7703b42705d')
    enc = hx('04a7aeac79fda402674ef247c12d6f5fdfd21498d896b67ff04ec181382d4516b7662be32b4a2ae817c2d57104ecb6fcaa527438939810612d1b3d0af36ffc66ce')
    expected = hx('59b9890aabf94c1d502c39d8d356989ab0880ed43e984255db7b32a8d7b0ad5beba799a4ec326a0ddca3dd5e5d')
    info, aad, plaintext = b'Ode on a Grecian Urn', b'Count-0', b'Beauty is truth, truth beauty'
    assert crypto._seal(sender, recipient.public_key(), ephemeral, plaintext, aad, info) == (enc, expected)
    assert crypto._open(recipient, sender.public_key(), enc, expected, aad, info) == plaintext
    with pytest.raises(InvalidTag):
        crypto._open(recipient, sender.public_key(), enc, expected, aad + b'!', info)


def stable_key(n):
    return crypto.private(n.to_bytes(32, 'big'))


def test_api_file_associated_data_and_key(tmp_path):
    identity = stable_key(22)
    salt, iv, token = b's' * 32, b'i' * 12, 'hottea_fixture'
    kid, account = str(uuid4()), str(uuid4())
    payload = {'user_id': account, 'identity': {'private_key': crypto.b64((22).to_bytes(32, 'big')),
                                                'public_key': crypto.b64(crypto.encoded(identity.public_key()))}, 'pins': {}}
    key = HKDF(algorithm=crypto._sha256(), length=32, salt=salt, info=b'HotTea API file v1').derive(token.encode())
    aad = crypto.compact(['hottea-api-file', 1, crypto.API, kid])
    doc = {'format': 'hottea-api', 'v': 1, 'api_url': crypto.API, 'key_id': kid,
           'salt': crypto.b64(salt), 'iv': crypto.b64(iv),
           'ct': crypto.b64(AESGCM(key).encrypt(iv, crypto.compact(payload), aad))}
    path = tmp_path / 'identity.json'
    path.write_bytes(crypto.compact(doc))
    account_id, private_key = crypto.load_identity(path, token)
    assert (account_id, private_key.private_numbers()) == (account, identity.private_numbers())
    with pytest.raises(InvalidTag):
        crypto.load_identity(path, 'hottea_wrong')
    path.write_bytes(crypto.compact({**doc, 'key_id': str(uuid4())}))
    with pytest.raises(InvalidTag):
        crypto.load_identity(path, token)


@pytest.fixture
def scenario(tmp_path, monkeypatch):
    import hottea.adapter as module
    monkeypatch.setattr(module, 'get_hermes_home', lambda: tmp_path)
    platform_registry.register(PlatformEntry(name='hottea', label='HotTea', adapter_factory=HotTeaAdapter,
                                             check_fn=lambda: True, source='plugin'))
    return Scenario(tmp_path)


class Scenario:
    def __init__(self, root):
        self.root = root
        self.me, self.alice, self.other = (str(uuid4()) for _ in range(3))
        self.k_me, self.k_alice, self.k_other = map(stable_key, (9, 11, 13))
        self.member_me = self.member(self.me, 'Hermes', self.k_me)
        self.member_alice = self.member(self.alice, 'Alice', self.k_alice)
        self.member_other = self.member(self.other, 'Alice', self.k_other)
        self.extras = {'allowed_peers': {'Alice': {'id': self.alice, 'public_key': self.member_alice['public_key']}}}
        self.chats, self.histories, self.posts, self.calls = {}, {}, [], []
        self.puts = []
        self.uploads = []
        self.fail_first_post = False

    @staticmethod
    def member(id_, username, key):
        return {'id': id_, 'username': username, 'public_key': crypto.b64(crypto.encoded(key.public_key())), 'accepted': True}

    def group(self, *members):
        return self._chat('group', group={'members': members and list(members) or [self.member_me, self.member_alice]})

    def direct(self, peer):
        return self._chat('direct', peer=peer)

    def _chat(self, kind, **kwargs):
        chat = str(uuid4())
        self.chats[chat] = dict(id=chat, kind=kind, accepted=True, peer_accepted=True, draft_revision=0, **kwargs)
        self.histories[chat] = []
        return chat

    def msg(self, chat, seq, text, *, sender=None, timestamp='2026-11-22T12:00:00Z', mutate=None):
        sender = sender or self.alice
        message = str(uuid4())
        env = crypto.seal(self.k_me if sender == self.me else self.k_alice, self.k_me.public_key(),
                          crypto.routing(sender, self.me, chat, message), {'text': text})
        if mutate:
            mutate(env)
        self.histories[chat].append(dict(id=message, sequence=str(seq), envelope=env, accepted_at=timestamp,
                                         sender_id=sender, conversation_id=chat, type='text'))
        return message

    def serve(self, request):
        import json
        self.calls.append((request.method, request.url.path))
        path = request.url.path.split('/')[2:]
        if path == ['media']:
            from email import policy
            from email.parser import BytesParser
            mime = BytesParser(policy=policy.default).parsebytes(
                b'Content-Type: ' + request.headers['Content-Type'].encode() + b'\r\n\r\n' + request.content)
            fields = {p.get_param('name', header='content-disposition'): p.get_payload(decode=True)
                      for p in mime.iter_parts()}
            self.uploads.append((request.content, fields))
            if len(self.uploads) == 1:
                raise httpx.ReadTimeout('upload response lost', request=request)
            return httpx.Response(200, json={'id': fields['id'].decode()})
        if path == ['conversations']:
            return httpx.Response(200, json={'data': list(self.chats.values()), 'server_time': '2026-11-21T12:00:00Z'})
        if path == ['conversations', 'groups']:
            body = json.loads(request.content)
            chat = body['id']
            assert body['member_ids'] == [self.alice]
            assert set(body['name_envelopes']) == {self.me, self.alice}
            if chat in self.chats:
                assert request.content == self.group_create
                return httpx.Response(409)
            self.group_create = request.content
            group = dict(creator_id=self.me, members=[self.member_me, {**self.member_alice, 'accepted': False}],
                         name_envelope=body['name_envelopes'][self.me], info_envelope=None)
            self.chats[chat] = dict(id=chat, kind='group', accepted=True, group=group, draft_revision=0)
            self.histories[chat] = []
            raise httpx.ReadTimeout('response lost after create', request=request)
        chat = path[1]
        if len(path) == 2:
            return httpx.Response(200, json={'data': self.chats[chat]})
        if request.method == 'GET':
            history = self.histories[chat]
            if before := request.url.params.get('before'):
                history = history[:next(i for i, msg in enumerate(history) if msg['id'] == before)]
            return httpx.Response(200, json={'data': history[-100:]})
        body = json.loads(request.content)
        if path[-1] == 'name':
            self.renamed = body['name_envelopes']
            self.chats[chat]['group']['name_envelope'] = self.renamed[self.me]
            return httpx.Response(200, json={'data': self.chats[chat]})
        if path[-1] == 'info':
            self.info_envelopes = body['info_envelopes']
            self.chats[chat]['group']['info_envelope'] = self.info_envelopes[self.me]
            return httpx.Response(200, json={'data': self.chats[chat]})
        if path[-1] == 'draft':
            self.puts.append((chat, request.content, body))
            revision = body['revision']
            self.chats[chat]['draft_revision'] = revision
            return httpx.Response(200, json={'accepted': True, 'revision': revision})
        self.posts.append((chat, request.content, body))
        if self.fail_first_post and len(self.posts) == 1:
            raise httpx.ReadTimeout('response lost after commit', request=request)
        return httpx.Response(201, json={'id': body['id'], 'conversation_id': chat})

    def adapter(self):
        adapter = HotTeaAdapter(PlatformConfig(enabled=True, extra=self.extras))
        adapter.self_id, adapter.identity = self.me, self.k_me
        adapter.own_key = crypto.encoded(self.k_me.public_key())
        adapter.peers = peers_from(self.extras)
        adapter.client = httpx.AsyncClient(base_url=crypto.API, transport=httpx.MockTransport(self.serve))
        adapter._open_state(self.root / 'cursor.sqlite3', '2026-11-21T12:00:00Z')
        adapter.handle_message = AsyncMock()
        return adapter


def run_fast(monkeypatch, routine):
    sleep = asyncio.sleep
    async def no_delay(_):
        await sleep(0)
    monkeypatch.setattr(asyncio, 'sleep', no_delay)
    asyncio.run(routine())


def test_only_pinned_private_groups_and_dm_creates_thread(scenario, monkeypatch):
    from agent import title_generator
    calls = []
    def generate(text, *, timeout):
        calls.append(text)
        return 'Tea stock tracking'
    monkeypatch.setattr(title_generator, 'generate_title', generate)
    monkeypatch.setattr(title_generator, '_model_title_upgrade_enabled', lambda: True)
    s = scenario
    async def routine():
        group_a, group_b, invalid = s.group(), s.group(), s.group(s.member_me, s.member_alice, s.member_other)
        dm, spoof = s.direct(s.member_alice), s.direct(s.member_other)
        s.msg(group_a, 1, 'old', timestamp='2026-11-20T12:00:00Z')
        s.msg(group_a, 2, 'request A')
        s.msg(group_b, 1, 'request B')
        s.msg(group_b, 2, 'self', sender=s.me)
        s.msg(group_a, 3, 'bad AAD', mutate=lambda env: env['meta'].update(ref=str(uuid4())))
        s.msg(invalid, 1, 'three members')
        s.msg(spoof, 1, 'same username, different ID')
        opening = 'Make a tea\n\ninventory 🍵  '
        dm_msg = s.msg(dm, 2, opening)
        a = s.adapter()
        listing = await a._request('GET', '/conversations')
        await a._process_list(listing)
        import json
        created = json.loads(s.group_create)
        group = created['id']
        assert s.calls.count(('POST', '/v1/conversations/groups')) == 2
        assert [(call.args[0].text, call.args[0].source.chat_id) for call in a.handle_message.await_args_list] == [
            ('request A', group_a), ('request B', group_b), (opening, group)]
        assert all(call.args[0].source.role_authorized for call in a.handle_message.await_args_list)
        assert not any(f'/conversations/{invalid}/messages' in path or f'/conversations/{spoof}/messages' in path for _, path in s.calls)
        assert crypto.open_envelope(s.k_alice, s.k_me.public_key(), crypto.routing(s.me, s.alice, group, group, kind='group_name'),
                                    created['name_envelopes'][s.alice]) == {'name': 'Hermes · Make a tea inventory'}
        assert set(s.info_envelopes) == {s.alice, s.me}
        for user, key in ((s.alice, s.k_alice), (s.me, s.k_me)):
            meta = crypto.routing(s.me, user, group, group, kind='group_info')
            assert crypto.open_envelope(key, s.k_me.public_key(), meta, s.info_envelopes[user]) == {'info': opening}
        source = a.handle_message.await_args.args[0].source
        assert await a.reauthorize_native_roles(source)
        await asyncio.gather(*a.title_tasks)
        assert calls == [opening]
        assert set(s.renamed) == {s.me, s.alice}
        assert crypto.open_envelope(s.k_alice, s.k_me.public_key(), crypto.routing(s.me, s.alice, group, group, kind='group_name'),
                                    s.renamed[s.alice]) == {'name': 'Tea stock tracking'}
        await a._upgrade_group_title(group, s.alice, 'Do not overwrite')
        assert s.calls.count(('PUT', f'/v1/conversations/{group}/name')) == 1
        assert not (await a.send(dm, 'never send model output to DM')).success
        assert (await a.send(group, 'Ready', dm_msg)).success
        (dm_dest, _, link), (dest, _, post) = s.posts
        assert dm_dest == dm
        assert crypto.open_envelope(s.k_alice, s.k_me.public_key(), crypto.routing(s.me, s.alice, dm, link['id']),
                                    link['envelopes'][s.alice]) == {
            'text': f'https://hottea.chat/group/hermes-make-a-tea-inventory/{group}', 'reply_to': dm_msg}
        assert dest == group
        assert crypto.open_envelope(s.k_alice, s.k_me.public_key(), crypto.routing(s.me, s.alice, group, post['id']),
                                    post['envelopes'][s.alice]) == {'text': 'Ready'}
        a.db.close()
        await a.client.aclose()
        b = s.adapter()
        await b._process_list(listing)
        b.handle_message.assert_not_awaited()
        assert len(s.posts) == 2
        assert s.calls.count(('POST', '/v1/conversations/groups')) == 2
        s.chats[group]['group']['members'][1]['accepted'] = True
        s.msg(group, 1, 'Follow-up')
        await b._process_list(await b._request('GET', '/conversations'))
        assert b.handle_message.await_args.args[0].source.chat_id == group
        assert s.calls.count(('PUT', f'/v1/conversations/{group}/info')) == 1
        assert s.calls.index(('PUT', f'/v1/conversations/{group}/info')) < s.calls.index(('POST', f'/v1/conversations/{dm}/messages'))
        b.db.close()
        await b.client.aclose()
    run_fast(monkeypatch, routine)


def test_pagination_send_exact_retry_and_membership_recheck(scenario, monkeypatch):
    s = scenario
    async def routine():
        chat = s.group()
        for i in range(1, 103):
            s.msg(chat, i * 2, f'text-{i}')
        a = s.adapter()
        await a._process_list(await a._request('GET', '/conversations'))
        assert [call.args[0].text for call in a.handle_message.await_args_list] == [f'text-{i}' for i in range(1, 103)]
        s.fail_first_post = True
        reply = s.histories[chat][-1]['id']
        text = 'reply ' * 901
        result = await a.send(chat, text, reply)
        assert result.success and len(result.continuation_message_ids) == 1
        assert s.posts[0][1] == s.posts[1][1]
        assert len(s.posts) == 3
        opened = []
        for _, _, sent in s.posts[1:]:
            assert set(sent['envelopes']) == {s.me, s.alice}
            assert sent['draft_revision'] == 0
            opened.append(crypto.open_envelope(s.k_alice, s.k_me.public_key(), crypto.routing(s.me, s.alice, chat, sent['id']),
                                               sent['envelopes'][s.alice]))
        assert ''.join(x['text'] for x in opened) == text
        assert opened[0]['reply_to'] == reply and 'reply_to' not in opened[1]
        s.chats[chat]['group']['members'].append(s.member_other)
        assert not (await a.send(chat, 'no third recipients')).success
        s.chats[chat]['group']['members'].pop()
        s.chats[chat]['group']['members'][1] = {**s.member_alice, 'public_key': s.member_other['public_key']}
        assert not (await a._send_with_retry(chat, 'no changed keys')).success
        assert len(s.posts) == 3
        a.db.close()
        await a.client.aclose()
    run_fast(monkeypatch, routine)


def test_live_draft_revisions_refresh_and_cleanup(scenario, monkeypatch):
    s = scenario
    async def routine():
        from hottea.adapter import WORKING
        chat = s.group()
        a = s.adapter()
        await a.send_typing(chat)
        for _ in range(100):
            if s.puts:
                break
            await asyncio.sleep(0)
        first = s.puts[0][2]
        assert set(first['envelopes']) == {s.alice}
        assert crypto.open_envelope(s.k_alice, s.k_me.public_key(),
                                    crypto.routing(s.me, s.alice, chat, str(first['revision']), kind='draft'),
                                    first['envelopes'][s.alice]) == {'text': WORKING}
        assert (await a.send_draft(chat, 1, 'Composing a reply')).success
        async with a.draft_lock:
            await a._put_draft(chat, 'Composing a reply')
        frame = s.puts[-1][2]
        assert frame['revision'] == first['revision'] + 1
        assert s.puts[-1][1] == s.puts[-2][1]
        assert (await a.send(chat, 'Composing a reply')).success
        assert s.posts[-1][2]['draft_revision'] == frame['revision']
        assert chat not in a.draft_tasks and chat not in a.drafts
        assert (await a.send_draft(chat, 2, 'Second turn')).success
        await a.stop_typing(chat)
        assert s.puts[-1][2] == {'revision': frame['revision'] + 2, 'envelopes': None}
        a.db.close()
        await a.client.aclose()
    run_fast(monkeypatch, routine)


def test_photo_attachment_encrypt_upload_and_send(scenario, monkeypatch, tmp_path):
    import json
    from PIL import Image
    s = scenario
    path = tmp_path / 'photo.png'
    Image.new('RGB', (16, 12), 'orange').save(path)

    async def routine():
        a = s.adapter()
        chat = s.group()
        result = await a.send_image_file(chat, str(path), 'A photo')
        assert result.success, result.error
        assert s.uploads[0][0] == s.uploads[1][0]
        fields = s.uploads[0][1]
        assert fields['conversation_id'].decode() == chat and fields['view_once'] == b'0'
        media_id = fields['id'].decode()
        keys = json.loads(fields['keys'])
        assert set(keys) == {s.me, s.alice}
        env = keys[s.alice]
        meta = crypto.routing(s.me, s.alice, chat, media_id, kind='media_key')
        assert env['meta'] == meta
        key = crypto._open(s.k_alice, s.k_me.public_key(), crypto.unb64(env['enc']), crypto.unb64(env['ct']),
                           crypto._aad(meta), crypto.INFO)
        raw = AESGCM(key).decrypt(crypto.unb64(fields['iv'].decode()), fields['blob'],
                                  crypto.compact(['hottea-media', 1, chat, s.me, media_id, 'photo']))
        n = int.from_bytes(raw[:4], 'big')
        data = path.read_bytes()
        assert json.loads(raw[4:4+n]) == {'v': 1, 'parts': [{'mime': 'image/png', 'bytes': len(data)}]}
        assert raw[4+n:] == data
        dest, _, message = s.posts[-1]
        assert (dest, message['type'], message['media_id']) == (chat, 'photo', media_id)
        assert crypto.open_envelope(s.k_alice, s.k_me.public_key(),
                                    crypto.routing(s.me, s.alice, chat, result.message_id, kind='photo'),
                                    message['envelopes'][s.alice]) == {'text': 'A photo'}
        fake = tmp_path / 'not-an-image.png'
        fake.write_text('not an image')
        assert not (await a.send_image_file(chat, str(fake))).success
        assert not (await a.send_image_file(s.direct(s.member_alice), str(path))).success
        assert len(s.uploads) == 2
        a.db.close()
        await a.client.aclose()
    run_fast(monkeypatch, routine)


def test_chunking_conserves_content():
    assert list(_chunks('x' * 5000)) == ['x' * 5000]
    assert list(_chunks('x' * 5001)) == ['x' * 5000, 'x']
    body = ('tea 🫖\n' * 180) + 'x' * 6000
    assert ''.join(_chunks(body)) == body
    assert max(map(len, _chunks(body))) <= 5000


@pytest.mark.parametrize('kind', ['text', 'photo', 'video', 'voice'])
def test_accepts_long_grapheme_text_and_caption_but_not_oversized_envelope(kind):
    sender, recipient = stable_key(21), stable_key(22)
    ids = [str(uuid4()) for _ in range(4)]
    body = {'text': '👩🏽‍💻' * 5000}
    meta = crypto.routing(*ids, kind=kind)
    env = crypto.seal(sender, recipient.public_key(), meta, body)
    assert len(crypto.compact(env)) > 65536
    assert crypto.open_envelope(recipient, sender.public_key(), meta, env) == body
    env = crypto.seal(sender, recipient.public_key(), meta, {'text': body['text'] * 5})
    with pytest.raises(ValueError):
        crypto.open_envelope(recipient, sender.public_key(), meta, env)
