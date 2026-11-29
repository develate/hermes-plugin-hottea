import asyncio
import json
from unittest.mock import AsyncMock
from uuid import uuid4

from gateway.platforms.base import ExecApprovalPrompt
from hottea import crypto, polls
from test_hottea import run_fast, scenario


def mock_poll_api(a, s, chat):
    events, state = [], {}
    request = a._request

    async def call(method, path, **kwargs):
        if '/polls' not in path:
            return await request(method, path, **kwargs)
        events.append(method)
        if method == 'POST':
            data = json.loads(kwargs['content'])
            assert set(data['envelopes']) == {s.alice, s.me}
            n, poll_id = data['option_count'], data['id']
            state.update(id=poll_id, conversation_id=chat, creator_id=s.me, multiple=data['multiple'],
                         option_count=n, envelope=data['envelopes'][s.me], counts=[0] * n, voter_count=0, my_vote=[])
            meta = crypto.routing(s.me, s.alice, chat, poll_id, kind='poll')
            assert crypto.open_envelope(s.k_alice, s.k_me.public_key(), meta, data['envelopes'][s.alice])['question']
        if method == 'DELETE':
            return {'deleted': True}
        return {'data': dict(state)}

    a._request = call
    return events, state


def test_poll_ballot_rejects_self_votes_and_ambiguous_totals():
    data = dict(counts=[1, 0, 1], voter_count=1, multiple=True, option_count=3, my_vote=[])
    assert polls.ballot(data, 3, True) == [0, 2]
    assert polls.ballot({**data, 'my_vote': [0]}, 3, True) is None
    assert polls.ballot({**data, 'voter_count': 2}, 3, True) is None
    assert polls.ballot({**data, 'multiple': False}, 3, False) is None


def test_native_clarify_multiple_choice_resolves_exact_waiter(scenario, monkeypatch):
    from gateway import approval_actor
    from tools import clarify_gateway

    s = scenario
    monkeypatch.setattr(approval_actor, 'clarify_refusal', lambda _key, actor: None if actor == s.alice else 'wrong actor')

    async def routine():
        a = s.adapter()
        origin = s.direct(s.member_alice)
        chat = await a._create_request_group(origin, str(uuid4()), s.alice, a.peers[s.alice], 'Plan tea')
        member = s.chats[chat]['group']['members'][1]
        assert member['accepted'] is False
        events, state = mock_poll_api(a, s, chat)
        key = str(uuid4())
        choices = ['Tea (Recommended)', 'Coffee', 'Water']
        entry = clarify_gateway.register(key, 'session', 'What should I make?', choices, True, authority={})
        try:
            result = await a.send_clarify(chat, entry.question, choices, key, 'session')
            assert result.success and result.message_id == state['id']
            state.update(voter_count=1, counts=[1, 0, 1, 0])
            for _ in range(30):
                if events.count('GET') >= 3:
                    break
                await asyncio.sleep(0)
            assert events.count('GET') >= 3
            assert entry.response is None
            member['accepted'] = True
            await a.decision_tasks[key]
            assert json.loads(entry.response) == ['Tea', 'Water']
            assert events[0] == 'POST' and events[-1] == 'DELETE'
        finally:
            clarify_gateway.wait_for_response(key, 0.001)
            a.db.close()
            await a.client.aclose()

    run_fast(monkeypatch, routine)


def test_approval_poll_never_resolves_from_aggregate_vote(scenario, monkeypatch):
    from tools import approval

    s = scenario
    resolver = AsyncMock()
    monkeypatch.setattr(approval, 'resolve_gateway_approval_card', resolver)
    active = [{'request_id': 'exact-request'}]
    monkeypatch.setattr(approval, 'list_gateway_approvals', lambda session: active if session == 'session' else [])

    async def routine():
        chat = s.group()
        a = s.adapter()
        events, state = mock_poll_api(a, s, chat)
        try:
            prompt = ExecApprovalPrompt(chat, 'session', 'Approval prompt', [('Approve', 'once', ''), ('Deny', 'deny', '')],
                                        'printf test', 'Test', False, request_id='exact-request')
            result = await a._send_exec_approval_prompt(prompt)
            assert result.success
            sent = s.posts[0][2]
            meta = crypto.routing(s.me, s.alice, chat, sent['id'])
            notice = crypto.open_envelope(s.k_alice, s.k_me.public_key(), meta, sent['envelopes'][s.alice])['text']
            assert '/approve' in notice and 'A vote does not execute' in notice
            task = a.decision_tasks['approval:exact-request']
            for _ in range(30):
                if events == ['POST', 'GET']:
                    break
                await asyncio.sleep(0)
            assert events == ['POST', 'GET']
            state.update(voter_count=1, counts=[1, 0])
            await asyncio.sleep(0)
            assert not task.done()
            assert events == ['POST', 'GET']  # No read of the ballot to resolve a command.
            active.clear()
            await task
            assert events == ['POST', 'GET', 'DELETE']
            resolver.assert_not_called()
        finally:
            a.db.close()
            await a.client.aclose()

    run_fast(monkeypatch, routine)
