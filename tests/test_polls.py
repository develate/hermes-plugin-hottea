import asyncio
import json
from uuid import uuid4

import pytest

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
            if path.endswith('/approval'):
                assert data['approval_voter_id'] == s.alice
                state['approval_receipt'] = {'voter_id': s.alice, 'option_indices': []}
            meta = crypto.routing(s.me, s.alice, chat, poll_id, kind='poll')
            body = crypto.open_envelope(s.k_alice, s.k_me.public_key(), meta, data['envelopes'][s.alice])
            assert body['question']
            state['labels'] = body['options']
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


@pytest.mark.parametrize('case,expected', [
    ('approve', 'once'), ('session', 'session'), ('always', 'always'), ('deny', 'deny'),
    ('restricted-deny', 'deny'), ('restricted-forged', None), ('no-always', 'deny'),
    ('counts-only', None), ('wrong-voter', None),
    ('malformed', None), ('stale', None), ('old-server', None), ('disallowed', None), ('left-group', None),
])
def test_approval_poll_requires_authenticated_exact_vote(scenario, monkeypatch, case, expected):
    from tools import approval
    from tools.approval_gateway_wait import _ApprovalEntry

    s = scenario
    session = 'hottea-approval-test'
    wrong_voter = str(uuid4())
    entry = _ApprovalEntry({'request_id': 'exact-request', 'command': 'printf test'})
    entry.authority = {'requester_id': wrong_voter if case == 'disallowed' else s.alice,
                       'approvers': [], 'chat_type': 'group'}

    other = _ApprovalEntry({'request_id': 'other-request'})
    monkeypatch.setitem(approval._gateway_queues, session, [other, entry])

    async def routine():
        chat = s.group()
        a = s.adapter()
        events, state = mock_poll_api(a, s, chat)
        if case == 'old-server':
            request = a._request

            async def old_server(method, path, **kwargs):
                if method == 'POST' and path.endswith('/approval'):
                    raise a._api_error_type(404)
                return await request(method, path, **kwargs)

            a._request = old_server
        try:
            restricted = case.startswith('restricted-')
            result = await a.send_exec_approval(chat, 'printf test', session, request_id='exact-request',
                                                smart_denied=restricted, allow_permanent=case != 'no-always')
            assert result.success
            sent = s.posts[0][2]
            meta = crypto.routing(s.me, s.alice, chat, sent['id'])
            notice = crypto.open_envelope(s.k_alice, s.k_me.public_key(), meta, sent['envelopes'][s.alice])['text']
            assert 'Approval exact-reques' in notice and '/approve or /deny' in notice
            task = a.decision_tasks['approval:exact-request']
            if case == 'old-server':
                await task
                assert events == [] and entry.result is None
                return
            for _ in range(30):
                if events == ['POST', 'GET']:
                    break
                await asyncio.sleep(0)
            assert events == ['POST', 'GET']
            labels = ['Approve once']
            if not restricted:
                labels.append('Approve (Session)')
                if case != 'no-always':
                    labels.append('Approve (Always)')
            assert state['labels'] == labels + ['Deny']
            state.update(voter_count=1, counts=[1] + [0] * len(labels))
            if case == 'wrong-voter':
                state['approval_receipt']['voter_id'] = wrong_voter
            if case == 'stale':
                approval._gateway_queues[session].remove(entry)
            if case == 'left-group':
                s.chats[chat]['group']['members'][1]['accepted'] = False
            if case != 'counts-only':
                index = {'session': 1, 'always': 2, 'deny': 3, 'restricted-deny': 1,
                         'restricted-forged': 2, 'no-always': 2, 'malformed': True}.get(case, 0)
                state['approval_receipt']['option_indices'] = [index]
            else:
                for _ in range(30):
                    if events.count('GET') >= 2:
                        break
                    await asyncio.sleep(0)
                assert events.count('GET') >= 2 and entry.result is None
                approval._gateway_queues[session].remove(entry)
            await task
            assert events[-1] == 'DELETE'
            assert entry.result == expected
            assert other.result is None
        finally:
            a.db.close()
            await a.client.aclose()

    run_fast(monkeypatch, routine)
