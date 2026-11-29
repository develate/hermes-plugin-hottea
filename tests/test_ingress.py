import sys
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from gateway import session_ingress_context as ingress
from test_hottea import run_fast, scenario


def test_durable_ingress_rechecks_pinned_private_group(scenario, monkeypatch):
    s = scenario

    async def routine():
        chat = s.group()
        a = s.adapter()
        runner = Mock()
        runner._adapter_for_source.return_value = a
        runner._is_user_authorized_for_source.return_value = False
        monkeypatch.setattr(ingress, 'restore_provenance', lambda *_: None)
        monkeypatch.setitem(sys.modules, 'gateway.run', SimpleNamespace(_profile_runtime_scope=lambda _: nullcontext()))
        provenance = {'transport_home': str(s.root)}
        s.msg(chat, 1, 'request')
        await a._process_list(await a._request('GET', '/conversations'))
        source = a.handle_message.await_args.args[0].source
        assert await ingress.reauthorize_roles(runner, source, provenance) is True
        s.chats[chat]['group']['members'].append(s.member_other)
        import pytest
        with pytest.raises(ingress.AuthorityRefusal, match='permission_denied'):
            await ingress.reauthorize_roles(runner, source, provenance)
        s.chats[chat]['group']['members'].pop()
        s.chats[chat]['group']['members'][1] = {**s.member_alice, 'public_key': s.member_other['public_key']}
        with pytest.raises(ingress.AuthorityRefusal, match='permission_denied'):
            await ingress.reauthorize_roles(runner, source, provenance)
        a.db.close()
        await a.client.aclose()

    run_fast(monkeypatch, routine)
