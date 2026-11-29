"""Native HotTea decisions. Aggregate votes are never command authorization."""
import asyncio
import json
import logging
from uuid import uuid4

import httpx
from gateway.platforms.base import SendResult

from .crypto import compact, routing, seal

log = logging.getLogger(__name__)
OTHER = 'Other — type my answer'
POLL_INTERVAL = 8
MAX_ACTIVE_POLLS = 4  # Leave headroom in HotTea's shared HTTP budget.


def ballot(poll, count, multiple):
    """Return the sole non-Hermes ballot, or None for ambiguous/inconsistent counts."""
    counts = poll.get('counts')
    voters = poll.get('voter_count')
    if (type(voters) is not int or voters != 1 or poll.get('my_vote') != []
            or poll.get('multiple') is not multiple or poll.get('option_count') != count
            or not isinstance(counts, list) or len(counts) != count
            or any(type(item) is not int or item not in (0, 1) for item in counts)):
        return None
    selected = [i for i, votes in enumerate(counts) if votes]
    return selected if len(selected) == 1 or (multiple and selected) else None


class DecisionPolls:
    async def _create_decision_poll(self, chat, question, choices, *, multiple=False):
        _, kind, peer, pin = await self._detail(chat, outgoing=True)
        if kind != 'group' or not 2 <= len(choices) <= 10 or not question.strip() or any(not item.strip() for item in choices):
            raise ValueError('Expected an authorized private group and valid poll choices')
        poll_id = str(uuid4())
        path = f'/conversations/{chat}/polls/{poll_id}'
        body = {'question': question, 'options': list(choices)}
        envelopes = {recipient: seal(self.identity, key, routing(self.self_id, recipient, chat, poll_id, kind='poll'), body)
                     for recipient, key in ((self.self_id, self.identity.public_key()), (peer, pin[2]))}
        if any(len(compact(item)) > 16 * 1024 for item in envelopes.values()):
            raise ValueError('Decision exceeds the HotTea poll size limit')
        payload = compact({'id': poll_id, 'multiple': multiple, 'option_count': len(choices), 'envelopes': envelopes})
        await self._request('POST', f'/conversations/{chat}/polls', content=payload,
                            headers={'Content-Type': 'application/json'})
        saved = (await self._request('GET', path))['data']
        if not self._valid_decision_poll(saved, chat, poll_id, len(choices), multiple) or saved.get('envelope') != envelopes[self.self_id]:
            raise ValueError('HotTea poll could not be verified')
        return path, poll_id, peer

    def _valid_decision_poll(self, poll, chat, poll_id, count, multiple):
        return (poll.get('id') == poll_id and poll.get('conversation_id') == chat
                and poll.get('creator_id') == self.self_id and poll.get('multiple') is multiple
                and poll.get('option_count') == count)

    async def _send_exec_approval_prompt(self, prompt):
        # Keep the normal, sender-authenticated gateway command as the only approval channel.
        # A poll exposes totals, not a verifiable voter identity. Never promote an aggregate
        # vote to an exec decision or fabricate a user's /approve event.
        approve = any(choice == 'once' for _, choice, _ in prompt.actions)
        instructions = ("To confirm, send /approve or /deny in this group. A vote does not execute a command."
                        if approve else "Send /deny to decline. A vote does not execute a command.")
        text = await self.send(prompt.chat_id, f'{prompt.text}\n\n{instructions}', metadata=prompt.metadata)
        if text.success and approve and prompt.request_id and len(self.decision_tasks) < MAX_ACTIVE_POLLS:
            key = 'approval:' + prompt.request_id
            if key not in self.decision_tasks:
                self._start_decision_task(key, self._show_approval_poll(prompt))
        return text

    async def _show_approval_poll(self, prompt):
        try:
            question = 'Run this command?\n' + prompt.command if len(prompt.command) <= 300 else 'Run the command shown above?'
            path, _, _ = await self._create_decision_poll(prompt.chat_id, question,
                                                          ['Approve once (/approve)', 'Deny (/deny)'])
            await self._retire_approval_poll(prompt, path)
        except (self._api_error_type, httpx.TransportError, ValueError, KeyError, TypeError):
            log.debug('HotTea approval poll unavailable; text instructions delivered')

    async def _retire_approval_poll(self, prompt, path):
        from tools.approval import list_gateway_approvals

        try:
            while any(row.get('request_id') == prompt.request_id for row in list_gateway_approvals(prompt.session_key)):
                await asyncio.sleep(POLL_INTERVAL)
        finally:
            await self._delete_decision_poll(path)

    async def send_clarify(self, chat_id, question, choices, clarify_id, session_key, metadata=None):
        from tools.clarify_gateway import get_pending

        pending = get_pending(clarify_id)
        if (choices and 1 <= len(choices) <= 9 and pending and pending.session_key == session_key
                and clarify_id not in self.decision_tasks and len(self.decision_tasks) < MAX_ACTIVE_POLLS):
            options = [str(choice) for choice in choices] + [OTHER]
            try:
                path, poll_id, peer = await self._create_decision_poll(chat_id, question, options, multiple=pending.multi_select)
                self._start_decision_task(clarify_id, self._watch_clarify_poll(chat_id, path, poll_id, peer, pending, options))
                return SendResult(success=True, message_id=poll_id)
            except (self._api_error_type, httpx.TransportError, ValueError, KeyError, TypeError):
                log.debug('HotTea clarification poll unavailable; using text')
        return await super().send_clarify(chat_id, question, choices, clarify_id, session_key, metadata)

    def _start_decision_task(self, key, coro):
        task = asyncio.create_task(coro, name='hottea-decision')
        self.decision_tasks[key] = task
        task.add_done_callback(lambda done: self.decision_tasks.pop(key, None) if self.decision_tasks.get(key) is done else None)

    async def _watch_clarify_poll(self, chat, path, poll_id, peer, pending, options):
        from gateway.approval_actor import clarify_refusal
        from tools.clarify_gateway import get_pending, mark_awaiting_text, resolve_gateway_clarify
        from tools.clarify_tool import strip_recommended

        key = pending.clarify_id
        try:
            while get_pending(key) is pending and not pending.awaiting_text:
                await asyncio.sleep(POLL_INTERVAL)
                if get_pending(key) is not pending or pending.awaiting_text:
                    return
                try:
                    poll = (await self._request('GET', path))['data']
                    if not self._valid_decision_poll(poll, chat, poll_id, len(options), pending.multi_select):
                        break
                    indices = ballot(poll, len(options), pending.multi_select)
                    if not indices:
                        continue
                    summary, (_, kind, actual, _) = await self._details(chat, outgoing=True)
                    if kind != 'group' or actual != peer:
                        return
                    if not any(member['id'] == peer and member.get('accepted') is True
                               for member in summary['group']['members']):
                        continue  # A pending invitee can receive the poll but cannot settle it.
                    if (get_pending(key) is not pending or pending.awaiting_text or clarify_refusal(key, peer)):
                        return
                    if len(options) - 1 in indices:
                        if len(indices) != 1:
                            continue  # "Other" must be selected on its own.
                        mark_awaiting_text(key)
                        await self.send(chat, 'Type your answer in this group.')
                    else:
                        selected = [strip_recommended(options[i]) for i in indices]
                        response = json.dumps(selected, ensure_ascii=False) if pending.multi_select else selected[0]
                        if resolve_gateway_clarify(key, response):
                            await self.send(chat, 'Selected: ' + ', '.join(selected))
                    return
                except self._api_error_type as exc:
                    if exc.status in (401, 403, 404, 410, 422):
                        break
                except httpx.TransportError:
                    continue
                except (ValueError, KeyError, TypeError):
                    break
            if get_pending(key) is pending and not pending.awaiting_text:
                await super().send_clarify(chat, pending.question, pending.choices, key, pending.session_key)
        finally:
            await self._delete_decision_poll(path)

    async def _delete_decision_poll(self, path):
        try:
            await asyncio.wait_for(self._request('DELETE', path), 4)
        except (self._api_error_type, httpx.TransportError, asyncio.TimeoutError, ValueError, TypeError):
            pass  # Polls also expire on HotTea; deletion never changes the Hermes outcome.

    async def retire_clarify_card(self, clarify_id, notice):
        task = self.decision_tasks.get(clarify_id)
        if task and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
