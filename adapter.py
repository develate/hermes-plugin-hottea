"""Hermes transport for accepted HotTea conversations via the public v1 API."""
import asyncio
import json
import logging
import math
import re
import sqlite3
import time
import unicodedata
from collections import OrderedDict
from datetime import datetime
from pathlib import Path
from typing import Any, overload
from uuid import UUID, uuid4

import httpx
from cryptography.exceptions import InvalidTag
from websockets.exceptions import WebSocketException

from gateway.config import Platform
from gateway.platforms._shared import get_scoped_secret
from gateway.platforms.base import BasePlatformAdapter, MessageEvent, MessageType, SendResult, cache_image_from_url
from hermes_constants import get_hermes_home

from .crypto import API, ENVELOPE_LIMIT, compact, encoded, load_identity, open_envelope, public, routing, seal, unb64
from . import realtime
from .inbound_media import LABELS, TYPES, decrypt_and_cache, prepare_download
from .polls import DecisionPolls

log = logging.getLogger(__name__)
WORKING = "Hermes is working on your request…"
TEXT_LIMIT = 5000
RECOVERY_INTERVAL = 300


def uid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("Expected canonical UUID")
    return value


def instant(value):
    dt = datetime.fromisoformat(value)
    if dt.utcoffset() is None:
        raise ValueError("Expected time with UTC offset")
    return dt


def peers_from(extra):
    peers = {}
    records = extra.get("allowed_peers")
    if not isinstance(records, dict) or not records:
        raise ValueError("Set platforms.hottea.allowed_peers")
    for name, record in records.items():
        if not isinstance(name, str) or not name or name != name.strip():
            raise ValueError("Expected an exact HotTea username")
        ident = uid(record["id"])
        key = unb64(record["public_key"], 65)
        if ident in peers:
            raise ValueError("Duplicate allowed peer ID")
        peers[ident] = (name, key, public(key))
    return peers


class APIError(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(f"HotTea HTTP {status}")


class HotTeaAdapter(DecisionPolls, BasePlatformAdapter):
    MAX_MESSAGE_LENGTH = TEXT_LIMIT
    _api_error_type = APIError

    def __init__(self, config):
        super().__init__(config, Platform("hottea"))
        self.client = self.task = self.db = None
        self.wire = asyncio.Lock()
        self.sends = asyncio.Lock()
        self.draft_tasks = {}
        self.title_tasks = set()
        self.decision_tasks = {}
        self.drafts = {}
        self.draft_lock = asyncio.Lock()
        self.next_request = self.next_send = 0.0

    async def connect(self, *, is_reconnect=False):
        acquired = False
        try:
            api_key = get_scoped_secret("HOTTEA_API_KEY", "")
            if not api_key:
                raise ValueError("Missing HOTTEA_API_KEY")
            self.peers = peers_from(self.config.extra)
            self.self_id, self.identity = load_identity(self.config.extra["api_file"], api_key)
            uid(self.self_id)
            if self.self_id in self.peers:
                raise ValueError("Hermes account cannot be an allowed peer")
            self.own_key = encoded(self.identity.public_key())
            self.interval = float(self.config.extra.get("poll_seconds", 15))
            if not math.isfinite(self.interval) or self.interval < 5:
                raise ValueError("poll_seconds must be at least 5")
            acquired = self._acquire_platform_lock("hottea-account", self.self_id, "HotTea account")
            if not acquired:
                return False
            self.client = httpx.AsyncClient(base_url=API, timeout=15, follow_redirects=False,
                                            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"})
            first = await self._request("GET", "/conversations")
            self._open_state(get_hermes_home() / "hottea" / f"{self.self_id}.sqlite3", first["server_time"])
            self._mark_connected()
            self.task = asyncio.create_task(self._receive(), name="hottea-receive")
            return True
        except APIError as exc:
            self._set_fatal_error("hottea_http", str(exc), retryable=exc.status == 429 or exc.status >= 500)
        except httpx.TransportError:
            self._set_fatal_error("hottea_transport", "HotTea API unavailable", retryable=True)
        except (OSError, ValueError, TypeError, KeyError, InvalidTag, sqlite3.Error):
            self._set_fatal_error("hottea_setup", "Check HotTea API key, API file, allowlist and adapter state", retryable=False)
        if acquired:
            await self.disconnect()
        return False

    async def disconnect(self):
        task, self.task = self.task, None
        if task and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        titles = list(self.title_tasks)
        for task in titles:
            task.cancel()
        await asyncio.gather(*titles, return_exceptions=True)
        decisions = list(self.decision_tasks.values())
        for task in decisions:
            task.cancel()
        await asyncio.gather(*decisions, return_exceptions=True)
        drafts = list(self.draft_tasks.values())
        for task in drafts:
            task.cancel()
        await asyncio.gather(*drafts, return_exceptions=True)
        await asyncio.gather(*(self.stop_typing(chat) for chat in list(self.drafts)))

        if self.client:
            client, self.client = self.client, None
            await client.aclose()
        if self.db:
            self.db.close()
            self.db = None
        self._release_platform_lock()
        self._mark_disconnected()

    def _open_state(self, path, server_time):
        instant(server_time)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(path)
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS baseline (id INTEGER PRIMARY KEY, at TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS cursor (chat TEXT PRIMARY KEY, seq TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS requests (chat TEXT PRIMARY KEY, origin TEXT NOT NULL, "
                            "message TEXT NOT NULL, peer TEXT NOT NULL, payload BLOB NOT NULL, "
                            "UNIQUE(origin,message))")
            self.db.execute("INSERT OR IGNORE INTO baseline VALUES (1, ?)", (server_time,))
        self.baseline = instant(self.db.execute("SELECT at FROM baseline WHERE id=1").fetchone()[0])

    def _cursor(self, chat):
        row = self.db.execute("SELECT seq FROM cursor WHERE chat=?", (chat,)).fetchone()
        return int(row[0]) if row else 0

    def _advance(self, chat, seq):
        with self.db:
            self.db.execute("INSERT INTO cursor VALUES (?, ?) ON CONFLICT(chat) DO UPDATE SET seq=excluded.seq",
                            (chat, str(seq)))

    @overload
    async def _request(self, method: str, path: str, *, download_size: None = None, **kwargs) -> Any: ...

    @overload
    async def _request(self, method: str, path: str, *, download_size: int, **kwargs) -> bytearray: ...

    async def _request(self, method, path, *, download_size=None, **kwargs):
        # One request at a time; leave headroom beneath the shared 60/min and send 30/min limits.
        for attempt in range(3):
            try:
                payload = None
                async with self.wire:
                    if self.client is None:
                        raise APIError(503)
                    sending = method == "POST"
                    target = max(self.next_request, self.next_send if sending else 0)
                    await asyncio.sleep(max(0, target - time.monotonic()))
                    now = time.monotonic()
                    self.next_request = now + 1.2
                    if sending:
                        self.next_send = now + 2.15
                    if download_size is None:
                        response = await self.client.request(method, path, **kwargs)
                    else:
                        response, payload = await self._download(self.client, path, download_size)
                    if response.status_code == 429:
                        value = response.headers.get("Retry-After", "")
                        wait = int(value) if re.fullmatch(r"[0-9]{1,9}", value) else 2 ** (attempt + 1)
                        self.next_request = max(self.next_request, time.monotonic() + wait)
                if response.status_code in (408, 429) or response.status_code >= 500:
                    if attempt < 2:
                        await asyncio.sleep(2 ** attempt)
                        continue
                if response.status_code not in ((200, 201) if download_size is None else (200,)):
                    raise APIError(response.status_code)
                return response.json() if download_size is None else payload
            except httpx.TransportError:
                if attempt == 2:
                    raise
                await asyncio.sleep(2 ** attempt)

    @staticmethod
    async def _download(client, path, expected_size):
        try:
            async with asyncio.timeout(120), client.stream(
                "GET", path, follow_redirects=False,
                headers={"Accept": "application/octet-stream", "Accept-Encoding": "identity"},
            ) as response:
                if response.status_code != 200:
                    return response, None
                length = response.headers.get("Content-Length")
                if (response.headers.get("Content-Encoding", "identity").lower() != "identity"
                        or (length is not None and length != str(expected_size))):
                    raise ValueError("Unexpected HotTea media response headers")
                body = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                    if len(body) + len(chunk) > expected_size:
                        raise ValueError("HotTea media response exceeds descriptor size")
                    body.extend(chunk)
                if len(body) != expected_size:
                    raise ValueError("HotTea media response does not match descriptor size")
                return response, body
        except TimeoutError as exc:
            raise httpx.ReadTimeout("HotTea media download exceeded time limit") from exc

    def _pinned(self, member):
        ident = uid(member["id"])
        pin = self.peers.get(ident)
        if pin is None or member["username"] != pin[0] or unb64(member["public_key"], 65) != pin[1]:
            raise ValueError("Peer is not a configured, pinned identity")
        return ident, pin

    def _route(self, summary, *, outgoing=False):
        """Authorize routes before decrypting or writing any application content."""
        chat = uid(summary["id"])
        if summary.get("accepted") is not True or summary.get("hidden") or summary.get("archived"):
            raise ValueError("Conversation not active and accepted")
        kind = summary["kind"]
        if kind == "direct" and summary.get("peer_accepted") is True:
            peer = summary["peer"]
        elif kind == "group":
            members = summary["group"]["members"]
            if not isinstance(members, list) or len(members) != 2:
                raise ValueError("Not a private two-member group")
            ours = [m for m in members if m["id"] == self.self_id]
            if len(ours) != 1 or ours[0].get("accepted") is not True or unb64(ours[0]["public_key"], 65) != self.own_key:
                raise ValueError("Group does not include the configured Hermes identity")
            peer = next(m for m in members if m["id"] != self.self_id)
            if peer.get("accepted") is not True and (
                not outgoing or peer.get("accepted") is not False or summary["group"].get("creator_id") != self.self_id
                or not self._request_group(chat, peer.get("id"))
            ):
                raise ValueError("Group invitation pending")
        else:
            raise ValueError("Not an accepted direct or private group chat")
        peer_id, pin = self._pinned(peer)
        return chat, kind, peer_id, pin

    async def _detail(self, chat, *, outgoing=False):
        _, result = await self._details(chat, outgoing=outgoing)
        return result

    async def _details(self, chat, *, outgoing=False):
        data = (await self._request("GET", f"/conversations/{uid(chat)}"))["data"]
        result = self._route(data, outgoing=outgoing)
        if result[0] != chat:
            raise ValueError("Conversation ID mismatch")
        return data, result

    def _request_group(self, chat, peer):
        return self.db.execute("SELECT message FROM requests WHERE chat=? AND peer=?", (chat, peer)).fetchone()

    async def _create_request_group(self, origin, message, peer, pin, text):
        row = self.db.execute("SELECT chat,peer,payload FROM requests WHERE origin=? AND message=?",
                              (origin, message)).fetchone()
        if row:
            chat, previous_peer, payload = row
            if previous_peer != peer:
                raise ValueError("Original request peer changed")
        else:
            chat = str(uuid4())
            name = _group_name(text, chat)
            envelopes = {recipient: seal(self.identity, key,
                                         routing(self.self_id, recipient, chat, chat, kind="group_name"),
                                         {"name": name})
                         for recipient, key in ((self.self_id, self.identity.public_key()), (peer, pin[2]))}
            payload = compact({"id": chat, "member_ids": [peer], "name_envelopes": envelopes})
            with self.db:
                self.db.execute("INSERT INTO requests VALUES (?, ?, ?, ?, ?)", (chat, origin, message, peer, payload))
        try:
            summary = (await self._request("POST", "/conversations/groups", content=payload,
                                           headers={"Content-Type": "application/json"}))["data"]
        except APIError as exc:
            if exc.status != 409:
                raise
        else:
            if summary.get("id") != chat:
                raise ValueError("Group creation response does not match target")
        summary, route = await self._details(chat, outgoing=True)
        if route[1:3] != ("group", peer) or summary["group"]["creator_id"] != self.self_id:
            raise ValueError("Created group does not match the intended thread")
        await self._set_opening_group_info(summary, route, text)
        return chat

    async def _set_opening_group_info(self, summary, route, text):
        # Re-entry after a committed update must not reset info changed in the app.
        if summary["group"]["info_envelope"] is not None:
            return
        chat, _, peer, pin = route
        envelopes = {
            recipient: seal(self.identity, key,
                            routing(self.self_id, recipient, chat, chat, kind="group_info"), {"info": text})
            for recipient, key in ((self.self_id, self.identity.public_key()), (peer, pin[2]))
        }
        if any(len(compact(env)) > ENVELOPE_LIMIT["group_info"] for env in envelopes.values()):
            raise ValueError("Opening message exceeds the encrypted group info limit")
        await self._request("PUT", f"/conversations/{chat}/info",
                            content=compact({"info_envelopes": envelopes}),
                            headers={"Content-Type": "application/json"})
        updated, _ = await self._details(chat, outgoing=True)
        if updated["group"]["info_envelope"] != envelopes[self.self_id]:
            raise ValueError("Group info update could not be verified")

    async def _upgrade_group_title(self, chat, peer, text):
        """Generate a title without delaying the request or its first draft."""
        try:
            from agent.title_generator import generate_title, _model_title_upgrade_enabled

            if not _model_title_upgrade_enabled():
                return
            title = await asyncio.wait_for(asyncio.to_thread(generate_title, text, timeout=15), timeout=20)
            if not title or not (title := " ".join(title.split())[:50].rstrip()):
                return
            summary, (_, kind, current_peer, pin) = await self._details(chat, outgoing=True)
            if kind != "group" or current_peer != peer or summary["group"].get("creator_id") != self.self_id:
                return
            row = self.db.execute("SELECT payload FROM requests WHERE chat=? AND peer=?", (chat, peer)).fetchone()
            if not row:
                return
            initial = json.loads(row[0])["name_envelopes"][self.self_id]
            if summary["group"].get("name_envelope") != initial:
                return  # Don't overwrite a title already changed by another client.
            envelopes = {recipient: seal(self.identity, key,
                                         routing(self.self_id, recipient, chat, chat, kind="group_name"),
                                         {"name": title})
                         for recipient, key in ((self.self_id, self.identity.public_key()), (peer, pin[2]))}
            await self._request("PUT", f"/conversations/{chat}/name", content=compact({"name_envelopes": envelopes}),
                                headers={"Content-Type": "application/json"})
            updated, _ = await self._details(chat, outgoing=True)
            if updated["group"].get("name_envelope") != envelopes[self.self_id]:
                log.warning("HotTea AI title update could not be verified")
        except Exception as exc:
            log.debug("HotTea AI title unavailable: %s", type(exc).__name__)

    async def _send_thread_link(self, origin, original_message, chat, peer):
        """Only the adapter's verified thread link may be sent back to the DM."""
        try:
            row = self.db.execute("SELECT payload FROM requests WHERE chat=? AND origin=? AND message=? AND peer=?",
                                  (chat, origin, original_message, peer)).fetchone()
            if not row:
                return
            _, kind, actual_peer, pin = await self._detail(origin)
            if kind != "direct" or actual_peer != peer:
                return
            env = json.loads(row[0])["name_envelopes"][self.self_id]
            name = open_envelope(self.identity, self.identity.public_key(),
                                 routing(self.self_id, self.self_id, chat, chat, kind="group_name"), env)["name"]
            link = f"https://hottea.chat/group/{_name_slug(name)}/{uid(chat)}"
            message_id = str(uuid4())
            body = {"text": link, "reply_to": uid(original_message)}
            envelopes = {recipient: seal(self.identity, key, routing(self.self_id, recipient, origin, message_id), body)
                         for recipient, key in ((self.self_id, self.identity.public_key()), (peer, pin[2]))}
            payload = compact({"id": message_id, "type": "text", "draft_revision": 0, "envelopes": envelopes})
            async with self.sends:
                response = await self._request("POST", f"/conversations/{origin}/messages", content=payload,
                                               headers={"Content-Type": "application/json"})
            if response.get("id") != message_id or response.get("conversation_id") != origin:
                raise ValueError("Link reply response does not match target")
        except (APIError, httpx.TransportError, InvalidTag, ValueError, KeyError, TypeError) as exc:
            log.warning("HotTea could not confirm the DM thread link: %s", type(exc).__name__)

    async def _receive(self):
        backoff = 30
        while self._running:
            connected_at = time.monotonic()
            try:
                url, origin, channel = realtime.subscription(await self._request("GET", "/realtime"))
                # The bearer token stays with the HTTPS API client, never in the socket upgrade.
                async with realtime.connect(url, origin=origin, open_timeout=10, close_timeout=2,
                                            max_size=65536) as ws:
                    await realtime.subscribe(ws, channel, self._request)
                    log.info("HotTea realtime subscribed")
                    await self._socket_sync(ws, channel)
            except APIError as exc:
                if await self._handle_receive_error(exc):
                    return
                log.warning("HotTea realtime unavailable (HTTP %s); using fallback polling", exc.status)
            except realtime.RealtimeError as exc:
                log.warning("HotTea realtime unavailable (%s); using fallback polling", exc)
            except (WebSocketException, OSError, httpx.TransportError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
                log.warning("HotTea realtime unavailable (%s); using fallback polling", type(exc).__name__)
            if time.monotonic() - connected_at >= RECOVERY_INTERVAL:
                backoff = 30
            retry_at = time.monotonic() + backoff
            backoff = min(backoff * 2, RECOVERY_INTERVAL)
            while self._running and time.monotonic() < retry_at:
                try:
                    await self._catch_up()
                except APIError as exc:
                    if await self._handle_receive_error(exc):
                        return
                    log.warning("HotTea fallback poll failed: HTTP %s", exc.status)
                except (OSError, httpx.TransportError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
                    log.warning("HotTea fallback poll deferred: %s", type(exc).__name__)
                await asyncio.sleep(max(0, min(self.interval, retry_at - time.monotonic())))

    async def _handle_receive_error(self, exc):
        if exc.status != 401:
            return False
        self._set_fatal_error("hottea_revoked", "HotTea API key rejected", retryable=False)
        await self._notify_fatal_error()
        return True

    async def _catch_up(self):
        await self._process_list(await self._request("GET", "/conversations"))

    async def _socket_sync(self, ws, channel):
        pending = set()
        seen = OrderedDict()
        wake = asyncio.Event()
        overflow = False

        async def collect():
            nonlocal overflow
            try:
                while True:
                    event = await realtime.frame(ws)
                    if event.get("event") != "hottea" or event.get("channel") != channel:
                        continue
                    data = realtime.frame_data(event)
                    if data.get("kind") != "message.saved":
                        continue
                    try:
                        sender = uid(data.get("sender_id"))
                        chat = uid(data.get("conversation_id"))
                        message = uid(data.get("message_id"))
                    except ValueError:
                        continue
                    if sender not in self.peers or (sender, message) in seen:
                        continue
                    seen[sender, message] = None
                    if len(seen) > 4096:
                        seen.popitem(last=False)
                    if len(pending) < 512:
                        pending.add(chat)
                    else:
                        overflow = True
                    wake.set()
            finally:
                wake.set()

        reader = asyncio.create_task(collect(), name="hottea-ws-reader")
        try:
            # Subscribe first so messages saved during the catch-up aren't missed.
            await self._catch_up()
            deadline = time.monotonic() + RECOVERY_INTERVAL
            while self._running:
                if reader.done():
                    await reader
                    return
                remaining = deadline - time.monotonic()
                if overflow or remaining <= 0:
                    overflow = False
                    pending.clear()
                    wake.clear()
                    await self._catch_up()
                    deadline = time.monotonic() + RECOVERY_INTERVAL
                elif not pending:
                    wake.clear()
                    try:
                        await asyncio.wait_for(wake.wait(), remaining)
                    except asyncio.TimeoutError:
                        pass
                else:
                    chat = pending.pop()
                    try:
                        await self._scan(*(await self._detail(chat)))
                    except APIError as exc:
                        if exc.status not in (403, 404, 422):
                            raise
                    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                        continue  # Event IDs never bypass membership or key checks.
        finally:
            reader.cancel()
            await asyncio.gather(reader, return_exceptions=True)

    async def _process_list(self, listing):
        for item in listing["data"]:
            try:
                route = self._route(item)
            except (AttributeError, KeyError, ValueError, TypeError):
                continue
            try:
                await self._scan(*route)
            except APIError as exc:
                if exc.status in (401, 408, 429) or exc.status >= 500:
                    raise
                log.warning("HotTea skipped inaccessible chat: HTTP %s", exc.status)
            except (ValueError, KeyError, TypeError, OverflowError) as exc:
                log.warning("HotTea skipped malformed chat data: %s", type(exc).__name__)

    async def _scan(self, chat, kind, peer_id, pin):
        cursor = self._cursor(chat)
        page_cursor = None
        newest = None
        pending = []
        while True:
            params = {"before": page_cursor} if page_cursor else {}
            page = (await self._request("GET", f"/conversations/{chat}/messages", params=params))["data"]
            if not page:
                break
            previous = None
            stop = False
            for message in page:
                message_id = uid(message["id"])
                seq = message["sequence"]
                if not isinstance(seq, str) or not re.fullmatch(r"[1-9][0-9]{0,39}", seq):
                    raise ValueError("Invalid message sequence")
                seq = int(seq)
                if (previous is not None and seq <= previous) or (newest is not None and seq >= newest):
                    raise ValueError("Unexpected message order")
                previous = seq
                timestamp = instant(message["accepted_at"])
                if seq <= cursor or timestamp <= self.baseline:
                    stop = True
                    continue
                pending.append((seq, message_id, timestamp, message))
            if stop or len(page) < 100:
                break
            newest = int(page[0]["sequence"])
            page_cursor = uid(page[0]["id"])
        pending.sort(key=lambda entry: entry[0])
        if pending and (await self._detail(chat))[1:3] != (kind, peer_id):
            return
        for seq, message_id, timestamp, message in pending:
            media_kind = message.get("type")
            if (message.get("deleted") is True or message.get("hidden") is True
                    or message.get("sender_id") != peer_id or message.get("conversation_id") != chat
                    or not isinstance(media_kind, str) or (media_kind != "text" and media_kind not in TYPES)):
                self._advance(chat, seq)
                continue
            media_url = media_mime = media_name = None
            try:
                expected = routing(peer_id, self.self_id, chat, message_id, kind=media_kind)
                data = open_envelope(self.identity, pin[2], expected, message["envelope"])
                text = data["text"]
                if not isinstance(text, str) or (media_kind == "text" and not text.strip()):
                    self._advance(chat, seq)
                    continue
                if media_kind != "text":
                    descriptor = message["media"]
                    if isinstance(descriptor, dict) and descriptor.get("view_once") is True:
                        self._advance(chat, seq)
                        continue
                    media_id = uid(descriptor["id"])
                    size, key, iv, aad = prepare_download(descriptor, media_kind, self.identity, pin[2], expected)
                    blob = await self._request("GET", f"/media/{media_id}", download_size=size)
                    media_url, media_mime, media_name = await asyncio.to_thread(
                        decrypt_and_cache, media_kind, blob, key, iv, aad)
                    del blob
            except APIError as exc:
                if exc.status in (401, 408, 429) or exc.status >= 500:
                    raise
                log.info("HotTea skipped unavailable media: HTTP %s", exc.status)
                self._advance(chat, seq)
                continue
            except (InvalidTag, KeyError, ValueError, TypeError, RecursionError):
                log.warning("HotTea discarded unauthenticated or malformed message or media")
                self._advance(chat, seq)
                continue
            destination = chat
            opening = text if text.strip() or not media_url else LABELS[media_kind]
            if kind == "direct":
                destination = await self._create_request_group(chat, message_id, peer_id, pin, opening)
            # Checkpoint before dispatch: avoid replaying tool calls after a process crash.
            self._advance(chat, seq)
            if kind == "direct":
                await self._send_thread_link(chat, message_id, destination, peer_id)
            source = self.build_source(chat_id=destination, chat_name=f"HotTea · {pin[0]}", chat_type="group",
                                       user_id=peer_id, user_name=pin[0], message_id=message_id,
                                       role_authorized=True)
            await self.handle_message(MessageEvent(
                text=text, message_type=TYPES[media_kind][0] if media_url else MessageType.TEXT, source=source,
                message_id=message_id, timestamp=timestamp, media_urls=[media_url] if media_url else [],
                media_types=[media_mime] if media_mime else [], media_filenames=[media_name] if media_name else [],
            ))
            if kind == "direct" and text.strip():
                task = asyncio.create_task(self._upgrade_group_title(destination, peer_id, text), name="hottea-title")
                self.title_tasks.add(task)
                task.add_done_callback(self.title_tasks.discard)

    async def reauthorize_native_roles(self, source):
        """Revalidate a pinned sender and private group at durable ingress and replay."""
        if (source.platform != self.platform or source.chat_type != "group"
                or source.user_id not in self.peers or source.thread_id is not None):
            return False
        try:
            original = self._request_group(source.chat_id, source.user_id)
            _, kind, peer_id, _ = await self._detail(source.chat_id,
                                                    outgoing=bool(original and original[0] == source.message_id))
            return kind == "group" and peer_id == source.user_id
        except (APIError, httpx.TransportError, ValueError, KeyError, TypeError):
            return False

    async def get_chat_info(self, chat_id):
        try:
            _, kind, _, pin = await self._detail(chat_id, outgoing=True)
            return {"name": f"HotTea · {pin[0]}", "type": "group" if kind == "group" else "dm"}
        except (APIError, httpx.TransportError, ValueError, KeyError, TypeError):
            return {"name": "HotTea", "type": "unknown"}

    def supports_draft_streaming(self, chat_type=None, metadata=None, chat_id=None):
        return chat_type == "group"

    async def send_typing(self, chat_id, metadata=None):
        # The gateway's typing callback times out before a pair of paced HTTP calls
        # can finish. Keep network work in a lifecycle-managed task.
        if chat_id not in self.draft_tasks:
            self.draft_tasks[chat_id] = asyncio.create_task(self._draft_loop(chat_id), name="hottea-draft")

    async def _draft_loop(self, chat):
        while True:
            async with self.draft_lock:
                active = self.drafts.get(chat)
                try:
                    await self._put_draft(chat, active[2] if active else WORKING)
                except (APIError, httpx.TransportError, ValueError, KeyError, TypeError) as exc:
                    log.debug("HotTea live draft unavailable: %s", type(exc).__name__)
            await asyncio.sleep(20)

    async def send_draft(self, chat_id, draft_id, content, metadata=None):
        try:
            async with self.draft_lock:
                await self._put_draft(chat_id, content[:TEXT_LIMIT] or WORKING)
            return SendResult(success=True)
        except (APIError, httpx.TransportError, ValueError, KeyError, TypeError):
            return SendResult(success=False, error="HotTea live draft not accepted")

    async def _put_draft(self, chat, text):
        summary, (_, kind, peer, pin) = await self._details(chat, outgoing=True)
        if kind != "group":
            raise ValueError("Drafts are only sent to authorized request groups")
        watermark = summary["draft_revision"]
        if type(watermark) is not int or not 0 <= watermark < 9007199254740991:
            raise ValueError("Invalid HotTea draft watermark")
        active = self.drafts.get(chat)
        if text is None:
            if not active or watermark != active[0]:
                self.drafts.pop(chat, None)
                return  # Never clear a newer draft written by a different client.
            revision = watermark + 1
            payload = compact({"revision": revision, "envelopes": None})
        elif active and active[0] == watermark and active[2] == text and active[3] == peer:
            revision, payload = active[:2]
        else:
            revision = watermark + 1
            env = seal(self.identity, pin[2], routing(self.self_id, peer, chat, str(revision), kind="draft"),
                       {"text": text})
            payload = compact({"revision": revision, "envelopes": {peer: env}})
        if text is not None:
            # Keep the exact write for refresh/cleanup even if the response is lost.
            self.drafts[chat] = (revision, payload, text, peer)
        response = await self._request("PUT", f"/conversations/{chat}/draft", content=payload,
                                       headers={"Content-Type": "application/json"})
        if response.get("accepted") is not True or response.get("revision") != revision:
            self.drafts.pop(chat, None)
            raise ValueError("Stale HotTea draft")
        if text is None:
            self.drafts.pop(chat, None)

    async def stop_typing(self, chat_id, metadata=None):
        task = self.draft_tasks.pop(chat_id, None)
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if chat_id in self.drafts:
            async with self.draft_lock:
                try:
                    await self._put_draft(chat_id, None)
                except (APIError, httpx.TransportError, ValueError, KeyError, TypeError):
                    self.drafts.pop(chat_id, None)  # The server also expires drafts.

    async def send(self, chat_id, content, reply_to=None, metadata=None):
        # Never send arbitrary agent output to DMs, even via a direct send tool.
        return await self._send(chat_id, content, reply_to)

    async def send_image(self, chat_id, image_url, caption=None, reply_to=None, metadata=None):
        try:
            if (await self._detail(chat_id, outgoing=True))[1] != "group":
                raise ValueError("Not an authorized group")
            path = await cache_image_from_url(image_url)
        except (APIError, httpx.HTTPError, OSError, ValueError, KeyError, TypeError, RuntimeError):
            return SendResult(success=False, error="HotTea could not download this image safely")
        try:
            return await self.send_image_file(chat_id, path, caption, reply_to, metadata)
        finally:
            Path(path).unlink(missing_ok=True)

    async def send_image_file(self, chat_id, image_path, caption=None, reply_to=None, metadata=None, **kwargs):
        from PIL import Image
        from .photo import prepare_photo

        try:
            chat = uid(chat_id)
            if reply_to is not None:
                reply_to = uid(reply_to)
            path = self.validate_media_delivery_path(image_path, (metadata or {}).get("gateway_session_key", ""))
            if not path:
                raise ValueError("Unsafe attachment path")
            async with self.sends:
                _, kind, peer, pin = await self._detail(chat, outgoing=True)
                if kind != "group":
                    raise ValueError("Not an authorized group")
                recipients = ((self.self_id, self.identity.public_key()), (peer, pin[2]))
                media_id = str(uuid4())
                fields, blob = await asyncio.to_thread(prepare_photo, path, chat, self.self_id,
                                                       self.identity, recipients, media_id)
                # Build the multipart body once so transport retries send identical bytes.
                request = self.client.build_request("POST", "/media", data=fields,
                                                    files={"blob": ("encrypted.bin", blob, "application/octet-stream")})
                body = await request.aread()
                response = await self._request("POST", "/media", content=body,
                                               headers={"Content-Type": request.headers["Content-Type"]})
                if response.get("id") != media_id:
                    raise ValueError("Upload response does not match photo")
                if (await self._detail(chat, outgoing=True))[1:3] != ("group", peer):
                    raise ValueError("Photo destination changed")
                message_id = str(uuid4())
                content = {"text": (caption or "")[:500]}
                if reply_to and self.config.reply_to_mode != "off" and self._request_group(chat, peer) != (reply_to,):
                    content["reply_to"] = reply_to
                envelopes = {recipient: seal(self.identity, key,
                                             routing(self.self_id, recipient, chat, message_id, kind="photo"), content)
                             for recipient, key in recipients}
                draft = self.drafts.get(chat)
                payload = compact({"id": message_id, "type": "photo", "media_id": media_id,
                                   "draft_revision": draft[0] if draft else 0, "envelopes": envelopes})
                response = await self._request("POST", f"/conversations/{chat}/messages", content=payload,
                                               headers={"Content-Type": "application/json"})
                if response.get("id") != message_id or response.get("conversation_id") != chat:
                    raise ValueError("Send response does not match target")
                if draft and self.drafts.get(chat) is draft:
                    self.drafts.pop(chat, None)
            return SendResult(success=True, message_id=message_id)
        except (APIError, httpx.HTTPError, OSError, ValueError, KeyError, TypeError, Image.DecompressionBombError) as exc:
            log.warning("HotTea photo failed: %s", exc if isinstance(exc, APIError) else type(exc).__name__)
            return SendResult(success=False, error="HotTea photo delivery not confirmed")

    def _send_retry_is_final(self, result):
        # _request already did exact-byte retries. The gateway's generic fallback
        # would generate a new UUID and can duplicate a possibly committed message.
        return not result.success

    async def _send(self, chat, content, reply_to=None):
        last_id = None
        ids = []
        try:
            chat = uid(chat)
            if reply_to is not None:
                reply_to = uid(reply_to)
            if not content or not content.strip():
                return SendResult(success=True)
            async with self.sends:
                task = self.draft_tasks.pop(chat, None)
                if task:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                bound_peer = None
                for i, text in enumerate(_chunks(content)):
                    _, kind, peer_id, pin = await self._detail(chat, outgoing=True)
                    if kind != "group" or (bound_peer and peer_id != bound_peer):
                        raise ValueError("Conversation is not a permitted destination")
                    bound_peer = peer_id
                    msg_id = str(uuid4())
                    body = {"text": text}
                    if self._request_group(chat, peer_id) == (reply_to,):
                        reply_to = None  # The original message is in the DM, not this group.
                    if reply_to and (i == 0 or self.config.reply_to_mode == "all") and self.config.reply_to_mode != "off":
                        body["reply_to"] = reply_to
                    envelopes = {recipient: seal(self.identity, key, routing(self.self_id, recipient, chat, msg_id), body)
                                 for recipient, key in ((self.self_id, self.identity.public_key()), (peer_id, pin[2]))}
                    draft = self.drafts.get(chat)
                    payload = compact({"id": msg_id, "type": "text",
                                       "draft_revision": draft[0] if draft else 0, "envelopes": envelopes})
                    response = await self._request("POST", f"/conversations/{chat}/messages", content=payload,
                                                   headers={"Content-Type": "application/json"})
                    if response.get("id") != msg_id or response.get("conversation_id") != chat:
                        raise ValueError("Send response does not match target")
                    ids.append(msg_id)
                    last_id = msg_id
                    if draft and self.drafts.get(chat) is draft:
                        self.drafts.pop(chat, None)
            return SendResult(success=True, message_id=last_id, continuation_message_ids=tuple(ids[:-1]))
        except (APIError, httpx.TransportError, ValueError, KeyError, TypeError) as exc:
            # Do not let Hermes retry the entire text with new UUIDs after an ambiguous/partial send.
            status = f" (HTTP {exc.status})" if isinstance(exc, APIError) else ""
            partial = " A prefix may already have been delivered." if last_id else ""
            return SendResult(success=False, message_id=last_id, error=f"HotTea delivery not confirmed{status}.{partial}")


def _chunks(content):
    # A code-point limit is conservative relative to the API's grapheme limit.
    while len(content) > TEXT_LIMIT:
        split = max(content.rfind("\n", TEXT_LIMIT // 2, TEXT_LIMIT),
                    content.rfind(" ", TEXT_LIMIT // 2, TEXT_LIMIT))
        split = split + 1 if split >= 0 else TEXT_LIMIT
        yield content[:split]
        content = content[split:]
    if content:
        yield content


def _name_slug(name):
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", ascii_name).strip("-") or "hermes-request"


def _group_name(text, chat):
    # Short, local title; never run the agent just to name the conversation.
    words = re.findall(r"[^\W_]+(?:[-’'][^\W_]+)*", text[:300])[:7]
    topic = " ".join(words)[:42].rstrip()
    return f"Hermes · {topic}" if topic else f"Hermes request · {chat[:8]}"


def validate_config(config):
    try:
        return bool(get_scoped_secret("HOTTEA_API_KEY", "") and config.extra.get("api_file") and peers_from(config.extra))
    except (KeyError, ValueError, TypeError):
        return False


def register(ctx):
    ctx.register_platform(name="hottea", label="HotTea", adapter_factory=HotTeaAdapter,
                          check_fn=lambda: True, validate_config=validate_config,
                          required_env=["HOTTEA_API_KEY"], docs_url="https://hottea.chat/docs/api",
                          max_message_length=TEXT_LIMIT, platform_hint="Use plain text in private HotTea request groups.")
