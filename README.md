# HotTea adapter for Hermes

Hermes messaging platform plugin using the HotTea public v1 API. Each new text, photo, video, or voice message in an approved, mutually accepted direct chat creates one private group. The adapter uses Hermes' shared `auxiliary.title_generation` settings to summarize opening text or captions; media without a caption get a generic title. Hermes processes the message in that group's session without reposting the original text or attachment to the group. Follow-ups stay in the same session. The opening text, caption, or generic media label is saved as encrypted Group info for both members, including a pending invitee. After confirming it, Hermes sends the group deep link as an encrypted reply to the original DM. Model replies go only to the group.

**Acceptance:** Hermes creates the group and starts working as creator without any action on the Hermes account. It can send its first reply before the user accepts. HotTea's public API does not expose invitation acceptance; if HotTea marks the user as pending, that user must accept in the app to join and send follow-ups. No private app endpoints or device-session tokens are used.[1]

## Compatibility

This is a self-hosted messaging adapter, not a hosted bot. The initial snapshot targets Hermes Agent v0.23.5 (source revision `a428f5344f77`). Title generation, clarifications, and approval presentation still use internal Hermes interfaces; validate and test the plugin when upgrading Hermes.

## Install

```sh
hermes plugins install develate/hermes-plugin-hottea --no-enable
```

The plugin runs inside your Hermes gateway. Use an isolated Hermes profile if you want to keep HotTea conversations, credentials, and tool permissions separate.

## Set up

1. In HotTea, sign into a dedicated Hermes account. Under **Settings → API keys**, create a key and download its matching API file. Keep the key and file private; together they can recover the account's identity key.[1] Store the key as `HOTTEA_API_KEY` in the active profile's `.env` using your local secret-entry workflow. Put the encrypted API file in a private directory with file mode `0600`. Do not paste either into a chat.
2. Independently verify each approved contact's exact `username`, current account UUID, and unpadded base64url P-256 `public_key` before adding a pin. The public API returns these fields in conversation metadata.[1] Compare against a trusted source for that contact before trusting the server's advertised key. The plugin uses explicit operator-provisioned pins, does not discover trusted peers from the downloaded file, and rejects nickname changes, replacements, and key rotations until updated. Do not add contacts that should not be able to operate Hermes with the target profile's permissions.
3. Enable the plugin and configure the platform settings below. Replace the example nick, UUID, key, and path. To approve multiple contacts, provide one map containing all of them. Restart the intended gateway once setup is complete.

```sh
hermes plugins enable hottea
hermes config set platforms.hottea.api_file '/absolute/private/path/hottea-api.json'
hermes config set platforms.hottea.allowed_peers '{"ExampleNick":{"id":"REPLACE_WITH_UUID","public_key":"REPLACE_WITH_VERIFIED_KEY"}}'
hermes config set platforms.hottea.gateway_restart_notification false
hermes config set platforms.hottea.enabled true
hermes gateway restart
```

4. Start with a harmless request sent from an approved account in its mutually accepted one-to-one chat with Hermes. Check that a new named group appears and Hermes sends the reply there. Send another DM to check for a second group, or write in the first group to continue that conversation. Check that a non-allowlisted user cannot trigger Hermes.

## Operational behavior

- The adapter subscribes to HotTea's private WebSocket before catching up from HTTP history. A new-message event wakes a scan of that conversation; frames carry only IDs and never bypass the allowlist or encryption checks. The adapter catches up after reconnects and every five minutes as a safety net. If discovery or the socket fails, it falls back to polling (15 seconds by default; `platforms.hottea.poll_seconds` accepts 5 or more) while retrying the socket with backoff. Discovery must advertise a public `wss://` URL; localhost and plaintext WebSockets are rejected. Per-account pacing applies to HTTP calls, including subscription authorization.[1]
- The first successful startup ignores messages at or before the API's initial server timestamp. Later restarts remember the saved message sequence per group or direct chat in `$HERMES_HOME/hottea/<account-id>.sqlite3`. The adapter records messages before dispatch to avoid re-running Hermes actions after a crash. This is at-most-once dispatch: a crash between recording and dispatch can lose a request; resend it as a new message if needed. The API only returns the 500 most recently updated conversations and unexpired history.[1]
- Each outbound chunk is encrypted separately for both account identities; a membership or key change blocks new sends. The adapter persists the group UUID and encrypted create payload before creating a group, so recovery can reuse the same UUID after a lost response. Immediate API retries also reuse the original send UUID and bytes. The adapter does not automatically retry an entire failed or partial reply.
- The typing indicator is an encrypted HotTea live draft. It refreshes about every 20 seconds while the turn runs and is cleared when a reply is sent or the turn ends. If the gateway is already using the `draft` or `auto` streaming transport, HotTea can show partial output through the same mechanism.[1]
- Inbound JPEG, PNG and WebP photos enter Hermes' image pipeline; MP4 videos are available to Hermes as local file attachments; MP4 (M4A), WebM and Ogg voice messages enter Hermes' configured speech-to-text pipeline. Media are authenticated before being written to the profile's normal Hermes media cache. HotTea's limits and Hermes' `gateway.max_inbound_media_bytes` both apply (128 MiB by default). View-once media and Live Photos are not downloaded.[1]
- Outbound still JPEG, PNG and WebP images use encrypted native photo attachments. The adapter does not send video or voice as native HotTea attachments, consume other users' drafts, mark messages read or support standalone cron delivery.[1]
- Hermes uses encrypted native polls for multiple-choice clarifications in authorized private groups. The invitee must join before voting. “Other” switches to a typed reply. Command approvals use a separate HotTea API route that attributes a final vote to the authenticated, designated group member. Hermes checks the current pinned membership and resolves only the request the poll was created for. **Approve (Session)** and **Approve (Always)** are only offered when Hermes allows those scopes for that request. If the server lacks approval-poll support, no nonfunctional poll is shown; `/approve` and `/deny` still work.[1]
- HotTea transport encryption does not prevent Hermes from storing its own session transcript or decrypted attachments, or processing content through configured model, vision or transcription providers. HotTea message expiry does not delete copies in Hermes. Use an isolated Hermes profile with appropriate tool permissions if these users should not share the normal agent's privileges.

## Test

```sh
# From the plugin repository, with pytest in the Hermes source environment:
hermes_root="$HOME/.hermes/hermes-agent"
stage=$(mktemp -d)
mkdir -p "$stage/hottea/tests" "$stage/home"
cp ./*.py plugin.yaml "$stage/hottea/"
cp tests/*.py "$stage/hottea/tests/"
(cd "$stage" && HERMES_HOME="$stage/home" PYTHONPATH="$stage:$hermes_root" \
  "$hermes_root/venv/bin/python" -m pytest -q hottea/tests)
HERMES_HOME="$stage/home" hermes plugins validate "$PWD"
```

The suite uses an independent CFRG authenticated HPKE test vector and a local HTTP transport fixture for HotTea. It is not a substitute for testing against a real HotTea account.[4][5]

## Sources

- [1] https://hottea.chat/docs/api
- [4] https://www.rfc-editor.org/rfc/rfc9180
- [5] https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json
