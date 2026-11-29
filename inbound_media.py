"""Authenticate HotTea media before handing plaintext to Hermes's native cache."""
import json

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gateway.platforms.base import (
    MessageType, cache_audio_from_bytes, cache_image_from_bytes, cache_video_from_bytes,
    validate_inbound_media_size,
)

from .crypto import compact, open_envelope_bytes, routing, unb64

# HotTea's caps include the package header, but exclude the GCM tag.
TYPES = {
    "photo": (MessageType.PHOTO, 20 * 1024**2, cache_image_from_bytes,
              {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}),
    "video": (MessageType.VIDEO, 500 * 1024**2, cache_video_from_bytes, {"video/mp4": ".mp4"}),
    "voice": (MessageType.VOICE, 20 * 1024**2, cache_audio_from_bytes,
              {"audio/mp4": ".m4a", "audio/webm": ".webm", "audio/ogg": ".ogg"}),
}
LABELS = {"photo": "[Photo]", "video": "[Video]", "voice": "[Voice message]"}
TAG_SIZE = 16


def prepare_download(descriptor, kind, identity, sender_key, expected):
    if (descriptor["kind"] != kind or descriptor["view_once"] is not False
            or descriptor["consumed"] is not False):
        raise ValueError("HotTea media is unavailable to the gateway")
    size = descriptor["bytes"]
    if type(size) is not int or not TAG_SIZE < size <= TYPES[kind][1] + TAG_SIZE:
        raise ValueError("Invalid HotTea media size")
    validate_inbound_media_size(size - TAG_SIZE, media_type=kind)
    iv = unb64(descriptor["iv"], 12)
    wrapped = routing(expected["sender"], expected["recipient"], expected["conversation"],
                      descriptor["id"], kind="media_key")
    key = open_envelope_bytes(identity, sender_key, wrapped, descriptor["key"])
    if len(key) != 32:
        raise ValueError("Invalid HotTea media key size")
    aad = compact(["hottea-media", 1, wrapped["conversation"], wrapped["sender"], wrapped["ref"], kind])
    return size, key, iv, aad


def decrypt_and_cache(kind, blob, key, iv, aad):
    plain = AESGCM(key).decrypt(iv, blob, aad)
    header_size = int.from_bytes(plain[:4], "big")
    if not 0 < header_size <= 4096 or 4 + header_size >= len(plain):
        raise ValueError("Invalid HotTea media header size")
    end = 4 + header_size
    header = json.loads(plain[4:end])
    if not isinstance(header, dict) or type(header.get("v")) is not int or header["v"] != 1:
        raise ValueError("Invalid HotTea media package version")
    parts = header.get("parts")
    if not isinstance(parts, list) or len(parts) != 1 or not isinstance(parts[0], dict):
        raise ValueError("Expected exactly one HotTea media part")
    part = parts[0]
    mime, size = part["mime"], part["bytes"]
    _, _, cache, extensions = TYPES[kind]
    if not isinstance(mime, str) or mime not in extensions or type(size) is not int or size != len(plain) - end:
        raise ValueError("Invalid HotTea media part")
    ext = extensions[mime]
    return cache(plain[end:], ext), mime, f"hottea-{kind}{ext}"
