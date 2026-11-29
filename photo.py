"""Prepare the encrypted binary package for a HotTea photo."""
import io
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

from .crypto import b64, compact, routing, seal_bytes

LIMIT = 20 * 1024 * 1024
MIMES = {'JPEG': 'image/jpeg', 'PNG': 'image/png', 'WEBP': 'image/webp'}


def prepare_photo(path, chat, sender, identity, recipients, media_id):
    with open(path, 'rb') as f:
        raw = f.read(LIMIT + 1)
    if not raw or len(raw) > LIMIT:
        raise ValueError('HotTea photo exceeds upload limit or is empty')
    with Image.open(io.BytesIO(raw), formats=list(MIMES)) as image:
        if image.is_animated or image.width * image.height > 40_000_000:
            raise ValueError('Expected a supported still photo')
        mime = MIMES[image.format]
        image.verify()
    header = compact({'v': 1, 'parts': [{'mime': mime, 'bytes': len(raw)}]})
    if len(raw) + len(header) + 4 > LIMIT:
        raise ValueError('HotTea photo package exceeds upload limit')
    key, iv = os.urandom(32), os.urandom(12)
    aad = compact(['hottea-media', 1, chat, sender, media_id, 'photo'])
    blob = AESGCM(key).encrypt(iv, len(header).to_bytes(4, 'big') + header + raw, aad)
    keys = {recipient: seal_bytes(identity, public_key, routing(sender, recipient, chat, media_id, kind='media_key'), key)
            for recipient, public_key in recipients}
    return {'id': media_id, 'conversation_id': chat, 'kind': 'photo', 'view_once': '0',
            'iv': b64(iv), 'keys': compact(keys).decode()}, blob
