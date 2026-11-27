"""Small authenticated named-pipe messages. JSON bytes only; never pickle."""
import json
import re

MAX_MESSAGE = 8192


def encode(message):
    raw = json.dumps(message, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    if len(raw) > MAX_MESSAGE:
        raise ValueError('IPC message limit')
    return raw


def decode(raw):
    if len(raw) > MAX_MESSAGE:
        raise ValueError('IPC message limit')
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError('IPC object required')
    return obj


def validate_event(event):
    schemas = {'map': {'kind', 'room', 'digest', 'map_name'}, 'entered': {'kind', 'room'},
               'leave': {'kind'}, 'status': {'kind', 'state', 'detail'},
               'metrics': {'kind', 'packets', 'bytes', 'pid', 'admin', 'cpu_ms', 'rss_bytes'}}
    kind = event.get('kind')
    fields = set(event) - {'room_title', 'host'} if kind == 'map' else set(event)
    if kind not in schemas or fields != schemas[kind]:
        raise ValueError('Unexpected IPC fields')
    for name in ('room', 'map_name', 'room_title', 'host', 'state', 'detail'):
        if name in event and (not isinstance(event[name], str) or len(event[name]) > 200):
            raise ValueError('IPC text limit')
    if kind == 'map' and not re.fullmatch('[0-9a-f]{32}', event.get('digest', '')):
        raise ValueError('Invalid map hash')
    if kind == 'metrics' and (any(type(event[k]) is not int or event[k] < 0 for k in ('packets', 'bytes', 'pid', 'cpu_ms', 'rss_bytes')) or event['admin'] is not True):
        raise ValueError('Invalid metrics')
    return event
