"""Allowlist map and display metadata from one physical lobby WebSocket.

Only the room title and host name accompany map metadata. BattleTags, roster,
chat and passwords never leave this module. A lobby
HTTP request alone is not entry: SetLocalPlayer must confirm a seat, including
observer seats. No arbitrary JSON is forwarded to the UI.
"""
import json
import re
from dataclasses import dataclass, field

HASH = re.compile(r'(?:[?&])hash=([0-9a-fA-F]{32})(?:[&# ]|$)')


def clean(value, limit=160):
    return ''.join(c for c in value if c.isprintable())[:limit] if isinstance(value, str) else ''


@dataclass
class Lobby:
    token: tuple
    room: str
    entered: bool = False
    map_name: str = ''
    digest: str = ''
    room_title: str = ''
    host: str = ''
    local_slot: object = None
    local_host: bool = False
    local_name: str = ''
    slot_names: dict = field(default_factory=dict)
    last: tuple = ()


class MapEvents:
    def __init__(self):
        self.lobbies = {}
        self.owner = None
        self.serial = 0

    def reset(self):
        self.lobbies.clear()
        self.owner = None
        return [{'kind': 'leave'}]

    def consume(self, event):
        token = (event.key, event.generation)
        if event.kind in ('lost', 'closed'):
            self.lobbies.pop(token, None)
            if self.owner == token:
                self.owner = None
                return [{'kind': 'leave'}]
            return []
        if event.kind == 'http' and event.direction == 'client':
            match = re.match(rb'GET /panel/GameLobbyPanel/(\d+)(?:[/? ]|$)', event.data)
            if match and token not in self.lobbies:
                if len(self.lobbies) >= 32:
                    return []
                self.serial += 1
                self.lobbies[token] = Lobby(token, str(self.serial))
            return []
        if event.kind != 'text' or event.direction != 'server':
            return []
        try:
            packet = json.loads(event.data)
            data = packet.get('data', {}) if isinstance(packet, dict) else {}
            ep, body = data.get('endpoint'), data.get('data', {})
            if not isinstance(body, dict):
                return []
        except (ValueError, AttributeError, RecursionError):
            return []
        lobby = self.lobbies.get(token)
        # A complete server frame can bootstrap capture started inside a lobby.
        # Only SetLocalPlayer is accepted as bootstrap; list previews cannot.
        if lobby is None and ep == 'SetLocalPlayer' and self._seat(body):
            self.serial += 1
            lobby = Lobby(token, str(self.serial))
            self.lobbies[token] = lobby
        if lobby is None:
            return []
        output = []
        if ep == 'SetLocalPlayer' and self._seat(body):
            # The room creator field can be blank in a self-created lobby.
            # Match the explicit local-host flag to this connection's seat.
            # Once known, retain that name across host/observer seat movement.
            if not lobby.local_host:
                lobby.local_name = lobby.slot_names.get(body['id'], '')
            lobby.local_slot, lobby.local_host = body['id'], body['host']
            if not lobby.local_host:
                lobby.local_name = ''
            if self.owner != token:
                if self.owner is not None:
                    output.append({'kind': 'leave'})
                self.owner = token
                self.lobbies = {token: lobby}
                lobby.entered = True
                output.append({'kind': 'entered', 'room': lobby.room})
        elif ep in ('SetPlayerData', 'SetObserverData'):
            slot = body.get('id')
            if self._valid_slot(slot):
                name = clean(body.get('name'))
                if name:
                    lobby.slot_names[slot] = name
                    if slot == lobby.local_slot and lobby.local_host and (not lobby.local_name or name == lobby.local_name):
                        lobby.local_name = name
                else:
                    lobby.slot_names.pop(slot, None)
        elif ep == 'SetMapPreview':
            url = body.get('mapPreview')
            match = HASH.search(url) if isinstance(url, str) else None
            if match:
                lobby.digest = match[1].lower()
            lobby.map_name = clean(body.get('mapName')) or lobby.map_name
        elif ep == 'UpdateSelection':
            info = body.get('GameInfo')
            if isinstance(info, dict):
                lobby.map_name = clean(info.get('mapName')) or lobby.map_name
                lobby.room_title = clean(info.get('gameName')) or lobby.room_title
                lobby.host = clean(info.get('creatorName')) or lobby.host
        if self.owner == token and lobby.entered and lobby.digest:
            host = lobby.local_name if lobby.local_host and lobby.local_name else lobby.host
            signature = (lobby.digest, lobby.map_name, lobby.room_title, host)
            if signature != lobby.last:
                lobby.last = signature
                output.append(dict(kind='map', room=lobby.room, digest=lobby.digest, map_name=lobby.map_name,
                                   room_title=lobby.room_title, host=host))
        return output

    @staticmethod
    def _seat(body):
        return MapEvents._valid_slot(body.get('id')) and type(body.get('host')) is bool

    @staticmethod
    def _valid_slot(slot):
        return type(slot) is int and (0 <= slot <= 11 or 128 <= slot <= 131)
