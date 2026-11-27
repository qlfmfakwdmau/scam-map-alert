import hashlib
import json
from pathlib import Path
import struct
import tempfile
import time
import unittest

from map_alert.analyzer import analyze, decompress, geometry, read_chk, sections
from map_alert.capture import capture_filter
from map_alert.catalog import KNOWN, VERIFIED, lookup
from map_alert.events import MapEvents
from map_alert.mpq_codec import CRYPT, mpq_hash, pkware_explode
from map_alert.protocol import encode, decode, validate_event
from map_alert.streams import LobbyStreams, StreamEvent
from map_alert.service import MapIndex


def chk(positions):
    units = bytearray()
    for x, y in positions:
        unit = bytearray(36); struct.pack_into('<HHH', unit, 4, x*32, y*32, 176); units += unit
    return b'DIM '+struct.pack('<IHH', 4, 128, 128)+b'UNIT'+struct.pack('<I', len(units))+units


def encrypt(raw, key):
    s1, s2 = key, 0xeeeeeeee; out = bytearray()
    for (value,) in struct.iter_unpack('<I', raw):
        s2 = (s2+CRYPT[0x400+(s1 & 255)]) & 0xffffffff
        out += struct.pack('<I', (value ^ ((s1+s2) & 0xffffffff)))
        s1 = ((((~s1 << 21) & 0xffffffff)+0x11111111) | (s1 >> 11)) & 0xffffffff
        s2 = (value+s2+(s2 << 5)+3) & 0xffffffff
    return bytes(out)


def mpq(payload):
    name = 'staredit\\scenario.chk'
    ht = struct.pack('<IIHHI',mpq_hash(name,1),mpq_hash(name,2),0,0,0)
    bt = struct.pack('<IIII',64,len(payload),len(payload),0x81000000)
    return struct.pack('<4sIIHHIIII',b'MPQ\x1a',32,64+len(payload),0,3,32,48,1,1)+encrypt(ht,mpq_hash('(hash table)',3))+encrypt(bt,mpq_hash('(block table)',3))+payload


class AnalyzerTests(unittest.TestCase):
    def test_exact_catalog(self):
        self.assertTrue(all(len(k) == 32 for k in (*KNOWN,*VERIFIED)))
        self.assertEqual(lookup(next(iter(KNOWN)))['status'], 'danger')
        self.assertEqual(lookup(next(iter(VERIFIED)))['status'], 'clear')
        self.assertIsNone(lookup('0'*32))

    def test_normal_geometry(self):
        r = geometry(chk([(x,10) for x in range(8)]))
        self.assertEqual(r['status'], 'clear')
        self.assertEqual(r['overlap_tiles'], 0)

    def test_concentrated_overlap(self):
        r = geometry(chk([(100,100)]*20+[(10,10)]))
        self.assertEqual(r['status'], 'warning')
        self.assertIn('5시 20개', r['reason'])

    def test_balanced_overlap(self):
        self.assertEqual(geometry(chk([(10,10),(100,10),(10,100),(100,100)]*4))['status'],'clear')

    def test_malformed_not_clean(self):
        for payload in (b'', b'DIM '+struct.pack('<I',0xffffffff), chk([(1,1)])+b'UNIT'+struct.pack('<I',0)):
            with self.assertRaises(ValueError): sections(payload)

    def test_file_hash_binding_and_mpq(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'test.scx'; p.write_bytes(mpq(chk([(100,100)]*15)))
            r=analyze(p,hashlib.md5(p.read_bytes()).hexdigest())
            self.assertEqual(r['status'],'warning')
            self.assertEqual(analyze(p,'0'*32)['status'],'unknown')
            p.write_bytes(b'bad'); self.assertEqual(analyze(p)['status'],'unknown')

    def test_decompression_limits(self):
        import zlib
        data=b'\x02'+zlib.compress(b'A'*100000)
        with self.assertRaises(ValueError): decompress(data,4096)
        with self.assertRaises(ValueError): pkware_explode(b'\x00\x04', 4096)

    def test_cache_invalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'maps';root.mkdir()
            p=root/'x.scx';p.write_bytes(b'first')
            index=MapIndex(Path(tmp)/'data');index.scan([str(root)])
            digest=index.hash_one(index.files[0]);self.assertEqual(index.find(digest),p)
            p.write_bytes(b'different-content');self.assertIsNone(index.find(digest))
            index.scan([str(root)]);self.assertNotEqual(index.hash_one(index.files[0]),digest)
            index.db.close()


class EventTests(unittest.TestCase):
    def setUp(self):
        self.reducer=MapEvents();self.key=('127.0.0.1',10937,'127.0.0.1',3000)

    def event(self,kind,data=None,client=3000,direction='server',generation=1):
        return StreamEvent(kind,(self.key[0],self.key[1],self.key[2],client),generation,direction,data)

    def http(self,client=3000,panel='GameLobbyPanel'):
        return self.reducer.consume(self.event('http',f'GET /panel/{panel}/123 HTTP/1.1\r\n\r\n'.encode(),client,'client'))

    def msg(self,ep,body,client=3000):
        return self.reducer.consume(self.event('text',json.dumps({'data':{'endpoint':ep,'data':body}}),client))

    def preview(self,client=3000):
        return self.msg('SetMapPreview',{'mapName':'투혼','mapPreview':'http://127.0.0.1/map-preview?hash='+'a'*32},client)

    def test_list_preview_no_alert(self):
        self.http(panel='JoinGamePanel');self.assertEqual(self.preview(),[])
        self.assertEqual(self.msg('UpdateSelection',{'GameInfo':{'gameID':55,'mapName':'투혼'}}),[])

    def test_enter_player_and_observer(self):
        for slot in (0,8,11,128,131):
            self.reducer=MapEvents();self.http();self.preview()
            r=self.msg('SetLocalPlayer',{'id':slot,'host':False})
            self.assertEqual([x['kind'] for x in r],['entered','map'])
            self.assertEqual(set(r[-1]),{'kind','room','digest','map_name','room_title','host'})

    def test_room_metadata_allowlist_and_late_arrival(self):
        self.http();self.msg('SetLocalPlayer',{'id':0,'host':True});self.preview()
        info={'gameName':'테스트 방','creatorName':'Host','mapName':'투혼','password':'SECRET','battleTag':'TAG#123'}
        result=self.msg('UpdateSelection',{'GameInfo':info})
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['room_title'],'테스트 방')
        self.assertEqual(result[0]['host'],'Host')
        self.assertNotIn('SECRET',json.dumps(result));self.assertNotIn('TAG#123',json.dumps(result))
        self.assertEqual(validate_event(result[0]),result[0])
        self.assertEqual(self.msg('UpdateSelection',{'GameInfo':info}),[])

    def test_reorder_dedupe_and_movement(self):
        self.http();self.msg('SetLocalPlayer',{'id':0,'host':True})
        self.assertEqual(len(self.preview()),1)
        self.assertEqual(self.preview(),[])
        self.assertEqual(self.msg('SetLocalPlayer',{'id':128,'host':True}),[])

    def test_self_host_name_with_empty_creator_in_both_orders(self):
        for player_first in (True,False):
            self.reducer=MapEvents();self.http();self.preview()
            player=lambda:self.msg('SetPlayerData',{'id':0,'name':'MyName','battleTag':'SECRET#123'})
            local=lambda:self.msg('SetLocalPlayer',{'id':0,'host':True})
            if player_first:player();result=local()
            else:local();result=player()
            self.assertEqual(result[-1]['host'],'MyName')
            self.assertNotIn('SECRET',json.dumps(result))
            self.assertEqual(self.msg('UpdateSelection',{'GameInfo':{'creatorName':''}}),[])

    def test_host_observer_move_does_not_adopt_previous_occupant(self):
        self.http();self.msg('SetLocalPlayer',{'id':0,'host':True});self.preview()
        self.msg('SetPlayerData',{'id':0,'name':'Host'})
        self.msg('SetObserverData',{'id':128,'name':'Other'})
        self.assertEqual(self.msg('SetLocalPlayer',{'id':128,'host':True}),[])
        self.assertEqual(self.msg('SetPlayerData',{'id':0,'name':'NewPlayer'}),[])
        self.assertEqual(self.msg('SetLocalPlayer',{'id':128,'host':True}),[])
        self.assertEqual(self.msg('SetObserverData',{'id':128,'name':'Host'}),[])
        self.assertEqual(self.msg('SetLocalPlayer',{'id':128,'host':False})[-1]['host'],'')

    def test_local_participant_never_becomes_host_from_name(self):
        self.http();self.msg('SetLocalPlayer',{'id':0,'host':False});self.preview()
        self.assertEqual(self.msg('SetPlayerData',{'id':0,'name':'Me'}),[])
        result=self.msg('UpdateSelection',{'GameInfo':{'creatorName':'ActualHost'}})
        self.assertEqual(result[-1]['host'],'ActualHost')

    def test_old_connection_cannot_close_new(self):
        self.http();self.msg('SetLocalPlayer',{'id':0,'host':False});self.preview()
        self.http(client=4000);self.msg('SetLocalPlayer',{'id':0,'host':False},4000);self.preview(4000)
        self.assertEqual(self.reducer.consume(self.event('closed')),[])
        self.assertEqual(self.preview(4000),[])

    def test_chat_and_identity_never_forwarded(self):
        self.http();self.msg('SetLocalPlayer',{'id':0,'host':True})
        self.assertEqual(self.msg('OnMessage',{'content':'PRIVATE','sender':{'name':'NAME'}}),[])
        self.assertEqual(self.msg('SetPlayerData',{'name':'NAME','battleTag':'TAG#123'}),[])
        r=self.msg('SetMapPreview',{'mapName':'test','mapPreview':'/map-preview?hash='+'a'*32,'password':'SECRET'})
        self.assertNotIn('SECRET',json.dumps(r))

    def test_invalid_local_seat(self):
        self.http();self.preview()
        for sid in (-1,999,True,'0'):
            self.assertEqual(self.msg('SetLocalPlayer',{'id':sid,'host':True}),[])


class TransportTests(unittest.TestCase):
    def test_narrow_filter(self):
        self.assertIn('loopback and tcp and',capture_filter((10937,10938)))
        for ports in ([],[0],['10937']):
            with self.assertRaises(ValueError):capture_filter(ports)

    def test_ipc_rejects_extra_data(self):
        value={'kind':'map','room':'1','digest':'a'*32,'map_name':'투혼'}
        self.assertEqual(validate_event(decode(encode(value))),value)
        with self.assertRaises(ValueError):validate_event(dict(value,chat='secret'))
        with self.assertRaises(ValueError):decode(b'x'*9000)

    def test_tcp_fragmentation_retransmit(self):
        from tests.test_core import wsframe
        streams=LobbyStreams();key=('127.0.0.1',1,'127.0.0.1',2)
        frame=wsframe({'data':{'endpoint':'SetLocalPlayer','data':{'id':0,'host':True}}})
        self.assertEqual(streams.feed(key,'server',100,frame[:5],now=0),[])
        result=streams.feed(key,'server',105,frame[5:],now=.01)
        self.assertEqual(sum(e.kind=='text' for e in result),1)
        self.assertEqual(streams.feed(key,'server',100,frame,now=.02),[])


def wsframe(data):
    raw=json.dumps(data).encode()
    return b'\x81'+(bytes([len(raw)]) if len(raw)<126 else b'\x7e'+struct.pack('!H',len(raw)))+raw


if __name__=='__main__':unittest.main()
