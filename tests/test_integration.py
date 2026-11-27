import json
from pathlib import Path
import queue
import secrets
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from map_alert.service import InspectionService, isolated_analysis, MapIndex
from tests.test_core import chk,mpq


class IntegrationTests(unittest.TestCase):
    def test_real_parser_child_normal_privilege(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'bad.scx';path.write_bytes(mpq(chk([(100,100)]*18)))
            digest=hashlib.md5(path.read_bytes()).hexdigest()
            self.assertEqual(isolated_analysis(path,digest)['status'],'warning')

    def test_service_known_map_no_local_file_required(self):
        from map_alert.catalog import KNOWN
        with tempfile.TemporaryDirectory() as tmp:
            output=queue.Queue();service=InspectionService(tmp,[],output.put)
            try:
                service.submit(dict(kind='map',room='1',digest=next(iter(KNOWN)),map_name='test'))
                until=time.monotonic()+3;result=None
                while time.monotonic()<until:
                    item=output.get(timeout=3)
                    if item['kind']=='result':result=item;break
                self.assertEqual(result['result']['status'],'danger')
            finally:
                service.close();service.thread.join(3)

    def test_rescan_does_not_starve_old_maps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'maps';root.mkdir();(root/'a.scx').write_bytes(b'a')
            index=MapIndex(Path(tmp)/'data')
            index.scan([str(root)]);index.position=1
            index.scan([str(root)]);self.assertEqual(index.position,1)
            index.db.close()

    def test_known_map_filename_enrichment_without_analysis(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'maps';root.mkdir()
            path=root/'renamed.scx';path.write_bytes(b'known fixture')
            digest=hashlib.md5(path.read_bytes()).hexdigest()
            verdict=dict(status='danger',title='사기맵입니다',reason='5시 18개 겹침',digest=digest)
            with patch('map_alert.service.lookup',return_value=verdict), patch('map_alert.service.isolated_analysis') as analyze:
                output=queue.Queue();service=InspectionService(Path(tmp)/'data',[str(root)],output.put)
                try:
                    service.submit(dict(kind='map',room='1',digest=digest,map_name='test'))
                    results=[];until=time.monotonic()+3
                    while time.monotonic()<until and len(results)<2:
                        item=output.get(timeout=3)
                        if item['kind']=='result':results.append(item['result'])
                    self.assertEqual(len(results),2)
                    self.assertNotIn('file',results[0]);self.assertEqual(results[1]['file'],'renamed.scx')
                    analyze.assert_not_called()
                finally:service.close();service.thread.join(3)

    def test_capture_always_copy_and_read_only(self):
        import pydivert
        from map_alert.capture import PassiveCapture
        with patch('pydivert.WinDivert') as factory:
            PassiveCapture((10937,))
            self.assertEqual(factory.call_args.kwargs['flags'],pydivert.Flag.SNIFF|pydivert.Flag.RECV_ONLY)

    def test_local_named_pipe_json_roundtrip(self):
        from multiprocessing.connection import Listener,Client
        from map_alert.bridge import LocalOnlyPipe
        from map_alert.protocol import encode,decode
        address=r'\\.\pipe\SCMapAlert-'+secrets.token_hex(16);key=secrets.token_bytes(32)
        listener=Listener.__new__(Listener);listener._listener=LocalOnlyPipe(address);listener._authkey=key
        results=[]
        def receive():
            with listener.accept() as conn:
                results.append(decode(conn.recv_bytes(8192)))
                conn.send_bytes(encode({'kind':'leave'}))
        t=threading.Thread(target=receive,daemon=True);t.start()
        try:
            with Client(address,family='AF_PIPE',authkey=key) as conn:
                conn.send_bytes(encode({'command':'heartbeat'}))
                self.assertTrue(conn.poll(2));self.assertEqual(decode(conn.recv_bytes(8192)),{'kind':'leave'})
            t.join(2);self.assertEqual(results,[{'command':'heartbeat'}])
        finally:listener.close()


if __name__=='__main__':unittest.main()
