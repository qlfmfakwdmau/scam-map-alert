import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
from pathlib import Path
import tempfile
import unittest
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt
from map_alert.ui import MainWindow


class UITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.win=MainWindow(Path(self.tmp.name),demo=True)
        self.alerts=[]
        self.win.show_alert=lambda *args:self.alerts.append(args)
        self.context=dict(kind='map',room='1',digest='a'*32,map_name='test')
        self.result=dict(kind='result',context=self.context,result=dict(status='danger',title='warning',reason='test',basis='hash'))

    def tearDown(self):
        self.win.quitting=True;self.win.close();self.win.deleteLater();self.app.processEvents();self.tmp.cleanup()

    def test_alert_once_per_visit(self):
        self.win.on_event(self.context)
        self.win.on_event(self.result);self.win.on_event(self.result)
        self.assertEqual(len(self.alerts),1)
        self.win.on_event({'kind':'leave'})
        ctx=dict(self.context,room='2');self.win.on_event(ctx)
        self.win.on_event(dict(self.result,context=ctx))
        self.assertEqual(len(self.alerts),2)

    def test_old_result_not_new_room(self):
        self.win.on_event(self.context);self.win.on_event({'kind':'leave'})
        self.win.on_event(self.result);self.assertEqual(self.alerts,[])
        self.win.on_event(dict(self.context,room='2'))
        self.win.on_event(self.result);self.assertEqual(self.alerts,[])

    def test_unknown_not_alarm(self):
        self.win.on_event(self.context)
        self.win.on_event(dict(self.result,result=dict(status='unknown',title='판정 불가',reason='protected',basis='')))
        self.assertEqual(self.alerts,[]);self.assertEqual(self.win.verdict.text(),'판정 불가')

    def test_preferences_saved(self):
        self.win.select_tab(1)
        self.win.mode.setCurrentIndex(self.win.mode.findData('tray'))
        self.win.sound.setChecked(True)
        saved=self.win.load_settings()
        self.assertEqual(saved['alert'],'tray');self.assertTrue(saved['sound'])

    def test_metadata_enrichment_no_repeat_alarm_or_analysis(self):
        submitted=[]
        class Service:
            def submit(self,event): submitted.append(event)
            def close(self): pass
        self.win.service=Service()
        self.win.on_event(self.context);self.win.on_event(self.result)
        self.win.on_event(dict(self.context,room_title='Test room',host='Host'))
        enriched=dict(self.result['result'],file='test.scx')
        self.win.on_event(dict(self.result,result=enriched))
        self.assertEqual(len(submitted),1);self.assertEqual(len(self.alerts),1)
        self.assertEqual(self.win.history_list.count(),1)
        self.assertEqual(self.win.metadata['room_title'].text(),'Test room')
        self.assertEqual(self.win.metadata['host'].text(),'Host')
        self.assertEqual(self.win.detail.text(),'test.scx')

    def test_two_folders_fit_without_scrolling(self):
        self.win.folders.clear()
        self.win.folders.addItems(['C:/Maps/'+'LongFolder'*20, 'C:/Games/StarCraft/Maps'])
        self.win.select_tab(1);self.win.show();self.app.processEvents()
        folders=self.win.folders
        self.assertEqual(folders.verticalScrollBar().maximum(),0)
        self.assertFalse(folders.horizontalScrollBar().isVisible())
        self.assertLess(folders.visualItemRect(folders.item(1)).bottom(),folders.viewport().height())
        height=folders.height()
        self.win.select_tab(0);self.win.select_tab(1);self.app.processEvents()
        self.assertEqual(folders.height(),height)
        folders.addItem('C:/ThirdMaps');folders.fit_two_rows();self.app.processEvents()
        self.assertGreater(folders.verticalScrollBar().maximum(),0)

    def test_history_keeps_details_after_room_change(self):
        self.win.on_event(self.context);self.win.on_event(self.result)
        self.win.on_event(dict(self.context,host='FirstHost',room_title='First room'))
        first_result=dict(self.result['result'],reason='5시 미네랄 18개 겹침',file='first.scx')
        self.win.on_event(dict(self.result,result=first_result))
        item=self.win.history_list.item(0)
        entry=item.data(Qt.ItemDataRole.UserRole)
        self.assertEqual(entry['context']['host'],'FirstHost')
        self.assertEqual(entry['result']['file'],'first.scx')
        self.win.on_event(dict(kind='leave'))
        other=dict(self.context,room='2',host='SecondHost',room_title='Second room')
        self.win.on_event(other);self.win.on_event(dict(self.result,context=other))
        self.assertEqual(self.win.history_list.count(),2)
        self.win.history_list.itemClicked.emit(item);self.app.processEvents()
        popup=self.win.history_popup
        self.assertEqual(popup.metadata['host'].text(),'FirstHost')
        self.assertEqual(popup.metadata['room_title'].text(),'First room')
        self.assertEqual(popup.metadata['file'].text(),'first.scx')
        self.assertEqual(popup.reason.text(),'5시 미네랄 18개 겹침')
        self.assertTrue(popup.recorded_at)
        self.win.on_event(dict(kind='leave'));self.app.processEvents()
        self.assertTrue(popup.isVisible())
        self.assertEqual(popup.metadata['host'].text(),'FirstHost')


if __name__=='__main__':unittest.main()
