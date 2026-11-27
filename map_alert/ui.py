"""Offline Qt Widgets UI. No WebEngine, web font, remote assets or game overlay."""
import json
import os
from pathlib import Path
import time

from PySide6.QtCore import Qt, QObject, Signal, QTimer, QPoint, QLockFile
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPainterPath, QPen, QPixmap, QAction
from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QCheckBox, QComboBox, QFileDialog, QListWidget, QStackedWidget,
    QSystemTrayIcon, QMenu, QSizeGrip, QScrollArea, QMessageBox, QSizePolicy, QAbstractItemView)

from . import __version__
from .paths import data_dir, default_map_roots, local_path

STYLE = '''
QWidget { color:#e8ecf6; font-family:'Malgun Gothic'; font-size:13px; }
QWidget#shell { background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #121a2b,stop:1 #0a0e18); border:1px solid #303749; border-radius:16px; }
QWidget#page { background:transparent; }
QFrame#titlebar { background:#111827; border-top-left-radius:16px; border-top-right-radius:16px; }
QFrame#card { background:#151d2e; border:1px solid #283146; border-radius:14px; }
QFrame#warning { background:#211e29; border:1px solid #725637; border-radius:14px; }
QLabel { background:transparent; border:none; }
QLabel[role='muted'] { color:#9aa5bd; }
QLabel[role='small'] { color:#8390aa; font-size:11px; }
QLabel[role='gold'] { color:#f5c451; }
QLabel[role='heading'] { font-size:19px; font-weight:700; }
QLabel[role='section'] { font-size:15px; font-weight:700; }
QLabel#pill { color:#f5c451; background:#302a20; border:1px solid #5d4c2a; border-radius:10px; padding:5px 10px; }
QPushButton { background:#1b2539; border:1px solid #354058; border-radius:7px; padding:7px 12px; font-weight:600; }
QPushButton:hover { background:#26334b; border-color:#62718b; }
QPushButton:pressed { background:#111c30; }
QPushButton:disabled { color:#5d6880; background:#141b29; border-color:#222c3e; }
QPushButton#primary { background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #f5c451,stop:1 #dca135); color:#241a09; border:1px solid #f9d577; }
QPushButton#primary:hover { background:#ffda80; }
QPushButton#tab { border:0; background:transparent; color:#9aa5bd; border-radius:8px; padding:8px 16px; }
QPushButton#tab:checked { background:#293044; color:#f5c451; }
QPushButton#window { border:0; background:transparent; font-size:17px; padding:0; }
QPushButton#window:hover { background:#30394b; }
QPushButton#close:hover { background:#703541; }
QPushButton#close { border:0; background:transparent; padding:0; font-size:17px; }
QComboBox { background:#101827; border:1px solid #354058; border-radius:8px; padding:9px 12px; min-width:180px; }
QComboBox QAbstractItemView { background:#1b2539; color:#e8ecf6; selection-background-color:#36425c; }
QCheckBox { spacing:9px; }
QCheckBox::indicator { width:18px; height:18px; background:#101827; border:1px solid #546078; border-radius:5px; }
QCheckBox::indicator:checked { background:#f5c451; border:4px solid #69552c; }
QListWidget { background:#101827; border:1px solid #283146; border-radius:8px; padding:8px; }
QListWidget::item { padding:8px 5px; border-bottom:1px solid #242e42; }
QListWidget::item:selected { background:#2b374e; }
QListWidget#history::item:hover { background:#26334b; }
QScrollArea { background:transparent; border:0; }
QScrollBar:vertical { background:#111827; width:7px; border:0; }
QScrollBar::handle:vertical { background:#394359; border-radius:3px; min-height:25px; }
QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical { height:0; }
QToolTip { color:#e8ecf6; background:#202a3b; border:1px solid #45516b; padding:6px; }
'''


def shield_icon(size=64, color='#f5c451'):
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size/64, size/64)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor('#302b22'))
    p.drawRoundedRect(1, 1, 62, 62, 18, 18)
    path = QPainterPath(QPoint(32, 12))
    path.lineTo(49, 19); path.lineTo(46, 38); path.quadTo(42, 47, 32, 53)
    path.quadTo(22, 47, 18, 38); path.lineTo(15, 19); path.closeSubpath()
    p.setPen(QPen(QColor(color), 2.5)); p.setBrush(Qt.BrushStyle.NoBrush); p.drawPath(path)
    p.setPen(QPen(QColor(color), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawLine(24, 32, 30, 38); p.drawLine(30, 38, 41, 25)
    p.end()
    return QIcon(pix)


def label(text, role='', wrap=False):
    w = QLabel(text)
    w.setTextFormat(Qt.TextFormat.PlainText)
    w.setProperty('role', role)
    w.setWordWrap(wrap)
    return w


def card(parent_layout, warning=False):
    frame = QFrame()
    frame.setObjectName('warning' if warning else 'card')
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(16, 14, 16, 14)
    layout.setSpacing(8)
    parent_layout.addWidget(frame)
    return frame, layout


class SignalBus(QObject):
    event = Signal(object)


class FolderList(QListWidget):
    def __init__(self):
        super().__init__()
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.verticalScrollBar().setSingleStep(16)
        self.setStyleSheet('QScrollBar:vertical { width:10px; }')
        self.setFixedHeight(100)

    def fit_two_rows(self):
        self.ensurePolished()
        self.doItemsLayout()
        row_height = max((self.sizeHintForRow(i) for i in range(min(2, self.count()))),
                         default=self.fontMetrics().height() + 17)
        # Include the stylesheet's border/padding, not just the item heights.
        inset = self.height() - self.viewport().height()
        self.setFixedHeight(2 * row_height + inset + 2)

    def showEvent(self, event):
        super().showEvent(event)
        self.fit_two_rows()

    def wheelEvent(self, event):
        bar = self.verticalScrollBar()
        pixels = event.pixelDelta().y()
        direction = pixels or event.angleDelta().y()
        if (direction > 0 and bar.value() == bar.minimum()) or (direction < 0 and bar.value() == bar.maximum()):
            event.ignore()  # Let the settings page scroll at the list boundary.
        elif pixels:
            bar.setValue(bar.value() - pixels)
            event.accept()
        else:
            super().wheelEvent(event)


class ElidedLabel(QLabel):
    """Keep untrusted names on one line without widening the window."""
    def __init__(self, text='—'):
        super().__init__()
        self.full_text = ''
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setText(text)

    def setText(self, text):
        self.full_text = text or '—'
        self.setToolTip(self.full_text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;'))
        self.refresh()

    def text(self):
        return self.full_text

    def refresh(self):
        super().setText(self.fontMetrics().elidedText(self.full_text, Qt.TextElideMode.ElideRight, max(0, self.contentsRect().width())))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.refresh()


def metadata_rows(layout):
    values = {}
    for key, title in (('map_name', '맵'), ('room_title', '방제'), ('host', '방장'), ('file', '파일명')):
        row = QHBoxLayout(); row.setSpacing(10)
        caption = label(title, 'muted'); caption.setFixedWidth(42); row.addWidget(caption)
        value = ElidedLabel(); row.addWidget(value, 1)
        layout.addLayout(row); values[key] = value
    return values


class TitleBar(QFrame):
    def __init__(self, window, popup=False):
        super().__init__()
        self.setObjectName('titlebar')
        self.owner = window
        row = QHBoxLayout(self)
        row.setContentsMargins(15, 7, 7, 7)
        icon = QLabel(); icon.setPixmap(shield_icon(24).pixmap(24, 24)); row.addWidget(icon)
        row.addWidget(label('맵 알리미', 'section'))
        row.addWidget(label('미리보기' if popup else 'SC:R', 'small'))
        row.addStretch()
        if not popup:
            b = QPushButton('-'); b.setObjectName('window'); b.setFixedSize(30, 28)
            b.clicked.connect(window.showMinimized); row.addWidget(b)
        b = QPushButton('×'); b.setObjectName('close'); b.setFixedSize(30, 28)
        b.clicked.connect(window.close); row.addWidget(b)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            handle = self.owner.windowHandle()
            if handle:
                handle.startSystemMove()


class AlertPopup(QWidget):
    def __init__(self, result, map_name, preview=False, context=None, recorded_at='', parent=None):
        flags = Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
        if not recorded_at:
            flags |= Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.WindowDoesNotAcceptFocus
        super().__init__(parent, flags)
        self.recorded_at = recorded_at
        if not recorded_at:
            self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle('맵 알리미 · 검사 기록' if recorded_at else ('맵 알리미 · 경고' if not preview else '맵 알리미 · 시험 알림'))
        self.setFixedWidth(400)
        root = QVBoxLayout(self); root.setContentsMargins(0, 0, 0, 0)
        shell = QWidget(); shell.setObjectName('shell'); root.addWidget(shell)
        layout = QVBoxLayout(shell); layout.setContentsMargins(0, 0, 0, 0); layout.setSpacing(0)
        head = TitleBar(self, popup=True)
        if not preview:
            head.findChildren(QLabel)[2].setText('검사 기록' if recorded_at else '')
        layout.addWidget(head)
        inner = QVBoxLayout(); inner.setContentsMargins(18, 16, 18, 16); inner.setSpacing(10)
        layout.addLayout(inner)
        if recorded_at:
            inner.addWidget(label(recorded_at, 'muted'))
        title = label(result['title'], 'heading', True); title.setStyleSheet('color:#f5c451'); inner.addWidget(title)
        self.reason = label(result.get('reason', ''), 'gold', True); inner.addWidget(self.reason)
        self.metadata = metadata_rows(inner)
        self.update_metadata(dict(context or {}, map_name=map_name), result)
        button = QPushButton('닫기'); button.setObjectName('primary'); button.clicked.connect(self.close)
        inner.addWidget(button)
        self.setStyleSheet(STYLE)
        self.adjustSize()

    def update_metadata(self, context, result=None):
        for key in ('map_name', 'room_title', 'host'):
            self.metadata[key].setText(context.get(key) or '미확인')
        if result:
            self.metadata['file'].setText(result.get('file') or ('미확인' if self.recorded_at else '확인 중'))


class MainWindow(QWidget):
    def __init__(self, folder, demo=False):
        super().__init__(None, Qt.WindowType.Window | Qt.WindowType.FramelessWindowHint)
        if 'Malgun Gothic' not in QFontDatabase.families():
            fonts = Path(os.environ.get('WINDIR', 'C:/Windows'))/'Fonts'
            for name in ('malgun.ttf', 'malgunbd.ttf'):
                QFontDatabase.addApplicationFont(str(fonts/name))
        self.setWindowTitle('맵 알리미 · SC:R 사기맵 경고')
        self.setWindowIcon(shield_icon())
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.resize(480, 540); self.setMinimumSize(440, 500)
        self.folder, self.demo = Path(folder), demo
        self.folder.mkdir(parents=True, exist_ok=True)
        self.settings = self.load_settings()
        self.bridge = self.service = None
        self.current = None
        self.alerted = set()
        self.popups = []
        self.history_item = None
        self.history_popup = None
        self.last_result = None
        self.quitting = False
        self.bus = SignalBus(); self.bus.event.connect(self.on_event)
        outer = QVBoxLayout(self); outer.setContentsMargins(0, 0, 0, 0)
        shell = QWidget(); shell.setObjectName('shell'); outer.addWidget(shell)
        layout = QVBoxLayout(shell); layout.setContentsMargins(0, 0, 0, 0); layout.setSpacing(0)
        layout.addWidget(TitleBar(self))
        nav = QHBoxLayout(); nav.setContentsMargins(14, 10, 14, 6); layout.addLayout(nav)
        self.tabs = []
        for i, title in enumerate(('맵 감지', '설정')):
            b = QPushButton(title); b.setObjectName('tab'); b.setCheckable(True)
            b.clicked.connect(lambda _, n=i: self.select_tab(n)); nav.addWidget(b); self.tabs.append(b)
        nav.addStretch()
        self.state = label('감지 꺼짐'); self.state.setObjectName('pill'); nav.addWidget(self.state)
        self.stack = QStackedWidget(); layout.addWidget(self.stack, 1)
        self.build_home(); self.build_settings(); self.select_tab(0)
        footer = QHBoxLayout(); footer.setContentsMargins(18, 4, 8, 7)
        self.footer = label('외부 전송 없음', 'small'); footer.addWidget(self.footer)
        footer.addStretch(); footer.addWidget(QSizeGrip(self)); layout.addLayout(footer)
        self.setStyleSheet(STYLE)
        self.tray = QSystemTrayIcon(shield_icon(48), self)
        self.tray.setToolTip('맵 알리미 · 감지 꺼짐')
        menu = QMenu(); menu.addAction('맵 알리미 열기', self.restore)
        menu.addAction('종료', self.quit_app)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda reason: self.restore() if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None)
        self.tray.messageClicked.connect(self.restore)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()
        if not demo:
            from .service import InspectionService
            self.service = InspectionService(self.folder, self.settings['roots'], self.bus.event.emit)

    def load_settings(self):
        settings = dict(alert='both', sound=False, close_to_tray=True, roots=default_map_roots())
        try:
            p = self.folder/'settings.json'
            if p.stat().st_size > 32768: return settings
            value = json.loads(p.read_text(encoding='utf-8'))
            if value.get('alert') in ('popup', 'tray', 'both'): settings['alert'] = value['alert']
            for key in ('sound', 'close_to_tray'):
                if type(value.get(key)) is bool: settings[key] = value[key]
            if isinstance(value.get('roots'), list):
                settings['roots'] = [x for x in value['roots'][:16] if isinstance(x, str) and len(x) < 500 and not x.startswith('\\\\')]
        except (OSError, ValueError, AttributeError):
            pass
        return settings

    def save_settings(self):
        try:
            temp = self.folder/'settings.tmp'
            temp.write_text(json.dumps(self.settings, ensure_ascii=False, indent=2), encoding='utf-8')
            temp.replace(self.folder/'settings.json')
        except OSError:
            self.footer.setText('설정을 저장하지 못했습니다. 저장 폴더 권한을 확인해 주세요.')

    def page(self):
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        page = QWidget(); page.setObjectName('page')
        box = QVBoxLayout(page); box.setContentsMargins(16, 6, 16, 6); box.setSpacing(12)
        scroll.setWidget(page); self.stack.addWidget(scroll)
        return box

    def build_home(self):
        box = self.page()
        self.map_card, content = card(box)
        self.verdict = label('방 입장 대기', 'heading', True); content.addWidget(self.verdict)
        self.reason = label('', 'gold', True); content.addWidget(self.reason)
        self.metadata = metadata_rows(content)
        self.map_name = self.metadata['map_name']; self.detail = self.metadata['file']
        content.addSpacing(4)
        self.start = QPushButton('감지 시작'); self.start.setObjectName('primary'); self.start.clicked.connect(self.toggle)
        content.addWidget(self.start)
        self.connection = ElidedLabel('수신부 관리자 권한 필요'); self.connection.setProperty('role', 'small'); content.addWidget(self.connection)
        row = QHBoxLayout(); box.addLayout(row)
        row.addWidget(label('최근 검사', 'section')); row.addStretch()
        self.index_label = label('맵 폴더 확인 중' if not self.demo else '미리보기', 'small'); row.addWidget(self.index_label)
        self.history_list = QListWidget(); self.history_list.setMinimumHeight(60); self.history_list.setMaximumHeight(110)
        self.history_list.setObjectName('history')
        self.history_list.setCursor(Qt.CursorShape.PointingHandCursor)
        self.history_list.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.history_list.itemClicked.connect(self.open_history)
        self.history_list.itemActivated.connect(self.open_history)
        box.addWidget(self.history_list, 1)

    def build_settings(self):
        box = self.page()
        _, content = card(box)
        row = QHBoxLayout(); content.addLayout(row)
        row.addWidget(label('알림', 'section')); row.addStretch()
        self.mode = QComboBox()
        for title, value in [('별도 경고창 + 트레이', 'both'), ('별도 경고창', 'popup'), ('트레이 알림', 'tray')]:
            self.mode.addItem(title, value)
        self.mode.setCurrentIndex(self.mode.findData(self.settings['alert']))
        self.mode.currentIndexChanged.connect(self.change_settings); row.addWidget(self.mode)
        self.mode.setToolTip('트레이 알림은 Windows 알림 설정을 따릅니다.')
        self.sound = QCheckBox('경고음'); self.sound.setChecked(self.settings['sound'])
        self.sound.toggled.connect(self.change_settings); content.addWidget(self.sound)
        self.to_tray = QCheckBox('창을 닫으면 트레이로'); self.to_tray.setChecked(self.settings['close_to_tray'])
        self.to_tray.toggled.connect(self.change_settings); content.addWidget(self.to_tray)
        b = QPushButton('알림 미리보기'); b.clicked.connect(self.preview); content.addWidget(b)
        _, content = card(box)
        row = QHBoxLayout(); content.addLayout(row); row.addWidget(label('맵 폴더', 'section')); row.addStretch()
        self.folders = FolderList(); self.folders.addItems(self.settings['roots'])
        self.folders.setTextElideMode(Qt.TextElideMode.ElideMiddle); content.addWidget(self.folders)
        for i in range(self.folders.count()): self.folders.item(i).setToolTip(self.folders.item(i).text())
        row = QHBoxLayout(); content.addLayout(row)
        b = QPushButton('폴더 추가'); b.clicked.connect(self.add_folder); row.addWidget(b)
        b = QPushButton('선택 제거'); b.clicked.connect(self.remove_folder); row.addWidget(b); row.addStretch()
        box.addStretch()

    def change_settings(self, *args):
        self.settings.update(alert=self.mode.currentData(), sound=self.sound.isChecked(), close_to_tray=self.to_tray.isChecked())
        self.save_settings()

    def add_folder(self):
        path = QFileDialog.getExistingDirectory(self, 'StarCraft 맵 폴더 선택')
        if path and path not in self.settings['roots'] and len(self.settings['roots']) < 16:
            if not local_path(path):
                QMessageBox.information(self, '로컬 폴더만 지원', '외부 통신을 하지 않도록 이 PC의 로컬 폴더만 검사합니다.'); return
            self.settings['roots'].append(path); self.folders.addItem(path)
            self.folders.item(self.folders.count()-1).setToolTip(path); self.roots_changed()

    def remove_folder(self):
        row = self.folders.currentRow()
        if row >= 0:
            self.folders.takeItem(row); self.settings['roots'].pop(row); self.roots_changed()

    def roots_changed(self):
        self.folders.fit_two_rows()
        self.save_settings()
        if self.service: self.service.submit(dict(kind='roots', roots=list(self.settings['roots'])))

    def select_tab(self, n):
        self.stack.setCurrentIndex(n)
        for i, b in enumerate(self.tabs): b.setChecked(i == n)

    def toggle(self):
        if self.demo:
            self.connection.setText('미리보기 모드입니다. 실제 연결은 py map.py로 실행해 주세요.'); return
        if self.bridge and self.bridge.alive:
            self.bridge.stop(); self.start.setEnabled(False)
            QTimer.singleShot(500, self.stopped)
            return
        from .bridge import ReceiverBridge
        self.bridge = ReceiverBridge(self.bus.event.emit)
        self.bridge.start(); self.start.setText('감지 중지')

    def stopped(self):
        if self.bridge and self.bridge.alive:
            QTimer.singleShot(300, self.stopped); return
        self.start.setEnabled(True); self.start.setText('감지 시작')
        self.state.setText('감지 꺼짐'); self.connection.setText('감지가 중지되었습니다.')
        self.on_event({'kind': 'leave'})

    def on_event(self, event):
        kind = event.get('kind')
        if kind == 'status':
            state = event['state']
            self.state.setText({'waiting': 'SC:R 대기', 'listening': '감지 중', 'starting': '연결 중', 'error': '연결 오류'}.get(state, state))
            self.connection.setText(event['detail']); self.tray.setToolTip('맵 알리미 · '+self.state.text())
            if state == 'error': self.start.setText('다시 연결')
        elif kind == 'index':
            self.index_label.setText(f'로컬 맵 {event["count"]:,}개')
        elif kind == 'service_error':
            self.verdict.setText('검사 오류'); self.reason.setText(event['detail'])
        elif kind in ('entered', 'leave'):
            for popup in list(self.popups):
                popup.close()
            self.current = None; self.alerted.clear(); self.last_result = None; self.history_item = None
            if self.service: self.service.submit(event)
            self.verdict.setText('맵 정보 수신 대기' if kind == 'entered' else '방 입장 대기')
            self.reason.clear(); self.verdict.setToolTip(''); self.verdict.setStyleSheet('')
            for value in self.metadata.values(): value.setText('—')
        elif kind == 'map':
            same = self.current and (self.current['room'], self.current['digest']) == (event['room'], event['digest'])
            self.current = event
            for key in ('map_name', 'room_title', 'host'):
                self.metadata[key].setText(event.get(key) or '미확인')
            if not same:
                for popup in list(self.popups): popup.close()
                self.last_result = None; self.history_item = None
                self.verdict.setText('검사 중'); self.reason.clear()
                self.verdict.setToolTip(''); self.detail.setText('확인 중'); self.verdict.setStyleSheet('')
                if self.service: self.service.submit(event)
            else:
                for popup in list(self.popups): popup.update_metadata(self.current, self.last_result)
                self.update_history()
        elif kind == 'result':
            ctx, result = event['context'], event['result']
            if not self.current or (ctx['room'], ctx['digest']) != (self.current['room'], self.current['digest']): return
            self.verdict.setText(result['title']); self.reason.setText(result.get('reason', ''))
            self.last_result = result
            self.verdict.setToolTip(result.get('basis', ''))
            self.detail.setText(result.get('file') or '확인 중')
            for popup in list(self.popups): popup.update_metadata(self.current, result)
            tone = '#ff877a' if result['status'] == 'danger' else '#f5c451' if result['status'] == 'warning' else '#e8ecf6'
            self.verdict.setStyleSheet(f'color:{tone}')
            self.update_history()
            key = (ctx['room'], ctx['digest'])
            if result['status'] in ('warning', 'danger') and key not in self.alerted:
                self.alerted.add(key); self.show_alert(result, self.current['map_name'])

    def update_history(self):
        if not self.current or not self.last_result or self.last_result['status'] == 'pending':
            return
        if self.history_item is None:
            self.history_list.insertItem(0, '')
            self.history_item = self.history_list.item(0)
            self.history_item.setData(Qt.ItemDataRole.UserRole, {'time': time.strftime('%Y-%m-%d %H:%M:%S')})
            while self.history_list.count() > 50: self.history_list.takeItem(50)
        entry = self.history_item.data(Qt.ItemDataRole.UserRole)
        # Independent snapshots: changing rooms must not change past details.
        entry.update(context=dict(self.current), result=dict(self.last_result))
        self.history_item.setData(Qt.ItemDataRole.UserRole, entry)
        text = f'{entry["time"][11:16]}   {self.current["map_name"] or "이름 미확인"}  ·  {self.last_result["title"]}  ›'
        self.history_item.setText(text)
        self.history_item.setToolTip(text + '\n클릭하여 상세 보기')

    def open_history(self, item):
        entry = item.data(Qt.ItemDataRole.UserRole)
        if not entry or 'result' not in entry:
            return
        if self.history_popup:
            self.history_popup.close()
        popup = AlertPopup(entry['result'], entry['context'].get('map_name', ''),
                           context=entry['context'], recorded_at=entry['time'], parent=self)
        self.history_popup = popup
        popup.destroyed.connect(lambda: setattr(self, 'history_popup', None) if self.history_popup is popup else None)
        screen = QApplication.screenAt(self.frameGeometry().center()) or QApplication.primaryScreen()
        area = screen.availableGeometry()
        popup.move(max(area.left(), min(self.x() + (self.width()-popup.width())//2, area.right()-popup.width())),
                   max(area.top(), min(self.y()+80, area.bottom()-popup.height())))
        popup.show()

    def preview(self):
        self.show_alert(dict(status='danger', title='사기맵입니다',
                            reason='5시 미네랄 18개 겹침', file='투혼.scx'), '투혼 · 예시', True)

    def show_alert(self, result, name, preview=False):
        mode = self.settings['alert']
        tray_ok = QSystemTrayIcon.isSystemTrayAvailable() and QSystemTrayIcon.supportsMessages()
        if mode in ('both', 'tray') and tray_ok:
            self.tray.showMessage('맵 알리미 · 시험 알림' if preview else result['title'],
                                  f'{name}\n{result.get("reason", "")}', QSystemTrayIcon.MessageIcon.Warning, 10000)
        if mode in ('both', 'popup') or not tray_ok:
            for previous in list(self.popups):
                previous.close()
            context = dict(room_title='3:3 투혼', host='Player') if preview else self.current
            popup = AlertPopup(result, name, preview, context=context)
            screen = QApplication.screenAt(self.frameGeometry().center()) or QApplication.primaryScreen()
            area = screen.availableGeometry()
            popup.move(area.right()-popup.width()-24, area.top()+24)
            self.popups.append(popup)
            popup.destroyed.connect(lambda: self.popups.remove(popup) if popup in self.popups else None)
            popup.show()
        if self.settings['sound']:
            import winsound
            winsound.PlaySound('SystemExclamation', winsound.SND_ALIAS | winsound.SND_ASYNC | winsound.SND_NODEFAULT)

    def restore(self):
        self.showNormal(); self.raise_(); self.activateWindow()

    def closeEvent(self, event):
        if not self.quitting and self.settings['close_to_tray'] and self.tray.isVisible() and not self.demo:
            self.hide(); event.ignore(); return
        self.quit_app(); event.accept()

    def quit_app(self):
        if self.quitting: return
        self.quitting = True
        if self.history_popup: self.history_popup.close()
        if self.bridge: self.bridge.stop()
        if self.service: self.service.close()
        self.tray.hide()
        QApplication.instance().quit()


def run(args):
    app = QApplication.instance() or QApplication([])
    app.setApplicationName('SCMapAlert'); app.setApplicationDisplayName('맵 알리미')
    app.setFont(QFont('Malgun Gothic', 10)); app.setQuitOnLastWindowClosed(False)
    folder = args.data_dir or data_dir(); folder.mkdir(parents=True, exist_ok=True)
    lock = QLockFile(str(folder/'application.lock'))
    if not lock.tryLock(0):
        QMessageBox.information(None, '맵 알리미', '이미 실행 중입니다. 작업 표시줄의 트레이 아이콘을 확인해 주세요.')
        return 1
    window = MainWindow(folder, args.demo)
    window.show()
    result = app.exec()
    lock.unlock()
    return result
