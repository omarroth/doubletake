#!/usr/bin/env python3
"""DoubleTake Cast: a small tray app around the doubletake AirPlay sender.

It runs doubletake as a private background process, talks to it over its JSON
control socket, and can create a virtual monitor so that the TV is an extra
display instead of a copy of one you already have.
"""
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
from collections import deque
from pathlib import Path

from PyQt6.QtCore import (QObject, QPointF, QProcess, QProcessEnvironment, QRectF,
                          QSettings, Qt, QTimer, pyqtSignal)
from PyQt6.QtGui import (QColor, QGuiApplication, QIcon, QPainter, QPainterPath, QPen,
                         QPixmap)
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
from PyQt6.QtWidgets import (QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout,
                             QFrame, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QMenu,
                             QPlainTextEdit, QPushButton, QScrollArea, QSlider, QSpinBox,
                             QSystemTrayIcon, QToolButton, QVBoxLayout, QWidget)

APP_ID = "doubletake-cast"
APP_NAME = "DoubleTake Cast"
MONITOR_NAME = "DoubleTake-TV"
HOME = Path.home()
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME") or HOME / ".config") / APP_ID
RUNTIME_DIR = Path(os.environ.get("XDG_RUNTIME_DIR") or "/tmp")
SOCKET_PATH = str(RUNTIME_DIR / f"{APP_ID}-{os.getuid()}.sock")
CREDS = CONFIG_DIR / "credentials.json"
TOKENS = CONFIG_DIR / "screens.json"
AUTOSTART = CONFIG_DIR.parent / "autostart" / f"{APP_ID}.desktop"

EXTEND, MIRROR, AUDIO, PLAY, TEST = "extend", "mirror", "audio", "play", "test"
MODES = [
    (EXTEND, "Extra display (third monitor)"),
    (MIRROR, "Copy one of my screens"),
    (AUDIO, "Sound only"),
    (PLAY, "Play a video file or link"),
    (TEST, "Test pattern (checks the connection)"),
]
# name: resolution, fps, bitrate kbps (0 = automatic), latency ms (0 = automatic)
PRESETS = {
    "Smooth motion": ("1920x1080", 60, 0, 300),
    "Steady (weak Wi-Fi)": ("1920x1080", 30, 5000, 500),
    "Lightest": ("1280x720", 30, 3000, 500),
    "Sharpest": ("max", 30, 0, 300),
    "doubletake defaults": ("max", 30, 0, 0),
}
DEFAULTS = {
    "target": "", "port": 0, "mode": EXTEND, "media": "",
    "resolution": "1920x1080", "fps": 60, "bitrate": 0, "latency": 300,
    "hwaccel": "auto", "codec": "auto", "audio": True, "audio_source": "monitor",
    "cursor": True, "port_range": "60000-60010", "debug": False, "binary": "",
}


# ---------------------------------------------------------------- helpers

def read_json(path):
    try:
        data = json.loads(Path(path).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path, data):
    """Write privately and atomically: these files hold pairing keys."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp, path)


def find_binary(override=""):
    if override:
        return override if os.access(override, os.X_OK) else None
    bundled = Path(__file__).resolve().parent / "doubletake"   # installed next to this file
    if os.access(bundled, os.X_OK):
        return str(bundled)
    found = shutil.which("doubletake")
    if found:
        return found
    for path in ("/usr/local/bin/doubletake", HOME / "doubletake/bin/doubletake"):
        if os.access(path, os.X_OK):
            return str(path)
    return None


def with_parent_guard(cmd):
    """Make the child stop if this app dies, so nothing is left streaming."""
    guard = shutil.which("setpriv")
    return [guard, "--pdeathsig", "TERM", *cmd] if guard else cmd


def import_pairing():
    """Reuse a pairing made on the command line, so the TV needs no new code."""
    if CREDS.exists():
        return
    for path in (HOME / "doubletake/airplay-credentials.json",
                 CONFIG_DIR.parent / "doubletake/credentials.json",
                 HOME / "airplay-credentials.json"):
        data = read_json(path)
        if data:
            for entry in data.values():
                if isinstance(entry, dict):
                    entry.pop("restore_token", None)
            write_json(CREDS, data)
            return


def swap_screen_choice(new_mode, forget=False):
    """Keep one remembered screen per mode.

    doubletake stores a single remembered screen per TV. Without this, choosing
    'extra display' could silently reuse your own monitor from an earlier copy.
    Call only while doubletake is stopped.
    """
    creds, state = read_json(CREDS), read_json(TOKENS)
    tokens = state.setdefault("tokens", {})
    old = state.get("active")
    for device, entry in creds.items():
        if not isinstance(entry, dict):
            continue
        token = entry.pop("restore_token", None)
        if old and token:
            tokens.setdefault(old, {})[device] = token
    if forget:
        tokens.pop(new_mode, None)
    for device, token in tokens.get(new_mode, {}).items():
        if isinstance(creds.get(device), dict):
            creds[device]["restore_token"] = token
    state["active"] = new_mode
    if creds:
        write_json(CREDS, creds)
    write_json(TOKENS, state)


def build_args(cfg):
    args = ["-daemonize", "-socket", SOCKET_PATH, "-creds", str(CREDS),
            "-fps", str(cfg["fps"]), "-resolution", cfg["resolution"],
            "-bitrate", str(cfg["bitrate"]), "-target-latency-ms", str(cfg["latency"]),
            "-hwaccel", cfg["hwaccel"], "-video-codec", cfg["codec"],
            "-audio-source", cfg["audio_source"]]
    if cfg["port_range"]:
        args += ["-port-range", cfg["port_range"]]
    if not cfg["audio"] and cfg["mode"] != AUDIO:
        args.append("-no-audio")
    if not cfg["cursor"]:
        args.append("-no-cursor")
    if cfg["mode"] == AUDIO:
        args.append("-no-video")
    if cfg["mode"] == TEST:
        args.append("-test")
    if cfg["debug"]:
        args.append("-debug")
    return args


def check_config(cfg):
    if not cfg["target"]:
        return "Pick your TV first, or type its IP address."
    if re.search(r"\s", cfg["target"]) or cfg["target"].startswith("-"):
        return "That TV address doesn't look right. Use an IP like 192.168.1.77."
    if cfg["resolution"] != "max" and not re.fullmatch(r"\d{3,4}x\d{3,4}", cfg["resolution"]):
        return "Resolution should look like 1920x1080."
    if cfg["port_range"]:
        match = re.fullmatch(r"(\d+)-(\d+)", cfg["port_range"])
        if not match or not 1 <= int(match[1]) <= int(match[2]) - 2 <= 65533:
            return "UDP ports should be a range of at least 3, like 60000-60010."
    if cfg["mode"] == PLAY and not cfg["media"]:
        return "Choose a video file or paste a link."
    return ""


def app_icon(active=False, size=128):
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 64, size / 64)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#2f6fed"))
    p.drawRoundedRect(QRectF(3, 9, 58, 40), 8, 8)
    p.drawRoundedRect(QRectF(20, 53, 24, 5), 2.5, 2.5)
    p.setPen(QPen(QColor("white"), 5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                  Qt.PenJoinStyle.RoundJoin))
    p.drawLine(QPointF(18, 29), QPointF(44, 29))
    path = QPainterPath(QPointF(35, 19))
    path.lineTo(45, 29)
    path.lineTo(35, 39)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawPath(path)
    if active:
        p.setPen(QPen(QColor("white"), 3))
        p.setBrush(QColor("#1fb455"))
        p.drawEllipse(QPointF(51, 51), 10, 10)
    p.end()
    return QIcon(pix)


def as_bool(func):
    return lambda checked=False: func(bool(checked))


# ---------------------------------------------------------------- virtual monitor

class VirtualMonitor(QObject):
    """Creates and removes the extra monitor. Supports KDE Plasma and Hyprland."""
    ready = pyqtSignal()
    failed = pyqtSignal(str)
    lost = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.proc = None
        self.hypr = False
        self.size = None
        self.before = set()
        self.is_ready = False
        self.output = ""
        self.tries = 0
        self.timer = QTimer(self, interval=200)
        self.timer.timeout.connect(self._check)

    @staticmethod
    def support():
        desktop = os.environ.get("XDG_CURRENT_DESKTOP", "").lower()
        if not os.environ.get("WAYLAND_DISPLAY"):
            return "", "An extra display needs a Wayland session. Log out and pick the Wayland one."
        if "kde" in desktop:
            if shutil.which("krfb-virtualmonitor"):
                return "kde", ""
            return "", "Install the krfb package first: sudo pacman -S krfb"
        if "hyprland" in desktop:
            return "hyprland", ""
        return "", (f"The extra display works on KDE Plasma and Hyprland, not on "
                    f"{desktop or 'this desktop'}. Copying a screen still works.")

    def screen(self):
        screens = QGuiApplication.screens()
        for screen in screens:
            if MONITOR_NAME in screen.name():
                return screen
        return next((s for s in screens if s.name() not in self.before), None)

    def create(self, size):
        if self.is_ready and self.size == size:
            self.ready.emit()
            return
        self.remove()
        kind, problem = self.support()
        if problem:
            self.failed.emit(problem)
            return
        self.size, self.tries, self.output = size, 0, ""
        self.before = {s.name() for s in QGuiApplication.screens()}
        if kind == "hyprland":
            self.hypr = True
            for cmd in (["output", "create", "headless", MONITOR_NAME],
                        ["keyword", "monitor", f"{MONITOR_NAME},{size}@60,auto,1"]):
                try:
                    done = subprocess.run(["hyprctl", *cmd], capture_output=True, text=True, timeout=5)
                    self.output += done.stdout + done.stderr
                except (OSError, subprocess.SubprocessError) as err:
                    self.output += str(err)
        else:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            # krfb also offers the monitor over VNC. Nobody needs that here, so it
            # gets a throwaway password that is never shown.
            cmd = with_parent_guard(["krfb-virtualmonitor", "--resolution", size, "--name", MONITOR_NAME,
                                     "--password", secrets.token_hex(4), "--port", str(port)])
            proc = QProcess(self)
            proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
            proc.readyRead.connect(lambda: self._read(proc))
            proc.finished.connect(lambda *_: self._ended(proc))
            self.proc = proc
            proc.start(cmd[0], cmd[1:])
        self.timer.start()

    def _read(self, proc):
        self.output = (self.output + bytes(proc.readAll()).decode(errors="replace"))[-2000:]

    def _ended(self, proc):
        proc.deleteLater()
        if proc is not self.proc:
            return
        was_ready = self.is_ready
        self.proc, self.is_ready = None, False
        self.timer.stop()
        if was_ready:
            self.lost.emit()
        else:
            self.failed.emit("The extra display couldn't be created. " + self.output.strip()[-300:])

    def _check(self):
        self.tries += 1
        if self.screen():
            self.timer.stop()
            self.is_ready = True
            self.ready.emit()
        elif self.tries > 50:
            detail = self.output.strip()[-300:]
            self.remove()
            self.failed.emit("The extra display didn't appear. " + detail)

    def remove(self):
        self.timer.stop()
        self.is_ready, self.size = False, None
        if self.hypr:
            self.hypr = False
            try:
                subprocess.run(["hyprctl", "output", "remove", MONITOR_NAME], capture_output=True, timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
        proc, self.proc = self.proc, None
        if proc:
            proc.terminate()
            if not proc.waitForFinished(2000):
                proc.kill()
                proc.waitForFinished(1000)


# ---------------------------------------------------------------- controller

class Caster(QObject):
    changed = pyqtSignal()
    devices_changed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.state = "idle"        # idle, starting, connecting, pin, streaming
        self.error = ""
        self.warning = ""
        self.stream = {}
        self.devices = []
        self.cfg = None
        self.password = ""
        self.forget = False
        self.proc = None
        self.proc_kind = ""        # "browse" or "cast"
        self.log = deque(maxlen=600)
        self.connect_sent = False
        self.boot_tries = 0
        self.volume = None
        self.want_browse = False
        self.browse_cfg = dict(DEFAULTS)
        self.sockets = set()
        self.monitor = VirtualMonitor(self)
        self.monitor.ready.connect(self._launch_cast)
        self.monitor.failed.connect(self.stop)
        self.monitor.lost.connect(lambda: self.stop("The extra display was closed."))
        self.poll = QTimer(self, interval=1000)
        self.poll.timeout.connect(self._poll)

    @property
    def active(self):
        return self.state != "idle"

    # -- process

    def _start_process(self, cfg, kind):
        self._stop_process()
        binary = find_binary(cfg["binary"])
        if not binary:
            self.stop("Can't find the doubletake program. Run install.sh again, "
                      "or set its location under Advanced.")
            return
        CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        env = QProcessEnvironment.systemEnvironment()
        env.remove("DOUBLETAKE_CODE")
        if kind == "cast":
            if self.password:
                env.insert("DOUBLETAKE_CODE", self.password)
            swap_screen_choice(EXTEND if cfg["mode"] == EXTEND else MIRROR, self.forget)
            self.forget = False
        proc = QProcess(self)
        proc.setProcessEnvironment(env)
        proc.setWorkingDirectory(str(HOME))
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        proc.readyRead.connect(lambda: self._read_log(proc))
        proc.finished.connect(lambda *_: self._process_ended(proc))
        self.proc, self.proc_kind, self.boot_tries = proc, kind, 0
        self.connect_sent = False
        cmd = with_parent_guard([binary, *build_args(cfg)])
        proc.start(cmd[0], cmd[1:])
        self.poll.start(300)

    def _read_log(self, proc):
        for line in bytes(proc.readAll()).decode(errors="replace").splitlines():
            self.log.append(line)

    def _process_ended(self, proc):
        proc.deleteLater()
        if proc is not self.proc:
            return
        self.proc = None
        last = next((line for line in reversed(self.log) if line.strip()), "")
        if self.active:
            self.stop("doubletake stopped. " + re.sub(r"^\d\S+ \d\S+ ", "", last)[:300])

    def _stop_process(self):
        self.poll.stop()
        proc, self.proc = self.proc, None
        pending, self.sockets = self.sockets, set()
        for sock in pending:
            sock.abort()
            sock.deleteLater()
        if proc and proc.state() != QProcess.ProcessState.NotRunning:
            proc.terminate()
            if not proc.waitForFinished(4000):
                proc.kill()
                proc.waitForFinished(1000)

    # -- socket

    def send(self, request, on_reply=None):
        sock = QLocalSocket(self)
        self.sockets.add(sock)

        def finish():
            if sock not in self.sockets:
                return
            self.sockets.discard(sock)
            raw = bytes(sock.readAll())
            sock.deleteLater()
            try:
                reply = json.loads(raw)
            except ValueError:
                reply = None
            if on_reply:
                on_reply(reply)

        sock.connected.connect(lambda: sock.write((json.dumps(request) + "\n").encode()))
        sock.disconnected.connect(finish)
        sock.errorOccurred.connect(lambda *_: finish())
        sock.connectToServer(SOCKET_PATH)

    def _poll(self):
        if self.proc and not self.sockets:
            self.send({"cmd": "status"}, self._on_status)

    def _on_status(self, reply):
        if reply is None:
            self.boot_tries += 1
            if self.boot_tries > 40 and self.active:
                self.stop("doubletake isn't responding.")
            return
        self.boot_tries = 0
        self.poll.setInterval(1000)
        self.send({"cmd": "devices"}, self._on_devices)
        if self.proc_kind != "cast":
            return
        if not self.connect_sent:
            self._connect_tv()
            return
        stream = next((s for s in reply.get("streams") or []
                       if s.get("device_ip") == self.cfg["target"]), None)
        if stream is None:
            fallback = "The TV ended the connection." if self.state == "streaming" else "Couldn't connect to the TV."
            self.stop(reply.get("error") or fallback)
            return
        first = self.state != "streaming" and stream["state"] == "streaming"
        self.stream = stream
        self._set_state({"pin_required": "pin", "streaming": "streaming"}.get(stream["state"], "connecting"))
        if first:
            self._check_source(stream.get("source"))
            if stream.get("has_audio"):
                self.send({"cmd": "volume", "target": self.cfg["target"]}, self._on_volume)

    def _connect_tv(self):
        self.connect_sent = True
        request = {"cmd": "connect", "target": self.cfg["target"]}
        if self.cfg["port"]:
            request["port"] = self.cfg["port"]
        device = next((d for d in self.devices if d["ip"] == self.cfg["target"]), None)
        if device and device.get("device_id"):
            request["device_id"] = device["device_id"]
        if self.cfg["mode"] == PLAY:
            request.update(cmd="play", media_source=self.cfg["media"])
        self._set_state("connecting")
        self.send(request, self._on_connect)

    def _on_connect(self, reply):
        if reply and not reply.get("ok"):
            self.stop(reply.get("error") or "Couldn't connect to the TV.")

    def _on_devices(self, reply):
        found = (reply or {}).get("devices") or []
        # A fresh process needs a few seconds to find TVs again; keep the old list.
        merged = {d["ip"]: d for d in self.devices}
        merged.update({d["ip"]: d for d in found if d.get("ip")})
        merged = sorted(merged.values(), key=lambda d: d["name"].lower())
        if merged != self.devices:
            self.devices = merged
            self.devices_changed.emit()

    def _on_volume(self, reply):
        if reply and reply.get("ok") and reply.get("volume_db") is not None:
            self.volume = float(reply["volume_db"])
            self.changed.emit()

    def _check_source(self, source):
        self.warning = ""
        screen = self.monitor.screen() if self.cfg["mode"] == EXTEND else None
        if screen and source and source.get("has_position"):
            corner = screen.geometry().topLeft()
            if (source.get("x"), source.get("y")) != (corner.x(), corner.y()):
                self.warning = ("The TV is showing one of your own monitors. Press “Choose screen again” "
                                f"and pick {MONITOR_NAME}.")
        self.changed.emit()

    # -- actions

    def _set_state(self, state):
        self.state = state
        self.changed.emit()

    def start(self, cfg, password=""):
        problem = check_config(cfg)
        if problem:
            self.error = problem
            self.changed.emit()
            return
        self.cfg, self.password = dict(cfg), password
        self.error = self.warning = ""
        self.stream, self.volume = {}, None
        self._stop_process()
        self._set_state("starting")
        if cfg["mode"] == EXTEND:
            self.monitor.create(cfg["resolution"] if cfg["resolution"] != "max" else "1920x1080")
        else:
            self.monitor.remove()
            self._launch_cast()

    def _launch_cast(self):
        if self.state == "starting":
            self._start_process(self.cfg, "cast")

    def choose_again(self, cfg, password=""):
        self.forget = True
        self.start(cfg, password)

    def submit_pin(self, value):
        self.send({"cmd": "connect", "target": self.cfg["target"], "pin": value}, self._on_connect)
        self._set_state("connecting")

    def set_mute(self, muted):
        self.send({"cmd": "mute" if muted else "unmute", "target": self.cfg["target"]})

    def set_volume(self, level):
        self.volume = float(level)
        self.send({"cmd": "volume", "target": self.cfg["target"], "volume_db": float(level)})

    def stop(self, error=""):
        self._stop_process()
        self.monitor.remove()
        self.error, self.warning = error, ""
        self.stream, self.volume = {}, None
        self._set_state("idle")
        QTimer.singleShot(0, self.sync_browse)

    def browse(self, wanted, cfg=None):
        """Look for TVs only while the window is open."""
        self.want_browse = wanted
        if cfg:
            self.browse_cfg = dict(cfg)
        self.sync_browse()

    def sync_browse(self):
        if self.active:
            return
        binary = self.browse_cfg["binary"]
        if self.want_browse and not self.proc and find_binary(binary):
            self._start_process({**DEFAULTS, "binary": binary, "port_range": ""}, "browse")
        elif not self.want_browse and self.proc:
            self._stop_process()

    def shutdown(self):
        self.want_browse = False
        self._stop_process()
        self.monitor.remove()


# ---------------------------------------------------------------- window

class Window(QWidget):
    def __init__(self, caster, settings):
        super().__init__()
        self.caster, self.settings = caster, settings
        self.loading = True
        self.really_quit = False
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(app_icon())
        self._build()
        self._build_tray()
        self.load()
        self.loading = False
        caster.changed.connect(self.refresh)
        caster.devices_changed.connect(self.fill_devices)
        self.on_edit()

    # -- layout

    def _build(self):
        body = QWidget()
        page = QVBoxLayout(body)
        page.setSpacing(12)

        head = QHBoxLayout()
        self.badge = QLabel()
        self.status = QLabel()
        font = self.status.font()
        font.setPointSizeF(font.pointSizeF() * 1.35)
        font.setBold(True)
        self.status.setFont(font)
        self.detail = QLabel()
        self.detail.setWordWrap(True)
        words = QVBoxLayout()
        words.setSpacing(2)
        words.addWidget(self.status)
        words.addWidget(self.detail)
        head.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignTop)
        head.addLayout(words, 1)
        page.addLayout(head)

        self.notice = QLabel()
        self.notice.setWordWrap(True)
        self.notice.setTextFormat(Qt.TextFormat.PlainText)
        self.notice.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.notice.setFrameShape(QFrame.Shape.StyledPanel)
        self.notice.setMargin(8)
        page.addWidget(self.notice)

        self.pin_box = QWidget()
        pin_row = QHBoxLayout(self.pin_box)
        pin_row.setContentsMargins(0, 0, 0, 0)
        self.pin_label = QLabel()
        self.pin = QLineEdit()
        self.pin.returnPressed.connect(self.send_pin)
        pin_button = QPushButton("Pair")
        pin_button.clicked.connect(self.send_pin)
        pin_row.addWidget(self.pin_label)
        pin_row.addWidget(self.pin, 1)
        pin_row.addWidget(pin_button)
        page.addWidget(self.pin_box)

        grow = QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow
        form = self.form = QFormLayout()
        form.setFieldGrowthPolicy(grow)
        self.target = QComboBox(editable=True)
        self.target.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.target.lineEdit().setPlaceholderText("Looking for TVs… or type an IP address")
        form.addRow("TV", self.target)
        self.mode = self._combo(MODES)
        form.addRow("Show", self.mode)
        self.media_row = QWidget()
        media = QHBoxLayout(self.media_row)
        media.setContentsMargins(0, 0, 0, 0)
        self.media = QLineEdit(placeholderText="File path or https:// link")
        pick = QPushButton("Browse…")
        pick.clicked.connect(self.pick_media)
        media.addWidget(self.media, 1)
        media.addWidget(pick)
        form.addRow("Video", self.media_row)
        page.addLayout(form)

        buttons = QHBoxLayout()
        self.main_button = QPushButton()
        self.main_button.setMinimumHeight(38)
        self.main_button.clicked.connect(self.main_action)
        self.apply_button = QPushButton("Apply changes")
        self.apply_button.setMinimumHeight(38)
        self.apply_button.setToolTip("Reconnects with the new settings")
        self.apply_button.clicked.connect(self.start)
        buttons.addWidget(self.main_button, 1)
        buttons.addWidget(self.apply_button, 1)
        page.addLayout(buttons)

        self.live = QWidget()
        live = QHBoxLayout(self.live)
        live.setContentsMargins(0, 0, 0, 0)
        self.mute = QCheckBox("Mute TV")
        self.mute.clicked.connect(as_bool(self.caster.set_mute))
        self.volume_label = QLabel("Volume")
        self.volume = QSlider(Qt.Orientation.Horizontal, minimum=-30, maximum=0)
        self.volume.setAccessibleName("TV volume")
        self.volume.sliderReleased.connect(lambda: self.caster.set_volume(self.volume.value()))
        live.addWidget(self.mute)
        live.addWidget(self.volume_label)
        live.addWidget(self.volume, 1)
        page.addWidget(self.live)

        self.screen_row = QWidget()
        screens = QHBoxLayout(self.screen_row)
        screens.setContentsMargins(0, 0, 0, 0)
        self.again = QPushButton("Choose screen again")
        self.again.clicked.connect(lambda: self.caster.choose_again(self.config(), self.password.text()))
        self.arrange = QPushButton("Arrange displays…")
        self.arrange.clicked.connect(self.open_displays)
        screens.addWidget(self.again)
        screens.addWidget(self.arrange)
        page.addWidget(self.screen_row)

        quality = QGroupBox("Picture")
        q = QFormLayout(quality)
        q.setFieldGrowthPolicy(grow)
        self.preset = QComboBox()
        self.preset.addItems([*PRESETS, "Custom"])
        self.preset.activated.connect(self.use_preset)
        q.addRow("Preset", self.preset)
        self.bitrate_auto = QCheckBox("Automatic")
        self.bitrate = QSlider(Qt.Orientation.Horizontal, minimum=1, maximum=50)
        self.bitrate.setAccessibleName("Bitrate in megabits per second")
        self.bitrate_box = QSpinBox(minimum=1000, maximum=50000, singleStep=500, suffix=" kbps")
        self.bitrate.valueChanged.connect(self.slider_moved)
        self.bitrate_box.valueChanged.connect(self.box_changed)
        rate = QHBoxLayout()
        rate.addWidget(self.bitrate_auto)
        rate.addWidget(self.bitrate, 1)
        rate.addWidget(self.bitrate_box)
        q.addRow("Bitrate", rate)
        self.fps = QSpinBox(minimum=10, maximum=120, suffix=" fps")
        q.addRow("Frame rate", self.fps)
        self.resolution = QComboBox(editable=True)
        self.resolution.addItems(["max", "1280x720", "1920x1080", "2560x1440", "3840x2160"])
        q.addRow("Resolution", self.resolution)
        self.latency = QSpinBox(minimum=0, maximum=2000, singleStep=50, suffix=" ms",
                                specialValueText="Automatic")
        self.latency.setToolTip("Higher rides out Wi-Fi hiccups but adds lag")
        q.addRow("Buffer", self.latency)
        page.addWidget(quality)

        self.more = QToolButton(text="Advanced", checkable=True)
        self.more.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.more.setArrowType(Qt.ArrowType.RightArrow)
        self.more.setAutoRaise(True)
        page.addWidget(self.more)
        self.advanced = QWidget()
        a = QFormLayout(self.advanced)
        a.setFieldGrowthPolicy(grow)
        self.hwaccel = self._combo([("auto", "Automatic"), ("nvenc", "NVIDIA (nvenc)"),
                                    ("vaapi", "AMD / Intel (vaapi)"), ("v4l2", "V4L2"),
                                    ("openh264", "OpenH264 (CPU)"), ("none", "x264 (CPU)")])
        a.addRow("Encoder", self.hwaccel)
        self.codec = self._combo([("auto", "Automatic"), ("h264", "H.264"), ("hevc", "HEVC")])
        a.addRow("Codec", self.codec)
        self.audio = QCheckBox("Send sound to the TV")
        a.addRow("Sound", self.audio)
        self.audio_source = self._combo([("monitor", "Everything my PC plays"),
                                         ("output", "Only apps I route to the TV")])
        a.addRow("Sound from", self.audio_source)
        self.cursor = QCheckBox("Show the mouse pointer")
        a.addRow("", self.cursor)
        self.password = QLineEdit(echoMode=QLineEdit.EchoMode.Password,
                                  placeholderText="Only if your TV has a set password (not saved)")
        a.addRow("TV password", self.password)
        self.port = QSpinBox(minimum=0, maximum=65535, specialValueText="Automatic")
        a.addRow("TV port", self.port)
        self.port_range = QLineEdit(placeholderText="Any")
        a.addRow("UDP ports", self.port_range)
        self.binary = QLineEdit(placeholderText=find_binary() or "Path to doubletake")
        a.addRow("doubletake", self.binary)
        self.autostart = QCheckBox("Start in the tray when I log in")
        self.autostart.setChecked(AUTOSTART.exists())
        if AUTOSTART.exists():      # version 1 pointed at a launcher that has moved
            self.set_autostart(True)
        self.autostart.clicked.connect(self.set_autostart)
        a.addRow("", self.autostart)
        self.debug = QCheckBox("Detailed log")
        a.addRow("", self.debug)
        self.log_view = QPlainTextEdit(readOnly=True)
        self.log_view.setMinimumHeight(130)
        self.log_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        a.addRow(self.log_view)
        copy = QPushButton("Copy log")
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText("\n".join(self.caster.log)))
        a.addRow(copy)
        self.advanced.hide()
        self.more.toggled.connect(self.toggle_more)
        page.addWidget(self.advanced)
        page.addStretch(1)

        scroll = QScrollArea(widgetResizable=True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(body)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(4, 4, 4, 4)
        outer.addWidget(scroll)
        self.setMinimumWidth(460)
        self.resize(520, 640)

        for combo in (self.mode, self.hwaccel, self.codec, self.audio_source):
            combo.currentIndexChanged.connect(self.on_edit)
        for combo in (self.target, self.resolution):
            combo.currentTextChanged.connect(self.on_edit)
        for box in (self.fps, self.latency, self.port, self.bitrate_box):
            box.valueChanged.connect(self.on_edit)
        for check in (self.bitrate_auto, self.audio, self.cursor, self.debug):
            check.toggled.connect(self.on_edit)
        for edit in (self.media, self.port_range, self.binary):
            edit.textChanged.connect(self.on_edit)

    @staticmethod
    def _combo(items):
        combo = QComboBox()
        for key, label in items:
            combo.addItem(label, key)
        return combo

    def _build_tray(self):
        self.tray = QSystemTrayIcon(app_icon(), self)
        menu = QMenu(self)
        self.tray_toggle = menu.addAction("Connect", self.main_action)
        self.tray_mute = menu.addAction("Mute TV")
        self.tray_mute.setCheckable(True)
        self.tray_mute.triggered.connect(as_bool(self.caster.set_mute))
        menu.addSeparator()
        menu.addAction("Open", self.present)
        menu.addAction("Quit", self.quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self.tray_clicked)
        self.tray.show()

    # -- settings

    def load(self):
        cfg = dict(DEFAULTS)
        try:
            saved = json.loads(self.settings.value("config", "{}"))
            cfg.update({k: v for k, v in saved.items() if k in DEFAULTS and type(v) is type(DEFAULTS[k])})
        except (ValueError, TypeError, AttributeError):
            pass
        self.target.setEditText(cfg["target"])
        self.media.setText(cfg["media"])
        for combo, key in ((self.mode, "mode"), (self.hwaccel, "hwaccel"), (self.codec, "codec"),
                           (self.audio_source, "audio_source")):
            combo.setCurrentIndex(max(0, combo.findData(cfg[key])))
        self.set_picture(cfg["resolution"], cfg["fps"], cfg["bitrate"], cfg["latency"])
        self.audio.setChecked(cfg["audio"])
        self.cursor.setChecked(cfg["cursor"])
        self.debug.setChecked(cfg["debug"])
        self.port.setValue(cfg["port"])
        self.port_range.setText(cfg["port_range"])
        self.binary.setText(cfg["binary"])

    def set_picture(self, resolution, fps, bitrate, latency):
        self.resolution.setEditText(resolution)
        self.fps.setValue(fps)
        self.bitrate_auto.setChecked(bitrate == 0)
        self.bitrate_box.setValue(bitrate or 8000)
        self.latency.setValue(latency)

    def target_ip(self):
        text = self.target.currentText().strip()
        index = self.target.findText(text)
        return (self.target.itemData(index) if index >= 0 else None) or text

    def config(self):
        return {
            "target": self.target_ip(), "port": self.port.value(), "mode": self.mode.currentData(),
            "media": self.media.text().strip(), "resolution": self.resolution.currentText().strip().lower(),
            "fps": self.fps.value(),
            "bitrate": 0 if self.bitrate_auto.isChecked() else self.bitrate_box.value(),
            "latency": self.latency.value(), "hwaccel": self.hwaccel.currentData(),
            "codec": self.codec.currentData(), "audio": self.audio.isChecked(),
            "audio_source": self.audio_source.currentData(), "cursor": self.cursor.isChecked(),
            "port_range": self.port_range.text().strip(), "debug": self.debug.isChecked(),
            "binary": self.binary.text().strip(),
        }

    def on_edit(self, *_):
        if self.loading:
            return
        cfg = self.config()
        self.settings.setValue("config", json.dumps(cfg))
        picture = (cfg["resolution"], cfg["fps"], cfg["bitrate"], cfg["latency"])
        self.preset.setCurrentText(next((n for n, p in PRESETS.items() if p == picture), "Custom"))
        manual = not self.bitrate_auto.isChecked()
        self.bitrate.setEnabled(manual)
        self.bitrate_box.setEnabled(manual)
        self.form.setRowVisible(self.media_row, cfg["mode"] == PLAY)
        self.refresh()

    def use_preset(self, *_):
        values = PRESETS.get(self.preset.currentText())
        if values:
            self.loading = True
            self.set_picture(*values)
            self.loading = False
        self.on_edit()

    def slider_moved(self, value):
        if self.bitrate_box.value() // 1000 != value:
            self.bitrate_box.setValue(value * 1000)

    def box_changed(self, value):
        self.bitrate.blockSignals(True)
        self.bitrate.setValue(value // 1000)
        self.bitrate.blockSignals(False)

    def fill_devices(self):
        current = self.target_ip()
        self.target.blockSignals(True)
        self.target.clear()
        for device in self.caster.devices:
            self.target.addItem(f"{device['name']} ({device['ip']})", device["ip"])
        index = self.target.findData(current)
        if index >= 0:
            self.target.setCurrentIndex(index)
        elif current:
            self.target.setCurrentIndex(-1)
            self.target.setEditText(current)
        self.target.blockSignals(False)
        self.on_edit()

    # -- actions

    def start(self):
        self.caster.start(self.config(), self.password.text())
        if self.caster.error:
            self.present()

    def main_action(self):
        if self.caster.active:
            self.caster.stop()
        else:
            self.start()

    def send_pin(self):
        value = self.pin.text().strip()
        if value:
            self.pin.clear()
            self.caster.submit_pin(value)

    def pick_media(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a video", str(HOME))
        if path:
            self.media.setText(path)

    def open_displays(self):
        QProcess.startDetached("systemsettings", ["kcm_kscreen"])

    def toggle_more(self, shown):
        self.more.setArrowType(Qt.ArrowType.DownArrow if shown else Qt.ArrowType.RightArrow)
        self.advanced.setVisible(shown)
        self.refresh()

    def set_autostart(self, wanted):
        if not wanted:
            AUTOSTART.unlink(missing_ok=True)
            return
        AUTOSTART.parent.mkdir(parents=True, exist_ok=True)
        AUTOSTART.write_text(f"[Desktop Entry]\nType=Application\nName={APP_NAME}\n"
                             f"Exec={APP_ID} --tray\nIcon={APP_ID}\n")

    def tray_clicked(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            if self.isVisible() and self.isActiveWindow():
                self.close()
            else:
                self.present()

    def present(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def quit(self):
        self.really_quit = True
        self.caster.shutdown()
        self.tray.hide()
        QApplication.quit()

    def showEvent(self, event):
        super().showEvent(event)
        self.caster.browse(True, self.config())

    def hideEvent(self, event):
        super().hideEvent(event)
        if not event.spontaneous():
            self.caster.browse(False)

    def closeEvent(self, event):
        if self.really_quit:
            event.accept()
        elif QSystemTrayIcon.isSystemTrayAvailable():
            event.ignore()
            self.hide()
            if not self.settings.value("told_tray", False, bool):
                self.settings.setValue("told_tray", True)
                self.tray.showMessage(APP_NAME, "Still running here. Right-click for Connect and Quit.",
                                      app_icon(), 4000)
        else:
            event.accept()
            self.quit()

    # -- display

    def refresh(self):
        c, cfg, stream = self.caster, self.config(), self.caster.stream
        live = c.state == "streaming"
        name = stream.get("device") or (c.cfg or cfg)["target"] or "TV"
        self.status.setText({
            "idle": "Not connected", "starting": "Starting…", "connecting": f"Connecting to {name}…",
            "pin": f"{name} is waiting", "streaming": f"Connected to {name}"}[c.state])
        ask = "If your desktop asks which screen to share, pick "
        self.detail.setText(self.describe(stream) if live else {
            "idle": "Pick your TV and press Connect.",
            "starting": "Setting things up.",
            "connecting": ask + (MONITOR_NAME if c.cfg and c.cfg["mode"] == EXTEND else "one") + ".",
            "pin": "Enter it below to pair."}[c.state])
        self.badge.setPixmap(app_icon(live).pixmap(48, 48))
        message = c.error or c.warning
        self.notice.setText(message)
        self.notice.setVisible(bool(message))

        waiting = c.state == "pin"
        appeared = waiting and self.pin_box.isHidden()
        password = stream.get("credential_kind") == "password"
        self.pin_label.setText("TV password" if password else "Code on the TV")
        self.pin.setEchoMode(QLineEdit.EchoMode.Password if password else QLineEdit.EchoMode.Normal)
        self.pin_box.setVisible(waiting)
        if appeared:
            self.present()
            self.pin.setFocus()

        self.main_button.setText("Disconnect" if live else "Cancel" if c.active else "Connect")
        self.apply_button.setVisible(live and cfg != c.cfg)
        has_audio = live and bool(stream.get("has_audio"))
        self.live.setVisible(has_audio)
        self.mute.setChecked(bool(stream.get("audio_muted")))
        self.volume.setVisible(c.volume is not None)
        self.volume_label.setVisible(c.volume is not None)
        if c.volume is not None and not self.volume.isSliderDown():
            self.volume.setValue(round(c.volume))
        self.screen_row.setVisible(live and c.cfg["mode"] in (EXTEND, MIRROR))
        self.arrange.setVisible(bool(live and c.cfg["mode"] == EXTEND and shutil.which("systemsettings")))

        if self.advanced.isVisible():
            text = "\n".join(c.log)
            if text != self.log_view.toPlainText():
                self.log_view.setPlainText(text)
                bar = self.log_view.verticalScrollBar()
                bar.setValue(bar.maximum())

        self.tray.setIcon(app_icon(live))
        self.tray.setToolTip(f"{APP_NAME}: {self.status.text()}")
        self.tray_toggle.setText(self.main_button.text())
        self.tray_mute.setVisible(has_audio)
        self.tray_mute.setChecked(self.mute.isChecked())

    @staticmethod
    def describe(stream):
        parts = []
        if stream.get("width"):
            parts.append(f"{stream['width']}×{stream['height']}")
        if stream.get("fps"):
            parts.append(f"{stream['fps']} fps")
        if stream.get("bitrate_kbps"):
            auto = " (auto)" if stream.get("adaptive") else ""
            parts.append(f"{stream['bitrate_kbps'] / 1000:.1f} Mbps{auto}")
        if stream.get("encoder"):
            where = "graphics card" if stream.get("hardware_encoded") else "CPU"
            parts.append(f"{stream['encoder']} on the {where}")
        return "  ·  ".join(parts) or "Streaming"


# ---------------------------------------------------------------- start

def main():
    app = QApplication(sys.argv)
    app.setApplicationName(APP_ID)
    app.setApplicationDisplayName(APP_NAME)
    app.setDesktopFileName(APP_ID)
    app.setQuitOnLastWindowClosed(False)
    app.setWindowIcon(app_icon())

    # Opening it twice brings the running one to the front.
    lock_name = str(RUNTIME_DIR / f"{APP_ID}-{os.getuid()}-app.sock")
    probe = QLocalSocket()
    probe.connectToServer(lock_name)
    if probe.waitForConnected(300):
        return 0
    QLocalServer.removeServer(lock_name)
    server = QLocalServer()
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    server.listen(lock_name)

    import_pairing()
    caster = Caster()
    window = Window(caster, QSettings(str(CONFIG_DIR / "settings.ini"), QSettings.Format.IniFormat))

    def second_start():
        server.nextPendingConnection().deleteLater()
        window.present()

    server.newConnection.connect(second_start)
    app.aboutToQuit.connect(caster.shutdown)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: window.quit())
    beat = QTimer(interval=500)     # lets Python notice signals while Qt is idle
    beat.timeout.connect(lambda: None)
    beat.start()

    if "--tray" in sys.argv:
        QTimer.singleShot(10000, lambda: None if QSystemTrayIcon.isSystemTrayAvailable() else window.present())
    else:
        window.present()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
