#!/usr/bin/env python3
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from PyQt5.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt5.QtGui import QColor, QFont
from PyQt5.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QGridLayout, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit,
    QProgressBar, QPushButton, QSplitter, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

TIMINGS = [
    ("Paranoid (-T0)", "-T0"),
    ("Sneaky (-T1)", "-T1"),
    ("Polite (-T2)", "-T2"),
    ("Normal (-T3)", "-T3"),
    ("Aggressive (-T4)", "-T4"),
    ("Insane (-T5)", "-T5"),
]

PORT_MODES = [
    ("Default (top 1000 ports)", ""),
    ("Fast (top 100 ports)", "-F"),
    ("Custom port list", "__custom__"),
    ("All ports (-p-)", "-p-"),
]

STATUS_COLORS = {
    "open": QColor(198, 241, 198),
    "closed": QColor(235, 235, 235),
    "filtered": QColor(255, 224, 178),
    "unfiltered": QColor(255, 249, 214),
}

CUSTOM_PORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9,\-\/\s]*$")


def xml_to_results(xml_text):
    root = ET.fromstring(xml_text)
    hosts = []
    for h in root.findall("host"):
        ip = mac = None
        state = "unknown"
        reason = ""
        hostname = ""
        osmatch = ""
        ports = []
        for addr in h.findall("address"):
            if addr.get("addrtype") == "ipv4" and ip is None:
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac" and mac is None:
                mac = addr.get("addr")
        status = h.find("status")
        if status is not None:
            state = status.get("state", "unknown")
            reason = status.get("reason", "")
        nh = h.find("hostnames/hostname")
        if nh is not None:
            hostname = nh.get("name", "")
        om = h.find("osmatch")
        if om is not None:
            osmatch = f"{om.get('name', '')} ({om.get('accuracy', '?')}%)"
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            ports.append({
                "portid": p.get("portid", ""),
                "protocol": p.get("protocol", ""),
                "state": st.get("state", "") if st is not None else "",
                "service": svc.get("name", "") if svc is not None else "",
                "version": f"{product} {version}".strip(),
            })
        if ip or mac:
            hosts.append({
                "ip": ip or mac,
                "mac": mac,
                "hostname": hostname,
                "state": state,
                "reason": reason,
                "osmatch": osmatch,
                "ports": ports,
            })
    return hosts


class ScanWorker(QThread):
    output = pyqtSignal(str)
    finished_scan = pyqtSignal(str, int)
    error = pyqtSignal(str)

    def __init__(self, cmd, xml_path):
        super().__init__()
        self.cmd = cmd
        self.xml_path = xml_path
        self._proc = None
        self._stopped = False

    def stop(self):
        self._stopped = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            kill_group(proc, signal.SIGINT)
            QTimer.singleShot(3000, lambda: _force_kill(proc, signal.SIGKILL))

    def run(self):
        kwargs = {}
        if hasattr(os, "setsid"):
            kwargs["start_new_session"] = True
        else:
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        try:
            self._proc = subprocess.Popen(
                self.cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                **kwargs,
            )
        except Exception as exc:
            self.error.emit(str(exc))
            return
        try:
            for line in self._proc.stdout:
                if self._stopped:
                    break
                self.output.emit(line.rstrip("\n"))
        except Exception:
            pass
        rc = self._proc.wait()
        if not self._stopped:
            if self.proc_alive():
                return
            self.finished_scan.emit(self.xml_path, rc)
        else:
            self.finished_scan.emit("", -1)

    def proc_alive(self):
        return self._proc is not None and self._proc.poll() is None


def kill_group(proc, sig):
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.send_signal(sig)
        except Exception:
            pass


def _force_kill(proc, sig):
    if proc.poll() is None:
        kill_group(proc, sig)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.xml_path = None
        self._build_ui()
        self._apply_preset("quick")

    def _build_ui(self):
        self.setWindowTitle("Nmap GUI")
        self.resize(1180, 760)
        central = QWidget()
        root = QHBoxLayout(central)

        controls = self._build_controls()
        root.addWidget(controls, 0)

        splitter = QSplitter(Qt.Vertical)

        results_box = QGroupBox("Results")
        rl = QVBoxLayout(results_box)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(4)
        self.tree.setHeaderLabels(["Port / Host", "State", "Service", "Version"])
        self.tree.setRootIsDecorated(True)
        self.tree.setAlternatingRowColors(True)
        self.tree.setSortingEnabled(False)
        self.tree.header().setStretchLastSection(True)
        self.tree.setColumnWidth(0, 320)
        self.tree.setColumnWidth(1, 90)
        rl.addWidget(self.tree)
        splitter.addWidget(results_box)

        log_box = QGroupBox("Live output")
        ll = QVBoxLayout(log_box)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setFont(QFont("Monospace", 9))
        self.log.setMaximumBlockCount(5000)
        ll.addWidget(self.log)
        splitter.addWidget(log_box)

        splitter.setSizes([430, 270])
        root.addWidget(splitter, 1)
        self.setCentralWidget(central)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.statusBar().addWidget(self.progress)
        self.statusBar().showMessage("Ready")

    def _build_controls(self):
        panel = QGroupBox("Scan options", self)
        grid = QGridLayout(panel)

        target_lbl = QLabel("Target(s)")
        self.target = QLineEdit()
        self.target.setPlaceholderText("e.g. scanme.nmap.org, 192.168.1.0/24, host2 host3")
        grid.addWidget(target_lbl, 0, 0, 1, 2)
        grid.addWidget(self.target, 1, 0, 1, 2)

        ports_lbl = QLabel("Ports")
        self.port_mode = QComboBox()
        for label, _ in PORT_MODES:
            self.port_mode.addItem(label)
        self.port_custom = QLineEdit()
        self.port_custom.setPlaceholderText("e.g. 22,80,443 or 1-1024 or U:53")
        self.port_custom.setVisible(False)
        self.port_mode.currentTextChanged.connect(self._on_port_mode_changed)
        grid.addWidget(ports_lbl, 2, 0, 1, 2)
        grid.addWidget(self.port_mode, 3, 0, 1, 2)
        grid.addWidget(self.port_custom, 4, 0, 1, 2)

        opt_lbl = QLabel("Options")
        self.timing = QComboBox()
        for label, value in TIMINGS:
            self.timing.addItem(label, value)
        self.timing.setCurrentIndex(3)
        self.chk_sv = QCheckBox("Service/version detection (-sV)")
        self.chk_os = QCheckBox("OS detection (-O)")
        self.chk_agg = QCheckBox("Aggressive (-A)")
        self.chk_pn = QCheckBox("Skip ping (-Pn)")
        self.chk_sS = QCheckBox("SYN scan (-sS)")
        self.chk_pn_only = QCheckBox("Ping scan only, no ports (-sn)")
        grid.addWidget(opt_lbl, 5, 0, 1, 2)
        grid.addWidget(self.timing, 6, 0, 1, 2)
        grid.addWidget(self.chk_sv, 7, 0, 1, 2)
        grid.addWidget(self.chk_os, 8, 0, 1, 2)
        grid.addWidget(self.chk_agg, 9, 0, 1, 2)
        grid.addWidget(self.chk_pn, 10, 0, 1, 2)
        grid.addWidget(self.chk_sS, 11, 0, 1, 2)
        grid.addWidget(self.chk_pn_only, 12, 0, 1, 2)
        self.chk_pn_only.toggled.connect(self._on_ping_only_toggled)

        presets = QHBoxLayout()
        preset_defs = [("quick", "Quick", self._apply_preset),
                       ("standard", "Standard", self._apply_preset),
                       ("intense", "Intense", self._apply_preset)]
        for key, name, fn in preset_defs:
            btn = QPushButton(name)
            btn.clicked.connect(lambda _=False, k=key: fn(k))
            presets.addWidget(btn)
        grid.addLayout(presets, 13, 0, 1, 2)

        actions = QHBoxLayout()
        self.start_btn = QPushButton("Start scan")
        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self.stop_scan)
        self.stop_btn.setEnabled(False)
        actions.addWidget(self.start_btn)
        actions.addWidget(self.stop_btn)
        grid.addLayout(actions, 14, 0, 1, 2)

        panel.setMaximumWidth(360)
        return panel

    def _on_port_mode_changed(self, _text=None):
        data = self.port_mode.currentData()
        self.port_custom.setVisible(data == "__custom__")

    def _on_ping_only_toggled(self, checked):
        for w in (self.port_mode, self.port_custom, self.chk_sv,
                  self.chk_os, self.chk_agg, self.chk_sS):
            w.setVisible(not checked)

    def _apply_preset(self, key):
        if key == "quick":
            self.port_mode.setCurrentIndex(1)
            self.timing.setCurrentIndex(4)
        elif key == "standard":
            self.port_mode.setCurrentIndex(0)
            self.timing.setCurrentIndex(3)
        elif key == "intense":
            self.port_mode.setCurrentIndex(3)
            self.timing.setCurrentIndex(4)
            self.chk_agg.setChecked(True)

    def _build_args(self):
        args = []
        if self.chk_pn_only.isChecked():
            args.append("-sn")
            args.append(self.timing.currentData())
            return args
        if self.chk_agg.isChecked():
            args.append("-A")
        else:
            if self.chk_sS.isChecked():
                args.append("-sS")
            if self.chk_os.isChecked():
                args.append("-O")
            if self.chk_sv.isChecked():
                args.append("-sV")
        if self.chk_pn.isChecked():
            args.append("-Pn")
        args.append(self.timing.currentData())
        value = self.port_mode.currentData()
        if value == "__custom__":
            text = self.port_custom.text().strip()
            if not text or not CUSTOM_PORT_RE.match(text):
                raise ValueError("Invalid custom port specification. Try formats like 80,443,8080 or 1-1024.")
            args.append(f"-p {text}".replace(" ", ""))
        elif value:
            args.append(value)
        return args

    def _validate_root_usage(self):
        needs_root = self.chk_sS.isChecked() or self.chk_os.isChecked()
        if needs_root and hasattr(os, "geteuid") and os.geteuid() != 0:
            reply = QMessageBox.warning(
                self,
                "Privileges",
                "SYN scan and OS detection normally require root privileges.\n"
                "nmap will fall back (e.g. TCP connect scan), but some\n"
                "techniques may fail. Run with sudo for full results.\n\n"
                "Continue anyway?",
            )
            if reply != QMessageBox.Yes:
                return False
        return True

    def start_scan(self):
        target = self.target.text().strip()
        if not target:
            QMessageBox.warning(self, "No target", "Enter at least one target.")
            self.target.setFocus()
            return
        if self.worker and self.worker.isRunning():
            return
        if not self._validate_root_usage():
            return
        try:
            opts = self._build_args()
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid options", str(exc))
            return
        targets = re.split(r"[,\s]+", target)
        xml_path = _make_tmp_xml()
        self.xml_path = xml_path
        cmd = ["nmap", "-oX", xml_path, *opts, *targets]
        self.log.clear()
        self.tree.clear()
        self._set_running(True)
        self.statusBar().showMessage(f"Scanning {target}")
        self.worker = ScanWorker(cmd, xml_path)
        self.worker.output.connect(self._on_output)
        self.worker.finished_scan.connect(self._on_finished)
        self.worker.error.connect(self._on_error)
        self.worker.start()

    def stop_scan(self):
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.statusBar().showMessage("Stopping scan...")

    def _on_output(self, line):
        self.log.appendPlainText(line)
        if line.startswith("Nmap scan report for"):
            self.statusBar().showMessage(line.strip())

    def _on_error(self, message):
        self._set_running(False)
        QMessageBox.critical(self, "nmap error", f"Failed to start nmap:\n{message}")

    def _on_finished(self, xml_path, rc):
        self._set_running(False)
        self.statusBar().showMessage("Ready")
        self.log.appendPlainText("")
        if rc == -1:
            self.statusBar().showMessage("Scan cancelled")
            return
        if rc != 0:
            self.log.appendPlainText(f"[scan finished with exit code {rc}]")
            QMessageBox.warning(self, "nmap", f"nmap exited with code {rc}. Check the live output.")
        try:
            with open(xml_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
            self._populate_tree(xml_to_results(content))
            self.statusBar().showMessage("Scan finished")
        except Exception:
            self.log.appendPlainText("[could not read/parse XML output]")
        finally:
            _cleanup_tmp(xml_path)

    def _populate_tree(self, hosts):
        self.tree.clear()
        for host in hosts:
            label = host["ip"] or ""
            if host["hostname"]:
                label += f"  ({host['hostname']})"
            item = QTreeWidgetItem(self.tree, [label, host["state"], host["hostname"], host.get("mac", "")])
            bold = QFont(item.font(0))
            bold.setBold(True)
            item.setFont(0, bold)
            color = STATUS_COLORS.get(host["state"])
            if color:
                item.setBackground(1, color)
            if host["reason"]:
                item.setToolTip(1, host["reason"])
            if host["osmatch"]:
                child = QTreeWidgetItem(item, [f"OS: {host['osmatch']}", "", "", ""])
                child.setForeground(0, QColor(90, 90, 160))
            for p in sorted(host["ports"], key=lambda x: int(x["portid"]) if x["portid"].isdigit() else 0):
                sub = QTreeWidgetItem(item, [
                    f"{p['portid']}/{p['protocol']}",
                    p["state"],
                    p["service"],
                    p["version"],
                ])
                color = STATUS_COLORS.get(p["state"])
                if color:
                    sub.setBackground(1, color)
            self.tree.expandItem(item)
        self.statusBar().showMessage(f"{len(hosts)} host(s) found")

    def _set_running(self, running):
        self.start_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)
        for w in (self.target, self.port_mode, self.port_custom,
                  self.timing, self.chk_sv, self.chk_os, self.chk_agg,
                  self.chk_pn, self.chk_sS, self.chk_pn_only):
            w.setEnabled(not running)
        self.progress.setVisible(running)


def _make_tmp_xml():
    fd, path = tempfile.mkstemp(prefix="nmap_gui_", suffix=".xml")
    with os.fdopen(fd, "w"):
        pass
    return path


def _cleanup_tmp(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def main():
    if shutil.which("nmap") is None:
        app = QApplication(sys.argv)
        QMessageBox.critical(None, "nmap not found",
                             "nmap is not installed or not in PATH.\n"
                             "Install it (e.g. sudo apt install nmap) and retry.")
        return 1
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec_()


if __name__ == "__main__":
    raise SystemExit(main())