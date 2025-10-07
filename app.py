# app.py

import sys
import time
import os # Import os for os.linesep
from PyQt6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, 
                             QPushButton, QTextEdit, QLabel, QStatusBar, QProgressBar, 
                             QMessageBox, QFrame, QGridLayout)
from PyQt6.QtCore import QObject, QThread, pyqtSignal, Qt
from PyQt6.QtGui import QFont

# Import your logic functions from brain.py
import brain as logic

# --- Worker Thread ---
class Worker(QObject):
    finished = pyqtSignal(dict) # Emits a dictionary with all results
    progress = pyqtSignal(str, str)  # Emits (status_type, message) for detailed logging

    def __init__(self, target_func_key, *args):
        super().__init__()
        self.target_func_key = target_func_key
        self.args = args

    def run(self):
        results = {}
        if self.target_func_key == "create_baseline":
            self.progress.emit("INFO", "Capturing baseline data...")
            data = logic.capture_baseline_data()
            logic.save_baseline_data(data)
            results = {"status": "OK", "message": "Baseline saved successfully!"}
        
        elif self.target_func_key == "run_scan":
            results = self.run_full_scan()
        
        self.finished.emit(results)

    def run_full_scan(self):
        self.progress.emit("INFO", "Loading baseline...")
        baseline = logic.load_baseline_data()
        if not baseline:
            self.progress.emit("ERROR", "FATAL: Baseline file not found. Please create one first.")
            return {"error": "FATAL: Baseline file not found."}

        self.progress.emit("INFO", "Capturing live system state...")
        current_state = logic.capture_baseline_data()

        results = {
            "threat_count": 0,
            "threat_details": [],
            "stats": {
                "kernel_version": current_state.get("kernel", {}).get("uname_r", "N/A"),
                "modules_checked": len(current_state.get("modules", [])),
                "files_scanned": len(current_state.get("critical_file_hashes", {})),
                "processes_analyzed": len(logic.run("ps -eo pid").splitlines()) -1
            }
        }
        
        self.progress.emit("INFO", "\n--- Performing Integrity Checks ---")
        integrity_checks = [
            logic.check_kernel_version, logic.check_kernel_modules,
            logic.check_file_hashes, logic.check_syscalls
        ]
        for func in integrity_checks:
            status, message = func(baseline, current_state)
            if status == "ALERT":
                results["threat_count"] += 1
                results["threat_details"].append(message)
            self.progress.emit(status, f"{message}") # Emit detailed message
            time.sleep(0.2)
        
        self.progress.emit("INFO", "\n--- Performing Dynamic Analysis ---")
        dynamic_checks = [logic.check_hidden_processes, logic.check_promiscuous_mode]
        for func in dynamic_checks:
            status, message = func()
            if status == "ALERT":
                results["threat_count"] += 1
                results["threat_details"].append(message)
            self.progress.emit(status, f"{message}") # Emit detailed message
            time.sleep(0.2)
        
        self.progress.emit("INFO", "Finalizing...")
        time.sleep(1)
        return results

# --- Main Application Window ---
class WardenApp(QWidget):
    def __init__(self):
        super().__init__()
        self.thread = None
        self.worker = None
        self.initUI()

    def initUI(self):
        self.setWindowTitle("Warden - System Integrity Scanner")
        self.setGeometry(100, 100, 800, 700)

        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(20, 20, 20, 20)

        # --- Banner ---
        banner_text = """
██╗    ██╗ █████╗ ██████╗ ██████╗ ███████╗███╗   ██╗
██║    ██║██╔══██╗██╔══██╗██╔══██╗██╔════╝████╗  ██║
██║ █╗ ██║███████║██████╔╝██║  ██║█████╗  ██╔██╗ ██║
██║███╗██║██╔══██║██╔══██╗██║  ██║██╔══╝  ██║╚██╗██║
╚███╔███╔╝██║  ██║██║  ██║██████╔╝███████╗██║ ╚████║
 ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝
Rootkit Detection & System Integrity Scanner
"""
        banner_label = QLabel(banner_text)
        banner_label.setObjectName("Banner")
        banner_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # --- Stats Panel ---
        stats_panel = QFrame()
        stats_panel.setObjectName("StatsPanel")
        stats_layout = QGridLayout(stats_panel)
        
        self.stats_labels = {
            "kernel": QLabel("N/A"), "modules": QLabel("0"),
            "files": QLabel("0"), "procs": QLabel("0"),
            "threats": QLabel("0")
        }
        
        stats_layout.addWidget(QLabel("Kernel Version:"), 0, 0)
        stats_layout.addWidget(self.stats_labels["kernel"], 0, 1)
        stats_layout.addWidget(QLabel("Modules Checked:"), 1, 0)
        stats_layout.addWidget(self.stats_labels["modules"], 1, 1)
        stats_layout.addWidget(QLabel("Files Scanned:"), 2, 0)
        stats_layout.addWidget(self.stats_labels["files"], 2, 1)
        stats_layout.addWidget(QLabel("Processes Analyzed:"), 3, 0)
        stats_layout.addWidget(self.stats_labels["procs"], 3, 1)
        stats_layout.addWidget(QLabel("Threats Found:"), 4, 0)
        stats_layout.addWidget(self.stats_labels["threats"], 4, 1)
        self.stats_labels["threats"].setObjectName("ThreatsValue")

        # --- Controls ---
        button_layout = QHBoxLayout()
        self.baseline_button = QPushButton("💾 Create Baseline")
        self.baseline_button.clicked.connect(self.run_baseline)
        self.scan_button = QPushButton("🔍 Run System Scan")
        self.scan_button.setObjectName("ScanButton")
        self.scan_button.clicked.connect(self.run_scan)
        button_layout.addStretch()
        button_layout.addWidget(self.baseline_button)
        button_layout.addWidget(self.scan_button)
        button_layout.addStretch()
        
        # --- Log/Result Box (now primarily a log) ---
        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setObjectName("LogBox") # Renamed from ResultBox
        self.log_box.setPlaceholderText("Detailed scan activity and results will appear here...")
        
        self.status_bar = QStatusBar()
        self.status_bar.showMessage("Status: Idle")

        # --- Assemble Layout ---
        main_layout.addWidget(banner_label)
        main_layout.addWidget(stats_panel)
        main_layout.addLayout(button_layout)
        main_layout.addWidget(self.log_box) # Using the log_box
        main_layout.addWidget(self.status_bar)
        
        self.setLayout(main_layout)

    def run_baseline(self):
        self.set_ui_busy("Creating baseline...")
        self.log_box.clear() # Clear previous logs
        self.thread = QThread()
        self.worker = Worker("create_baseline")
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.baseline_finished)
        self.worker.progress.connect(self.update_log_box) # Connect worker progress to log box
        self.thread.start()

    def run_scan(self):
        # Reset UI for a new scan
        self.log_box.clear() # Clear previous logs
        self.stats_labels["threats"].setText("0")
        self.stats_labels["threats"].setStyleSheet("")
        self.reset_stats() # Reset all stats visually
        
        self.set_ui_busy("Scanning...")
        self.thread = QThread()
        self.worker = Worker("run_scan")
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.scan_finished)
        self.worker.progress.connect(self.update_log_box) # Connect worker progress to log box
        self.thread.start()

    def reset_stats(self):
        self.stats_labels["kernel"].setText("N/A")
        self.stats_labels["modules"].setText("0")
        self.stats_labels["files"].setText("0")
        self.stats_labels["procs"].setText("0")
        self.stats_labels["threats"].setText("0")
        self.stats_labels["threats"].setStyleSheet("")

    def update_log_box(self, status_type, message):
        color_map = {"ALERT": "#BF616A", "OK": "#A3BE8C", "ERROR": "#EBCB8B", "INFO": "#D8DEE9"}
        color = color_map.get(status_type, "#D8DEE9")
        # Format message with bold status type and line breaks
        formatted_message = f'<font color="{color}"><b>[{status_type}]</b></font> {message.replace(os.linesep, "<br>")}'
        self.log_box.append(formatted_message)
        # Scroll to bottom automatically
        self.log_box.verticalScrollBar().setValue(self.log_box.verticalScrollBar().maximum())
        
        # Also update status bar with the latest progress message
        self.status_bar.showMessage(f"Status: {message}")


    def baseline_finished(self, results):
        self.set_ui_idle()
        if results.get("status") == "OK":
            QMessageBox.information(self, "Success", results["message"])
        self.thread.quit()

    def scan_finished(self, results):
        self.set_ui_idle()
        if "error" in results:
            QMessageBox.critical(self, "Scan Error", results["error"])
            self.status_bar.showMessage("Status: Scan Failed")
            return

        # Update stats
        stats = results.get("stats", {})
        self.stats_labels["kernel"].setText(stats.get("kernel_version", "N/A"))
        self.stats_labels["modules"].setText(str(stats.get("modules_checked", 0)))
        self.stats_labels["files"].setText(str(stats.get("files_scanned", 0)))
        self.stats_labels["procs"].setText(str(stats.get("processes_analyzed", 0)))
        self.stats_labels["threats"].setText(str(results.get("threat_count", 0)))
        
        # Display final summary message
        if results["threat_count"] == 0:
            final_message = "Scan Complete: System Appears Clean. No Threats Detected."
            QMessageBox.information(self, "Scan Result", final_message)
            self.stats_labels["threats"].setStyleSheet("color: #A3BE8C;") # Green
        else:
            final_message = f"Scan Complete: {results['threat_count']} POTENTIAL THREATS DETECTED!"
            threat_details = "\n- ".join(results["threat_details"])
            QMessageBox.warning(self, "Scan Result", f"{final_message}\n\nDetails:\n- {threat_details}")
            self.stats_labels["threats"].setStyleSheet("color: #BF616A;") # Red

        self.log_box.append(f'\n<font color="{self.stats_labels["threats"].styleSheet().split(":")[1][:-1].strip()}"><b>--- {final_message} ---</b></font>')
        self.log_box.verticalScrollBar().setValue(self.log_box.verticalScrollBar().maximum())

        self.thread.quit()

    def set_ui_busy(self, message):
        self.baseline_button.setEnabled(False)
        self.scan_button.setEnabled(False)
        self.status_bar.showMessage(f"Status: {message}")

    def set_ui_idle(self):
        self.baseline_button.setEnabled(True)
        self.scan_button.setEnabled(True)
        self.status_bar.showMessage("Status: Idle")
        
if __name__ == '__main__':
    app = QApplication(sys.argv)
    
    stylesheet = """
        QWidget {
            background-color: #2E3440;
            color: #D8DEE9;
            font-family: Arial;
        }
        QLabel#Banner {
            font-family: Monospace;
            font-size: 10px;
            color: #88C0D0;
        }
        QFrame#StatsPanel {
            background-color: #3B4252;
            border: 1px solid #4C566A;
            border-radius: 8px;
            font-size: 14px;
            padding: 10px;
        }
        QFrame#StatsPanel QLabel {
            font-weight: bold;
        }
        QFrame#StatsPanel QLabel:nth-child(even) { /* Value labels */
            font-weight: normal;
        }
        QLabel#ThreatsValue {
            font-weight: bold;
            font-size: 16px;
        }
        QPushButton {
            background-color: #4C566A;
            padding: 10px; border-radius: 5px; font-size: 14px; font-weight: bold;
        }
        QPushButton:hover { background-color: #5E81AC; }
        QPushButton#ScanButton { background-color: #BF616A; }
        QPushButton#ScanButton:hover { background-color: #D08770; }
        QTextEdit#LogBox { /* Renamed and restyled */
            background-color: #222730;
            border: 1px solid #4C566A;
            border-radius: 4px;
            font-family: Monospace;
            font-size: 12px;
            padding: 5px;
        }
        QStatusBar {
            color: #ECEFF4;
        }
    """
    app.setStyleSheet(stylesheet)
    
    window = WardenApp()
    window.show()
    sys.exit(app.exec())
