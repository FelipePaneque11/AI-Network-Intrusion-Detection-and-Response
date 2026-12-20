# Tkinter dashboard for continuous packet capture.

from collections import deque
from queue import Empty
from time import monotonic

import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText

from packet_sniffer import PacketCapture


# Dashboard settings and packet table columns
VISIBLE_ROWS = 5000
ACTIVE_WINDOW_SECONDS = 5
COLUMNS = (
    ("Time", "Time (UTC)", 155),
    ("sender", "From", 250),
    ("source_port", "Src port", 70),
    ("recipient", "To", 250),
    ("destination_port", "Dst port", 70),
    ("protocol", "Protocol", 75),
    ("TCP flags", "TCP flags", 115),
    ("Packet size", "Bytes", 65),
    ("DNS", "DNS query", 180),
)


class CaptureDashboard:
    def __init__(self, window):
        self.window = window
        window.title("Network Sniffer")
        window.geometry("990x660")
        window.minsize(730, 540)
        self.body = ttk.Frame(window, padding=12)
        self.body.pack(fill="both", expand=True)

        self.rows = deque()
        self.capture = None
        self.closing = False
        self.status = tk.StringVar(value="Ready to capture")
        self.build_summary()
        self.build_alerts()
        self.build_controls()
        self.build_table()
        ttk.Label(self.body, textvariable=self.status).pack(anchor="w", pady=(8, 0))
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.start_capture()

    # Dashboard layout
    def build_summary(self):
        frame = ttk.LabelFrame(self.body, text="Current capture", padding=8)
        frame.pack(fill="x")
        self.total = tk.StringVar()
        self.elapsed = tk.StringVar()
        self.rate = tk.StringVar()
        self.active = tk.StringVar()
        metrics = (
            ("Packets captured", self.total),
            ("Elapsed time", self.elapsed),
            ("Avg. packets/sec", self.rate),
            (f"Active flows ({ACTIVE_WINDOW_SECONDS}s)", self.active),
        )
        for index, (label, value) in enumerate(metrics):
            frame.columnconfigure(index, weight=1, uniform="metric")
            ttk.Label(frame, text=label).grid(row=0, column=index)
            ttk.Label(frame, textvariable=value, font=("Segoe UI", 18, "bold")).grid(
                row=1, column=index
            )

    def build_alerts(self):
        # Store the latest 100 security alerts
        self.alerts = deque(maxlen=100)

        # Create a dedicated section for security alerts
        frame = ttk.LabelFrame(self.body,text="Security alerts (UTC)", padding=6)
        frame.pack(fill="x", pady=(8, 0))

        # Create a scrollable text area
        self.alert_log = ScrolledText(
            frame,
            height=4,
            width=1,
            wrap="word",
            font="TkDefaultFont",
            state="disabled"
        )

        self.alert_log.pack(fill="x")

    def refresh_alerts(self):
        # Temporarily enable editing
        self.alert_log.configure(state="normal")

        # Remove the previously displayed text
        self.alert_log.delete("1.0", "end")

        # Display all recorded security alerts
        if self.alerts:
            self.alert_log.insert("1.0", "\n".join(self.alerts))
        # Display a default message when there are no alerts
        else:
            self.alert_log.insert( "1.0","No alerts in this capture.")

        # Show the most recent alert
        self.alert_log.see("1.0")

        # Prevent manual editing
        self.alert_log.configure(state="disabled")

    def build_controls(self):
        bar = ttk.Frame(self.body)
        bar.pack(fill="x", pady=10)
        ttk.Label(bar, text=f"Latest {VISIBLE_ROWS:,} packets").pack(side="left")
        self.clear = ttk.Button(bar, text="Clear", command=self.clear_table)
        self.clear.pack(side="right")
        self.start = ttk.Button(bar, text="Start capture", command=self.start_capture)
        self.start.pack(side="right", padx=6)

    def build_table(self):
        frame = ttk.Frame(self.body)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        visible = [key for key, _, _ in COLUMNS]
        # Keep the full explanation with its row, even when the table scrolls.
        self.table = ttk.Treeview(frame, columns=[*visible, "meaning"], displaycolumns=visible,
                                  show="headings", selectmode="browse", height=5)
        # Define the appearance of packets that trigger an alert
        self.table.tag_configure("alert",background="#FFE4C2", foreground="#712900")
        for key, label, width in COLUMNS:
            self.table.heading(key, text=label)
            self.table.column(key, width=width, minwidth=width, anchor="w")
        vertical = ttk.Scrollbar(frame, orient="vertical", command=self.table.yview)
        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        self.table.bind("<<TreeviewSelect>>", self.show_flag_meaning)
        details = ttk.LabelFrame(self.body, text="What do the TCP flags mean?", padding=6)
        details.pack(fill="x", pady=(6, 0))
        self.flag_help = ttk.Label(details, justify="left", wraplength=680)
        self.flag_help.pack(fill="x")
        details.bind("<Configure>", lambda event: self.flag_help.configure(
            wraplength=max(200, event.width - 24)))

    def show_flag_meaning(self, event=None):
        selected = self.table.selection()
        message = "Select a packet to see what its flags mean."
        if selected:
            row = selected[0]
            message = self.table.set(row, "meaning")
            if not message:
                protocol = self.table.set(row, "protocol")
                message = f"This packet uses {protocol}. Only TCP packets carry TCP flags."
        self.flag_help.configure(text=message)

    # Capture lifecycle
    def reset_capture(self):
        self.count = 0

        # Clear previous security alerts
        self.alerts.clear()
        self.refresh_alerts()

        self.last_seen = {}
        self.started = monotonic()
        self.update_summary(self.started)

    def clear_table(self):
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        self.show_flag_meaning()
        self.reset_capture()
        self.status.set("Ready to capture")

    def start_capture(self):
        self.clear_table()
        self.capture = PacketCapture()
        self.start.configure(text="Stop capture", command=self.stop_capture)
        self.clear.configure(state="disabled")
        self.status.set("Capturing")
        self.capture.start()
        self.poll_capture()

    def stop_capture(self):
        self.capture.stop()
        self.start.configure(state="disabled")
        self.status.set("Stopping capture...")

    def close(self):
        if self.capture is None:
            self.window.destroy()
        else:
            self.closing = True
            self.stop_capture()

    def poll_capture(self):
        # Yield between batches so Stop stays responsive on busy links.
        delay = 1
        for _ in range(150):
            try:
                event, when, data = self.capture.events.get_nowait()
            except Empty:
                delay = 100
                break
            if event == "packet":
                if not self.closing:
                    self.display_packet(when, data)
            else:
                # The worker queues its final event after the last packet.
                self.capture = None
                if self.closing:
                    self.window.destroy()
                    return
                self.update_summary(when)
                self.start.configure(text="Start capture", command=self.start_capture, state="normal")
                self.clear.configure(state="normal")
                self.status.set(f"Capture failed: {data}" if event == "error" else "Capture stopped")
                return

        self.update_summary(monotonic())
        self.window.after(delay, self.poll_capture)

    # Live packet display and session statistics
    def display_packet(self, when, packet):
        values = [packet[key] if packet[key] is not None else "" for key, _, _ in COLUMNS]
        values.append(packet["TCP Flag"] or "")
        follow_latest = self.table.yview()[1] >= 1
        row = self.table.insert("", "end", values=values)
        # Retrieve any security warning associated with this packet
        warning = packet.get("scan_warning")
        # Check if the detector generated a warning
        if warning:
            # Highlight the packet in the table
            self.table.item(row, tags=("alert",))
            # Retrieve the packet's capture time
            timestamp = packet["Time"].strip()
            # Insert the newest alert at the beginning
            self.alerts.appendleft(f"[{timestamp}] {warning}")
            # Update the security alerts panel
            self.refresh_alerts()
        self.rows.append(row)
        if len(self.rows) > VISIBLE_ROWS:
            self.table.delete(self.rows.popleft())
        if follow_latest:
            self.table.see(row)
        self.count += 1

        # A TCP or UDP exchange counts once, including its replies.
        if packet["protocol"] in ("TCP", "UDP"):
            source = (packet["source_ip"], packet["source_port"])
            destination = (packet["destination_ip"], packet["destination_port"])
            flow = (packet["protocol"], *sorted((source, destination)))
            self.last_seen[flow] = when

    def update_summary(self, now):
        elapsed = now - self.started
        minutes, seconds = divmod(int(elapsed), 60)
        self.elapsed.set(f"{minutes:02}:{seconds:02}")
        self.total.set(str(self.count))
        self.rate.set(f"{self.count / elapsed:.1f}" if elapsed > 0 else "0.0")
        self.last_seen = {flow: seen for flow, seen in self.last_seen.items()
                          if now - seen < ACTIVE_WINDOW_SECONDS}
        self.active.set(str(len(self.last_seen)))


# Application entry point
if __name__ == "__main__":
    root = tk.Tk()
    CaptureDashboard(root)
    root.mainloop()
