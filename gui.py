"""Tkinter dashboard for continuous packet capture."""

from collections import deque
from datetime import datetime, timezone
from ipaddress import ip_address
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic
import tkinter as tk
from tkinter import ttk

from config import configure_environment


# Capture settings and packet table columns
VISIBLE_ROWS = 2000
ACTIVE_WINDOW_SECONDS = 5
PORT_SERVICES = {
    ("TCP", 22): "remote login (SSH)",
    ("TCP", 53): "name lookup (DNS)",
    ("UDP", 53): "name lookup (DNS)",
    ("TCP", 80): "web (HTTP)",
    ("TCP", 443): "secure web (HTTPS)",
    ("UDP", 443): "secure web (HTTPS)",
    ("UDP", 123): "clock sync",
    ("UDP", 5353): "local device discovery",
}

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


def local_ip_addresses(interfaces):
    addresses = {"127.0.0.1", "::1"}
    for interface in interfaces:
        for family in (4, 6):
            for value in interface.ips.get(family, ()):
                address = ip_address(value.split("%")[0])
                if not address.is_unspecified and not address.is_multicast:
                    addresses.add(str(address))
    return addresses


def endpoint_label(address, protocol, port, local_addresses):
    if not address:
        return ""
    if address in local_addresses:
        return f"Your computer ({address})"
    service = PORT_SERVICES.get((protocol, port))
    if service:
        return f"Likely {service} ({address})"
    return address


def get_display_details(packet, local_addresses=()):
    from scapy.all import ARP, ICMP, IPv6, TCP, UDP
    from packet_sniffer import get_dns_query, get_packet_details, get_tcp_flag_description

    details = get_packet_details(packet)
    if details is None:
        # The console parser handles IPv4. Other frames can still appear in the table.
        if IPv6 in packet:
            source, destination = packet[IPv6].src, packet[IPv6].dst
            protocol = "IPv6"
        elif ARP in packet:
            source, destination = packet[ARP].psrc, packet[ARP].pdst
            protocol = "ARP"
        else:
            source = getattr(packet, "src", None)
            destination = getattr(packet, "dst", None)
            protocol = packet.name
        transport = packet.getlayer(TCP) or packet.getlayer(UDP)
        if transport:
            protocol = transport.name
        elif ICMP in packet:
            protocol = "ICMP"
        details = {
            "source_ip": source,
            "destination_ip": destination,
            "source_port": transport.sport if transport else None,
            "destination_port": transport.dport if transport else None,
            "protocol": protocol,
            "DNS": get_dns_query(packet),
            "Packet size": len(packet),
            "Time": datetime.fromtimestamp(float(packet.time), timezone.utc).strftime(" %H:%M:%S %d-%m-%Y"),
        }
        details["TCP Flag"] = get_tcp_flag_description(packet) if TCP in packet else None
    details["TCP flags"] = get_tcp_flag_description(packet, names_only=True) if TCP in packet else None
    details["sender"] = endpoint_label(details["source_ip"], details["protocol"],
                                       details["source_port"], local_addresses)
    details["recipient"] = endpoint_label(details["destination_ip"], details["protocol"],
                                          details["destination_port"], local_addresses)
    return details


# Capture worker: only the Tk thread reads or changes widgets.
def capture_packets(stop_requested, events):
    try:
        configure_environment()
        from scapy.all import AsyncSniffer, conf

        local_addresses = local_ip_addresses(conf.ifaces.values())

        def on_packet(packet):
            details = get_display_details(packet, local_addresses)
            events.put(("packet", monotonic(), details))

        ready = Event()
        sniffer = AsyncSniffer(prn=on_packet, store=False, started_callback=ready.set)
        if not stop_requested.is_set():
            sniffer.start()
            # Stop can be requested while the capture socket is still opening.
            while sniffer.thread.is_alive():
                if ready.is_set() and stop_requested.is_set():
                    if sniffer.running:
                        sniffer.stop(join=False)
                    break
                sniffer.join(timeout=0.1)
            sniffer.join()
    except Exception as error:
        events.put(("error", monotonic(), str(error)))
    else:
        events.put(("finished", monotonic(), None))


class CaptureDashboard:
    def __init__(self, window):
        self.window = window
        window.title("Network Sniffer")
        window.geometry("990x530")
        window.minsize(730, 360)
        self.body = ttk.Frame(window, padding=12)
        self.body.pack(fill="both", expand=True)

        self.events = Queue(maxsize=5000)
        self.rows = deque()
        self.stop_requested = None
        self.closing = False
        self.status = tk.StringVar(value="Ready to capture")
        self.build_summary()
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
                                  show="headings", selectmode="browse")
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
        self.stop_requested = Event()
        self.start.configure(text="Stop capture", command=self.stop_capture)
        self.clear.configure(state="disabled")
        self.status.set("Capturing")
        Thread(target=capture_packets, args=(self.stop_requested, self.events),
               daemon=True).start()
        self.poll_capture()

    def stop_capture(self):
        self.stop_requested.set()
        self.start.configure(state="disabled")
        self.status.set("Stopping capture...")

    def close(self):
        if self.stop_requested is None:
            self.window.destroy()
        else:
            self.closing = True
            self.stop_capture()

    def poll_capture(self):
        # Yield between batches so Stop stays responsive on busy links.
        delay = 1
        for _ in range(150):
            try:
                event, when, data = self.events.get_nowait()
            except Empty:
                delay = 100
                break
            if event == "packet":
                if not self.closing:
                    self.display_packet(when, data)
            else:
                # The worker queues its final event after the last packet.
                self.stop_requested = None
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
