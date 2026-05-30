import tkinter as tk
from tkinter import scrolledtext
from scapy.all import sniff, IP, TCP, UDP, Raw
from datetime import datetime
import threading

# =====================================
# Global Variables
# =====================================
sniffing = False

# =====================================
# Create Window
# =====================================
window = tk.Tk()
window.title("Network Packet Sniffer")
window.geometry("1000x650")

# =====================================
# Title
# =====================================
title_label = tk.Label(
    window,
    text="Simple Network Packet Sniffer",
    font=("Arial", 18, "bold")
)

title_label.pack(pady=10)

# =====================================
# Text Area
# =====================================
text_area = scrolledtext.ScrolledText(
    window,
    wrap=tk.WORD,
    width=130,
    height=35,
    font=("Consolas", 10)
)

text_area.pack(padx=10, pady=10)

# =====================================
# Log Function
# =====================================
def log(message):

    text_area.insert(tk.END, message + "\n")
    text_area.see(tk.END)

# =====================================
# Analyze Packet
# =====================================
def analyze_packet(packet):

    try:

        if packet.haslayer(IP):

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst
            protocol_number = packet[IP].proto

            log("=" * 80)
            log(f"Time               : {datetime.now()}")
            log(f"Source IP          : {source_ip}")
            log(f"Destination IP     : {destination_ip}")
            log(f"Protocol Number    : {protocol_number}")

            # =================================
            # TCP
            # =================================
            if packet.haslayer(TCP):

                tcp_layer = packet[TCP]

                log("Protocol Type      : TCP")
                log(f"Source Port        : {tcp_layer.sport}")
                log(f"Destination Port   : {tcp_layer.dport}")

            # =================================
            # UDP
            # =================================
            elif packet.haslayer(UDP):

                udp_layer = packet[UDP]

                log("Protocol Type      : UDP")
                log(f"Source Port        : {udp_layer.sport}")
                log(f"Destination Port   : {udp_layer.dport}")

            # =================================
            # Payload
            # =================================
            if packet.haslayer(Raw):

                log("\nPayload Data:")
                log("-" * 40)

                payload = packet[Raw].load

                try:

                    decoded_payload = payload.decode(errors="ignore")

                    # تقليل الحجم علشان البرنامج ميهنجش
                    decoded_payload = decoded_payload[:500]

                    log(decoded_payload)

                except:

                    log(str(payload[:200]))

            else:

                log("\nNo Payload Found")

            log("\n")

    except Exception as e:

        log(f"Error: {e}")

# =====================================
# Start Sniffing
# =====================================
def start_sniffing():

    global sniffing

    sniffing = True

    log("Sniffing Started...\n")

    sniff(
        prn=analyze_packet,
        store=False,
        filter="tcp or udp",
        stop_filter=lambda x: not sniffing
    )

    log("\nSniffing Stopped.\n")

# =====================================
# Run Thread
# =====================================
def run_sniffer():

    thread = threading.Thread(
        target=start_sniffing,
        daemon=True
    )

    thread.start()

# =====================================
# Stop Function
# =====================================
def stop_sniffing():

    global sniffing

    sniffing = False

# =====================================
# Buttons Frame
# =====================================
button_frame = tk.Frame(window)
button_frame.pack(pady=10)

# =====================================
# Start Button
# =====================================
start_button = tk.Button(
    button_frame,
    text="Start Sniffing",
    font=("Arial", 12),
    width=20,
    command=run_sniffer
)

start_button.grid(row=0, column=0, padx=10)

# =====================================
# Stop Button
# =====================================
stop_button = tk.Button(
    button_frame,
    text="Stop Sniffing",
    font=("Arial", 12),
    width=20,
    command=stop_sniffing
)

stop_button.grid(row=0, column=1, padx=10)

# =====================================
# Run GUI
# =====================================
window.mainloop()
