# from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
# from datetime import datetime

# print("=" * 60)
# print("      Simple Network Packet Sniffer")
# print("=" * 60)
# print("Press CTRL + C to stop...\n")


# def analyze_packet(packet):

#     print("\n" + "=" * 60)
#     print(f"Time: {datetime.now()}")

#     # Check if packet contains IP layer
#     if packet.haslayer(IP):

#         ip_layer = packet[IP]

#         source_ip = ip_layer.src
#         destination_ip = ip_layer.dst
#         protocol_number = ip_layer.proto

#         print(f"Source IP       : {source_ip}")
#         print(f"Destination IP  : {destination_ip}")
#         print(f"Protocol Number : {protocol_number}")

#         # Detect protocol type
#         if packet.haslayer(TCP):

#             tcp_layer = packet[TCP]

#             print("Protocol Type   : TCP")
#             print(f"Source Port     : {tcp_layer.sport}")
#             print(f"Destination Port: {tcp_layer.dport}")

#         elif packet.haslayer(UDP):

#             udp_layer = packet[UDP]

#             print("Protocol Type   : UDP")
#             print(f"Source Port     : {udp_layer.sport}")
#             print(f"Destination Port: {udp_layer.dport}")

#         elif packet.haslayer(ICMP):

#             print("Protocol Type   : ICMP")

#         else:
#             print("Protocol Type   : Other")

#         # Display Payload
#         if packet.haslayer(Raw):

#             print("\nPayload Data:")
#             print("-" * 40)

#             payload = packet[Raw].load

#             try:
#                 print(payload.decode(errors="ignore"))

#             except:
#                 print(payload)

#         else:
#             print("\nNo Payload Found")

#     else:
#         print("Non-IP Packet Captured")


# try:

#     # Start sniffing packets
#     sniff(
#         prn=analyze_packet,
#         store=False
#     )

# except KeyboardInterrupt:

#     print("\n\nStopping Packet Sniffer...")
#     print("Program Closed.")
# import tkinter as tk
# from tkinter import scrolledtext
# from scapy.all import sniff, IP, TCP, UDP, Raw
# from datetime import datetime
# import threading

# # ========== GUI ==========
# window = tk.Tk()
# window.title("Network Packet Sniffer")
# window.geometry("800x500")

# text_area = scrolledtext.ScrolledText(window, wrap=tk.WORD, width=100, height=30)
# text_area.pack(padx=10, pady=10)


# def log(message):
#     text_area.insert(tk.END, message + "\n")
#     text_area.see(tk.END)


# # ========== Packet Handler ==========
# def analyze_packet(packet):

#     if packet.haslayer(IP):

#         src = packet[IP].src
#         dst = packet[IP].dst
#         proto = packet[IP].proto

#         log("=" * 60)
#         log(f"Time: {datetime.now()}")
#         log(f"Source IP: {src}")
#         log(f"Destination IP: {dst}")
#         log(f"Protocol: {proto}")

#         if packet.haslayer(TCP):
#             log("Protocol Type: TCP")
#             log(f"Port: {packet[TCP].sport} -> {packet[TCP].dport}")

#         elif packet.haslayer(UDP):
#             log("Protocol Type: UDP")
#             log(f"Port: {packet[UDP].sport} -> {packet[UDP].dport}")

#         if packet.haslayer(Raw):
#             try:
#                 payload = packet[Raw].load.decode(errors="ignore")
#                 log("Payload:")
#                 log(payload)
#             except:
#                 log(str(packet[Raw].load))


# # ========== Sniff Function ==========
# def start_sniffing():
#     sniff(prn=analyze_packet, store=False)


# # ========== Run Sniffer in Thread ==========
# def run_sniffer():
#     t = threading.Thread(target=start_sniffing, daemon=True)
#     t.start()
#     log("Sniffing started...")


# # ========== Button ==========
# btn = tk.Button(window, text="Start Sniffing", command=run_sniffer)
# btn.pack(pady=10)

# window.mainloop()

# import tkinter as tk
# from tkinter import scrolledtext
# from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
# from datetime import datetime
# import threading

# # ==============================
# # Create Main Window
# # ==============================
# window = tk.Tk()
# window.title("Network Packet Sniffer")
# window.geometry("1000x600")

# # ==============================
# # Title Label
# # ==============================
# title_label = tk.Label(
#     window,
#     text="Simple Network Packet Sniffer",
#     font=("Arial", 18, "bold")
# )

# title_label.pack(pady=10)

# # ==============================
# # Text Area
# # ==============================
# text_area = scrolledtext.ScrolledText(
#     window,
#     wrap=tk.WORD,
#     width=120,
#     height=30,
#     font=("Consolas", 10)
# )

# text_area.pack(padx=10, pady=10)

# # ==============================
# # Log Function
# # ==============================
# def log(message):

#     text_area.insert(tk.END, message + "\n")
#     text_area.see(tk.END)

# # ==============================
# # Analyze Packet
# # ==============================
# def analyze_packet(packet):

#     try:

#         if packet.haslayer(IP):

#             ip_layer = packet[IP]

#             source_ip = ip_layer.src
#             destination_ip = ip_layer.dst
#             protocol_number = ip_layer.proto

#             log("=" * 80)
#             log(f"Time               : {datetime.now()}")
#             log(f"Source IP          : {source_ip}")
#             log(f"Destination IP     : {destination_ip}")
#             log(f"Protocol Number    : {protocol_number}")

#             # ==========================
#             # TCP
#             # ==========================
#             if packet.haslayer(TCP):

#                 tcp_layer = packet[TCP]

#                 log("Protocol Type      : TCP")
#                 log(f"Source Port        : {tcp_layer.sport}")
#                 log(f"Destination Port   : {tcp_layer.dport}")

#             # ==========================
#             # UDP
#             # ==========================
#             elif packet.haslayer(UDP):

#                 udp_layer = packet[UDP]

#                 log("Protocol Type      : UDP")
#                 log(f"Source Port        : {udp_layer.sport}")
#                 log(f"Destination Port   : {udp_layer.dport}")

#             # ==========================
#             # ICMP
#             # ==========================
#             elif packet.haslayer(ICMP):

#                 log("Protocol Type      : ICMP")

#             else:

#                 log("Protocol Type      : Other")

#             # ==========================
#             # Payload
#             # ==========================
#             if packet.haslayer(Raw):

#                 log("\nPayload Data:")
#                 log("-" * 40)

#                 payload = packet[Raw].load

#                 try:

#                     decoded_payload = payload.decode(errors="ignore")
#                     log(decoded_payload)

#                 except:

#                     log(str(payload))

#             else:

#                 log("\nNo Payload Found")

#             log("\n")

#     except Exception as e:

#         log(f"Error: {e}")

# # ==============================
# # Start Sniffing
# # ==============================
# def start_sniffing():

#     log("Starting packet capture...")
#     log("Waiting for network traffic...\n")

#     sniff(
#         prn=analyze_packet,
#         store=False
#     )

# # ==============================
# # Run Sniffer Thread
# # ==============================
# def run_sniffer_thread():

#     sniff_thread = threading.Thread(
#         target=start_sniffing,
#         daemon=True
#     )

#     sniff_thread.start()

# # ==============================
# # Start Button
# # ==============================
# start_button = tk.Button(
#     window,
#     text="Start Sniffing",
#     font=("Arial", 14),
#     command=run_sniffer_thread
# )

# start_button.pack(pady=10)

# # ==============================
# # Run Window
# # ==============================
# window.mainloop()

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