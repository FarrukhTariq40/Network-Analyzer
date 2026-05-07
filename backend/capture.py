import socket
import threading
from scapy.all import sniff, wrpcap, rdpcap
import requests
from typing import List
import os
from datetime import datetime
import uuid

packets = []
def getIpsOfURL(url):
    # Get all IPS of the given url
    try:
        domain = url.replace("https://", "").replace("http://", "").split("/")[0]
        ips = {info[4][0] for info in socket.getaddrinfo(domain, None) if info[0] == socket.AF_INET}
        return ips
    except Exception as e:
        print(f"DNS resolution failed {e}")

def start_sniff(allIps:List):
    global packets
    filter_string = " or ".join([f"host {ip} " for ip in allIps])
    packets = sniff(timeout=10)
    return packets

def visitWebsite(url):
    requests.get(url, timeout=15)

def save_pcap(packets):

    os.makedirs("captures", exist_ok=True)

    filename = f"capture_{uuid.uuid4().hex}.pcap"
    filepath = os.path.join("captures", filename)

    wrpcap(filepath, packets)

    return filepath

def capture_packets(url):
    # Get all ips of given url
    ips = getIpsOfURL(url)
    # Running sniffing and visit website to capture packets
    t1 = threading.Thread(target=start_sniff,args=(ips,))
    t2 = threading.Thread(target=visitWebsite, args=(url,))
    capture_timestamp = datetime.now()
    t1.start()
    import time
    time.sleep(1)
    t2.start()
    t1.join()
    t2.join()
    # print(len(packets))
    return save_pcap(packets), capture_timestamp.strftime("%Y-%m-%d %H:%M:%S"), ips
    # wrpcap("capture.pcap", packets)

# capture_packets("https://gaia.cs.umass.edu/kurose_ross/wireshark.php")










































# import socket, threading, time, os, uuid
# from scapy.all import sniff, wrpcap
# import requests
# from datetime import datetime

# def getIpsOfURL(url):
#     try:
#         domain = url.replace("https://","").replace("http://","").split("/")[0]
#         return {info[4][0] for info in socket.getaddrinfo(domain, None) if info[0] == socket.AF_INET}
#     except Exception as e:
#         print(f"DNS resolution failed: {e}")
#         return set()

# def capture_packets(url):
#     ips = getIpsOfURL(url)
#     captured = []

#     if ips:
#         host_parts  = " or ".join([f"host {ip}" for ip in ips])
#         bpf_filter  = f"({host_parts}) or port 53"
#     else:
#         bpf_filter  = "port 53"

#     def start_sniff():
#         result = sniff(filter=bpf_filter, timeout=12)
#         captured.extend(result)

#     def visit_website():
#         try:
#             requests.get(url, timeout=15, verify=False)
#         except Exception as e:
#             print(f"Visit error: {e}")

#     capture_timestamp = datetime.now()
#     t1 = threading.Thread(target=start_sniff)
#     t2 = threading.Thread(target=visit_website)
#     t1.start()
#     time.sleep(1)
#     t2.start()
#     t1.join()
#     t2.join()

#     if not captured:
#         print("Warning: no packets captured")
#         return None, capture_timestamp.strftime("%Y-%m-%d %H:%M:%S"), ips

#     os.makedirs("captures", exist_ok=True)
#     filepath = os.path.join("captures", f"capture_{uuid.uuid4().hex}.pcap")
#     wrpcap(filepath, captured)
#     return filepath, capture_timestamp.strftime("%Y-%m-%d %H:%M:%S"), ips