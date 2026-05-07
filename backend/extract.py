# Extracting packets info from file
from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.l2 import ARP
from datetime import datetime
import math


def read_packets(filepath):
    return rdpcap(filepath)

def extract_features(filepath, ips):
    packets = read_packets(filepath)
    pkt = []
    for p in packets:
        if p.haslayer(DNS):
            pkt.append(p)
        if(p.haslayer(IP) and (p[IP].src in ips or p[IP].dst in ips)):
            pkt.append(p)
    record = {}
    # Get number of packets
    totall_packets = len(pkt)

    # get sizes of all the packets and then compute size related things
    sizes = [len(p)  for p in pkt]
    mean_size = round(sum(sizes)/len(sizes), 2) if sizes else 0
    max_size = max(sizes)
    min_size = min(sizes)
    
    # get percentage of each protocol
    protocols = {'tcp':0, 'udp':0, 'dns':0, 'icmp':0, 'arp':0, 'https' : 0, 'http':0}
    for p in pkt:
        if p.haslayer(TCP):
            if(p[TCP].sport == 443 or p[TCP].dport == 443):
                protocols['https'] += 1
            else:
                protocols['tcp'] += 1
        elif p.haslayer(UDP):
            if(p.haslayer(DNS)):
                protocols['dns'] += 1
            else:
                protocols['udp'] += 1
        elif p.haslayer(DNS):
            protocols['dns'] += 1
        elif p.haslayer("ICMP"):
            protocols["icmp"] += 1
        elif p.haslayer(ARP):
            protocols['arp'] += 1

    for key in protocols:
        protocols[key] = min(round((protocols[key] / totall_packets) * 100, 2),100.0)
    
    # get all the dns queries used in the protocols
    dns_queries = []
    for p in pkt:
        if p.haslayer(DNS) and p.haslayer(DNSQR):
            dns_layer = p[DNS]
            # qdcount = number of questions in this DNS message
            for i in range(dns_layer.qdcount):
                try:
                    # qd is a linked list of DNS question records
                    qr = dns_layer.qd
                    for _ in range(i):
                        qr = qr.payload  # walk to the i-th question
                    name = qr.qname.decode("utf-8", errors="replace").rstrip(".")
                    if name:
                        dns_queries.append(name)
                except Exception:
                    pass
    
    # get all unique ip addresses
    unique_ips = set()
    for p in pkt:
        if p.haslayer(IP):
            unique_ips.add(p[IP].dst)
    
    # calculate total bytes transferred
    total_bytes = sum(len(p) for p in pkt)
    
    # calculate time intervals
    times = [p.time for p in pkt]
    inter_arrival = []
    for i in range(1, len(times)):
        inter_arrival.append(float(times[i] - times[i-1]))
    
    # # get traffic ayt each second
    traffic_per_second = {}
    for p in pkt:
        second = int(p.time)
        traffic_per_second[second] = traffic_per_second.get(second, 0) + len(p)
    # make dictionary to return the response
    record = {
    "total_packets": totall_packets,
    "protocol_distribution": protocols,
    "packet_sizes":sizes,
    "mean_packet_size": mean_size,
    "max_packet_size": max_size,
    "min_packet_size":min_size,
    "unique_ip_addresses": unique_ips,
    "dns_queries": dns_queries,
    "total_bytes": total_bytes,
    "packet_inter_arrival_time":inter_arrival,
    "traffic_per_second" : traffic_per_second
    }
    return record 

# print(extract_features("capture.pcap"))





























# from scapy.all import rdpcap
# from scapy.layers.inet import IP, TCP, UDP, ICMP
# from scapy.layers.dns import DNS, DNSQR
# from scapy.layers.l2 import ARP

# def read_packets(filepath):
#     return rdpcap(filepath)

# def extract_features(filepath, ips):
#     packets = read_packets(filepath)
#     pkt = []
#     for p in packets:
#         if p.haslayer(DNS):
#             pkt.append(p)
#         if p.haslayer(IP) and (p[IP].src in ips or p[IP].dst in ips):
#             pkt.append(p)

#     # Guard: agar koi packet nahi mila toh crash nahi ho
#     if not pkt:
#         return {
#             "total_packets": 0,
#             "protocol_distribution": {'tcp':0,'udp':0,'dns':0,'icmp':0,'arp':0,'https':0,'http':0},
#             "packet_sizes": [],
#             "mean_packet_size": 0,
#             "max_packet_size": 0,
#             "min_packet_size": 0,
#             "unique_ip_addresses": set(),
#             "dns_queries": [],
#             "total_bytes": 0,
#             "packet_inter_arrival_time": [],
#             "traffic_per_second": {}
#         }

#     totall_packets = len(pkt)
#     sizes     = [len(p) for p in pkt]
#     mean_size = round(sum(sizes) / len(sizes), 2)
#     max_size  = max(sizes)
#     min_size  = min(sizes)

#     protocols = {'tcp':0,'udp':0,'dns':0,'icmp':0,'arp':0,'https':0,'http':0}
#     for p in pkt:
#         if p.haslayer(TCP):
#             if p[TCP].sport == 443 or p[TCP].dport == 443:
#                 protocols['https'] += 1
#             elif p[TCP].sport == 80 or p[TCP].dport == 80:
#                 protocols['http'] += 1
#             else:
#                 protocols['tcp'] += 1
#         elif p.haslayer(UDP):
#             if p.haslayer(DNS):
#                 protocols['dns'] += 1
#             else:
#                 protocols['udp'] += 1
#         elif p.haslayer(DNS):
#             protocols['dns'] += 1
#         elif p.haslayer(ICMP):
#             protocols['icmp'] += 1
#         elif p.haslayer(ARP):
#             protocols['arp'] += 1

#     for key in protocols:
#         protocols[key] = min(round((protocols[key] / totall_packets) * 100, 2), 100.0)

#     dns_queries = []
#     for p in pkt:
#         if p.haslayer(DNS) and p.haslayer(DNSQR):
#             dns_layer = p[DNS]
#             for i in range(dns_layer.qdcount):
#                 try:
#                     qr = dns_layer.qd
#                     for _ in range(i):
#                         qr = qr.payload
#                     name = qr.qname.decode("utf-8", errors="replace").rstrip(".")
#                     if name:
#                         dns_queries.append(name)
#                 except Exception:
#                     pass

#     unique_ips = set()
#     for p in pkt:
#         if p.haslayer(IP):
#             unique_ips.add(p[IP].dst)

#     total_bytes = sum(len(p) for p in pkt)

#     times         = [float(p.time) for p in pkt]
#     inter_arrival = [times[i] - times[i-1] for i in range(1, len(times))]

#     traffic_per_second = {}
#     for p in pkt:
#         second = int(p.time)
#         traffic_per_second[second] = traffic_per_second.get(second, 0) + len(p)

#     return {
#         "total_packets":             totall_packets,
#         "protocol_distribution":     protocols,
#         "packet_sizes":              sizes,
#         "mean_packet_size":          mean_size,
#         "max_packet_size":           max_size,
#         "min_packet_size":           min_size,
#         "unique_ip_addresses":       unique_ips,   # set - serialize_fingerprint converts it
#         "dns_queries":               dns_queries,
#         "total_bytes":               total_bytes,
#         "packet_inter_arrival_time": inter_arrival,
#         "traffic_per_second":        traffic_per_second
#     }
