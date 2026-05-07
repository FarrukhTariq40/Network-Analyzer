# Classify data stream into type of streaming
import fingerprints

def score_of_streaming(total_bytes, mean_packet_size, top_protocol, udp_size, max_packet_size):
    score = 0
    if(mean_packet_size >= 900):
        score = 35
    elif(mean_packet_size >= 600):
        score += 20
    if(udp_size >= 20 or top_protocol == 'tcp'):
        score += 35
    if(max_packet_size >= 1400):
        score += 10
    if(total_bytes > 50000):
        score += 20
    return score

def score_of_social_media(unique_ips, dns_count, dns_percent, total_packets):
    score = 0
    if(unique_ips >= 8):
        score += 40
    elif(unique_ips > 5):
        score += 20
    if(dns_count >= 6):
        score += 35
    elif dns_count >= 4:
        score += 20
    if dns_percent >= 10:
        score += 15
    if total_packets > 40:
        score += 10
    return score

def score_of_static_content(total_packets, unique_ips, total_bytes, dns_count):
    score = 0
    if total_packets < 30 :
        score += 35
    elif total_packets < 40:
        score += 20
    if unique_ips <= 3:
        score += 35
    elif unique_ips <= 5:
        score += 20
    if total_bytes < 50000:
        score += 15
    if dns_count <= 3:
        score += 15
    return score

def score_of_API_heavy(mean_packet_size, total_bytes, total_packets, top_protocol):
    score = 0
    if(mean_packet_size < 400):
        score += 40
    elif mean_packet_size < 600:
        score += 20
    if (total_bytes / total_packets) < 400:
        score += 35
    if total_packets > 20:
        score += 15
    if top_protocol == 'tcp':
        score += 10
    return score

def doClassification(fingerprints:dict):
    total_bytes = fingerprints["total_bytes"]
    mean_packet_size = fingerprints["mean_packet_size"]
    unique_ips_count = len(fingerprints["unique_ip_addresses"])
    top_protocol = fingerprints["top_protocol"]
    total_packets = fingerprints["total_packets"]
    dns_queries = len(fingerprints["dns_queries"])
    score = score_of_streaming(total_bytes,mean_packet_size, top_protocol, fingerprints["protocol_distribution"]['udp'], fingerprints["max_packet_size"])
    label = "streaming"
    API_Heavy = score_of_API_heavy(mean_packet_size, total_bytes, total_packets, top_protocol)
    if(API_Heavy > score):
        label = "API Heavy"
        score = API_Heavy

    social_media = score_of_social_media(unique_ips_count, dns_queries, fingerprints["protocol_distribution"]['dns'], total_packets)
    if social_media > score:
        label = "Social Media"
        score = social_media
    
    static_content = score_of_static_content(total_packets, unique_ips_count, total_bytes, dns_queries)
    if static_content > score:
        label = "Static Content"
        score = static_content
    
    if(score < 40):
       fingerprints["behavior_label"] = "unknown"  # top-level key the frontend expects
       fingerprints["confidence"] = 0
    else:
        fingerprints["behavior_label"] = label
        fingerprints["confidence"] = score
    return fingerprints










# def score_of_streaming(total_bytes, mean_packet_size, top_protocol, udp_percent, max_packet_size):
#     score = 0
#     if mean_packet_size >= 900:   score += 35
#     elif mean_packet_size >= 600: score += 20
#     if udp_percent >= 20 or top_protocol in ('tcp','https'): score += 35
#     if max_packet_size >= 1400:   score += 10
#     if total_bytes > 50000:       score += 20
#     return score

# def score_of_social_media(unique_ips, dns_count, dns_percent, total_packets):
#     score = 0
#     if unique_ips >= 8:    score += 40
#     elif unique_ips > 5:   score += 20
#     if dns_count >= 6:     score += 35
#     elif dns_count >= 4:   score += 20
#     if dns_percent >= 10:  score += 15
#     if total_packets > 40: score += 10
#     return score

# def score_of_static_content(total_packets, unique_ips, total_bytes, dns_count):
#     score = 0
#     if total_packets < 30:   score += 35
#     elif total_packets < 40: score += 20
#     if unique_ips <= 3:      score += 35
#     elif unique_ips <= 5:    score += 20
#     if total_bytes < 50000:  score += 15
#     if dns_count <= 3:       score += 15
#     return score

# def score_of_API_heavy(mean_packet_size, total_bytes, total_packets, top_protocol):
#     score = 0
#     if mean_packet_size < 400:   score += 40
#     elif mean_packet_size < 600: score += 20
#     if total_packets > 0 and (total_bytes / total_packets) < 400: score += 35
#     if total_packets > 20: score += 15
#     if top_protocol in ('tcp','https'): score += 10
#     return score

# def doClassification(fp: dict):
#     total_bytes      = fp.get("total_bytes", 0)
#     mean_packet_size = fp.get("mean_packet_size", 0)
#     max_packet_size  = fp.get("max_packet_size", 0)
#     top_protocol     = fp.get("top_protocol", "")
#     total_packets    = fp.get("total_packets", 0)
#     unique_ips_val   = fp.get("unique_ip_addresses") or fp.get("unique_ips") or []
#     unique_ips_count = len(unique_ips_val)
#     dns_count        = len(fp.get("dns_queries") or [])
#     proto_dist       = fp.get("protocol_distribution", {})
#     udp_percent      = proto_dist.get("udp", 0)
#     dns_percent      = proto_dist.get("dns", 0)

#     if total_packets == 0:
#         fp["behavior_label"] = "Unknown"; fp["confidence"] = 0; return fp

#     score = score_of_streaming(total_bytes, mean_packet_size, top_protocol, udp_percent, max_packet_size)
#     label = "Streaming"

#     s = score_of_API_heavy(mean_packet_size, total_bytes, total_packets, top_protocol)
#     if s > score: label, score = "API Heavy", s

#     s = score_of_social_media(unique_ips_count, dns_count, dns_percent, total_packets)
#     if s > score: label, score = "Social Media", s

#     s = score_of_static_content(total_packets, unique_ips_count, total_bytes, dns_count)
#     if s > score: label, score = "Static Content", s

#     fp["behavior_label"] = label if score >= 40 else "Unknown"
#     fp["confidence"]     = score if score >= 40 else 0
#     return fp

