# make fingerprints of extracted features from extract.py


# def getTopProtocol(protocols:dict):
#     return max(protocols, key=protocols.get)

# def getFingerprints(records:dict, site_url, cap_timestamp):
#     records["top_protocol"] = getTopProtocol(records["protocol_distribution"])
#     records["site_url"] = site_url           # ← uses hyphen
#     records["captured_timestamp"] = cap_timestamp
#     records["unique_ips"] = list(records["unique_ip_addresses"])
    
#     return records




































# make fingerprints of extracted features from extract.py


def getTopProtocol(protocols:dict):
    return max(protocols, key=protocols.get)

def getFingerprints(records: dict):
    records["top_protocol"] = getTopProtocol(records["protocol_distribution"])

    # Fix unique_ips key name
    records["unique_ips"] = list(records.get("unique_ip_addresses", []))

    # Build traffic timeline list from per-second dict
    tps = records.get("traffic_per_second", {})
    if tps:
        min_sec = min(tps.keys())
        records["traffic_timeline"] = [tps.get(min_sec + i, 0) for i in range(10)]
    else:
        records["traffic_timeline"] = [0] * 10

    # Build packet size buckets
    sizes = records.get("packet_sizes", [])
    buckets = [0, 0, 0, 0]
    for s in sizes:
        if s <= 100:    buckets[0] += 1
        elif s <= 500:  buckets[1] += 1
        elif s <= 1000: buckets[2] += 1
        else:           buckets[3] += 1
    records["packet_size_buckets"] = buckets

    return records


