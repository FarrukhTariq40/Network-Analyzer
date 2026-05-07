import re
import os
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

import capture      as capture_mod
import extract      as extract_mod
import fingerprints as fingerprints_mod
import classify     as classify_mod

app = Flask(__name__)
CORS(app)

_URL_RE = re.compile(r'^https?://(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}(?:[/?#].*)?$')

def validate_url(url):
    return bool(_URL_RE.match(url.strip()))

def build_fingerprint(url):
    url = url.strip()
    filepath, timestamp, ips = capture_mod.capture_packets(url)
    if not filepath:
        return None
    features  = extract_mod.extract_features(filepath, ips)
    fp        = fingerprints_mod.getFingerprints(features)
    fp["site_url"]          = url
    fp["capture_timestamp"] = timestamp
    fp        = classify_mod.doClassification(fp)
    try:
        os.remove(filepath)
    except OSError:
        pass
    return fp

def serialize_fingerprint(fp):
    safe = {}
    for k, v in fp.items():
        if isinstance(v, set):
            safe[k] = list(v)          # convert set -> list
        elif isinstance(v, dict):
            safe[k] = {str(dk): dv for dk, dv in v.items()}  # str keys
        else:
            safe[k] = v

    # Normalize: always expose unique_ips as clean list of strings
    raw = safe.get("unique_ip_addresses") or safe.get("unique_ips") or []
    safe["unique_ips"] = [str(ip) for ip in raw]
    safe.pop("unique_ip_addresses", None)   # remove the set version

    # float inter-arrival times
    if "packet_inter_arrival_time" in safe:
        safe["packet_inter_arrival_time"] = [float(x) for x in safe["packet_inter_arrival_time"]]

    return safe
@app.route('/')
def index():
    return send_from_directory('../frontend', 'index.html')

@app.route('/<path:path>')
def static_files(path):
    return send_from_directory('../frontend', path)

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200

@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' field."}), 400
    url = data["url"].strip()
    if not validate_url(url):
        return jsonify({"error": "Invalid URL. Use http:// or https://"}), 400
    try:
        fp = build_fingerprint(url)
    except Exception as e:
        import traceback; traceback.print_exc()
        return jsonify({"error": f"Server error: {str(e)}"}), 500
    if fp is None:
        return jsonify({"error": "Could not capture traffic. Check URL and network."}), 502
    return jsonify(serialize_fingerprint(fp)), 200

@app.route("/api/compare", methods=["POST"])
def compare():
    data = request.get_json(silent=True)
    if not data or "url1" not in data or "url2" not in data:
        return jsonify({"error": "Missing url1 or url2."}), 400
    url1, url2 = data["url1"].strip(), data["url2"].strip()
    if not validate_url(url1) or not validate_url(url2):
        return jsonify({"error": "Invalid URL(s)."}), 400
    try:
        fp1 = build_fingerprint(url1)
        fp2 = build_fingerprint(url2)
    except Exception as e:
        import traceback; traceback.print_exc()
        return jsonify({"error": f"Server error: {str(e)}"}), 500
    if not fp1 or not fp2:
        return jsonify({"error": "Could not capture one or both sites."}), 502
    s1, s2 = serialize_fingerprint(fp1), serialize_fingerprint(fp2)
    def cmp(v1, v2, l1, l2):
        return {"site1": v1, "site2": v2, "higher": l1 if v1 >= v2 else l2}
    diff = {
        "total_bytes":       cmp(s1["total_bytes"],      s2["total_bytes"],      url1, url2),
        "total_packets":     cmp(s1["total_packets"],    s2["total_packets"],    url1, url2),
        "mean_packet_size":  cmp(s1["mean_packet_size"], s2["mean_packet_size"], url1, url2),
        "unique_ips_count":  cmp(len(s1["unique_ips"]),  len(s2["unique_ips"]),  url1, url2),
        "behavior_labels":   {"site1": s1.get("behavior_label"), "site2": s2.get("behavior_label")},
        "top_protocols":     {"site1": s1.get("top_protocol"),   "site2": s2.get("top_protocol")},
    }
    return jsonify({"fingerprint1": s1, "fingerprint2": s2, "diff": diff}), 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
