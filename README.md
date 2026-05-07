NET_FINGERPRINT_EDU
Network Fingerprint Generator & Website Behavior Profiler
A live packet-capture tool that builds a unique behavioral profile of any website you visit
What Is This?
NET_FINGERPRINT_EDU is an educational web tool for Computer Networks students. Enter any URL — the tool captures live network packets as your machine visits the site, analyses the traffic, and produces a compact network fingerprint: a structured behavioral profile showing exactly how that website communicates.
You can also compare two sites side by side and see charts that visualise the differences in real time.
Use case: Want to see why YouTube feels different from Wikipedia at the network level? Run them both through this tool and watch the protocol distributions, packet sizes, and traffic timelines tell the story.

Project Structure
net-fingerprint-edu/
|backend
│
├── app.py              ← Flask backend — routes, pipeline orchestration, JSON serialisation
├── capture.py          ← Scapy packet sniffer — DNS resolution, BPF filtering, .pcap saving
├── extract.py          ← Feature extraction — parses .pcap, computes all statistics
├── fingerprints.py     ← Fingerprint assembly — adds metadata, derives top_protocol
├── classify.py         ← Behaviour classifier — rule-based scoring across 4 traffic ||    frontend
│
├── index.html          ← Single-page frontend UI
├── style.css           ← Dark cyberpunk theme (CSS variables, responsive)
├── app.js              ← Frontend logic — fetch(), Chart.js rendering, navigation
│
├── requirements.txt    ← Python dependencies
└── captures/           ← Temporary .pcap files (auto-created, auto-deleted after analysis)

How It Works
User enters URL
      │
      ▼
[app.js]  Client-side URL validation → POST /api/analyze
      │
      ▼
[app.py]  Regex validation → calls build pipeline
      │
      ▼
[capture.py]  DNS resolution → BPF filter → Scapy sniff (20s) + requests.get() in parallel
      │
      ▼
[extract.py]  rdpcap() → filter by IP → compute all features → return feature dict
      │
      ▼
[fingerprints.py]  Add metadata (site_url, timestamp, top_protocol) → return fingerprint dict
      │
      ▼
[classify.py]  Score against Streaming / Social Media / Static / API Heavy → assign label
      │
      ▼
[app.py]  Serialise to JSON → HTTP 200 response
      │
      ▼
[app.js]  Populate summary card + render 3 Chart.js charts


Installation
Prerequisites

Python 3.8 or higher
pip
Admin / root privileges (required by Scapy to open a raw network socket)
A working network connection

1. Clone the repository
bashgit clone https://github.com/your-username/net-fingerprint-edu.git
cd net-fingerprint-edu
2. Install Python dependencies
bashpip install -r requirements.txt
Or install manually:
   pip install flask flask-cors scapy requests
3. Start the Flask backend

⚠️ Scapy requires root/Administrator privileges to capture packets.

Linux / macOS:
bashsudo python app.py
Windows (run terminal as Administrator):
python app.py
You should see:
 * Running on http://0.0.0.0:5000
 * Debug mode: on
4. Open the frontend
Open index.html in your browser. You can simply double-click the file, or serve it with any static server:
bash# Python quick server (optional)
python -m http.server 8080
# Then open http://localhost:8080

Usage
Single URL Analysis

Type a full URL into the input field (e.g. https://google.com)
Click ▶ Start Capture
Wait ~20 seconds for the capture to complete
View the fingerprint card, charts, and behaviour classification

Comparison Mode

Click the Comparison Mode tab (or enable it in the dashboard)
Enter two URLs
Click ▶ Start Capture
Both fingerprints are displayed side-by-side with an overlaid traffic timeline

API Usage
You can call the API directly from any HTTP client:
Single analysis:
bashcurl -X POST http://127.0.0.1:5000/api/analyze \
     -H "Content-Type: application/json" \
     -d '{"url": "https://example.com"}'
Comparison:
bashcurl -X POST http://127.0.0.1:5000/api/compare \
     -H "Content-Type: application/json" \
     -d '{"url1": "https://google.com", "url2": "https://bbc.co.uk"}'
Health check:
bashcurl http://127.0.0.1:5000/api/health

API Reference
POST /api/analyze
Request body:
json{ "url": "https://example.com" }
Response (200 OK):
json{
  "site_url":              "https://example.com",
  "capture_timestamp":     "2024-05-07 14:30:00",
  "total_packets":         312,
  "total_bytes":           187432,
  "top_protocol":          "https",
  "mean_packet_size":      601.2,
  "max_packet_size":       1460,
  "min_packet_size":       54,
  "protocol_distribution": { "tcp": 72.5, "udp": 8.0, "https": 71.0, "dns": 4.5, "http": 0.0, "icmp": 0.0, "arp": 0.0 },
  "packet_size_buckets":   [42, 118, 96, 56],
  "traffic_timeline":      [4200, 18000, 32000, 28000, 15000, 9000],
  "unique_ip_addresses":   ["104.18.22.41", "172.67.147.202", "8.8.8.8"],
  "dns_queries":           ["example.com.", "cdn.example.com."],
  "behavior_label":        "API Heavy",
  "classification":        { "label": "API Heavy", "score": 75 }
}
Error responses:
CodeMeaning400Missing or invalid URL in request body502Could not reach the website or no packets captured

POST /api/compare
Request body:
json{ "url1": "https://google.com", "url2": "https://bbc.co.uk" }
Response (200 OK):
json{
  "fingerprint1": { ...full fingerprint for url1... },
  "fingerprint2": { ...full fingerprint for url2... },
  "diff": {
    "total_bytes":       { "site1": 187432, "site2": 94210, "higher": "https://google.com" },
    "total_packets":     { "site1": 312,    "site2": 180,   "higher": "https://google.com" },
    "mean_packet_size":  { "site1": 601.2,  "site2": 523.4, "higher": "https://google.com" },
    "behavior_labels":   { "site1": "API Heavy", "site2": "Static Content" },
    "top_protocols":     { "site1": "https", "site2": "https" }
  }
}

GET /api/health
Response (200 OK):
json{ "status": "ok" }

Behaviour Classification
The classifier assigns one of five labels by scoring the fingerprint against rule-based models:
LabelKey SignalsTypical Examples🎬 StreamingLarge mean packet size (≥900 B), high byte volume (>50 KB), mostly TCPYouTube, Netflix, Twitch📱 Social MediaMany unique IPs (≥8), frequent DNS queries (≥6), mixed protocolsFacebook, Instagram, Twitter📄 Static ContentLow packet count (<30), few unique IPs (≤3), small byte volumeWikipedia, simple info pages⚡ API HeavySmall mean packet size (<400 B), many rapid request-response cyclesREST APIs, SPA frontends❓ UnknownNo category scores above threshold (40 points)Localhost, VPN endpoints

Troubleshooting
ProblemCauseFixERR_CONNECTION_REFUSED in browserFlask is not runningRun sudo python app.py//api/analyze double-slash in URLTrailing slash in API_BASECheck app.js line 1: no trailing slash after 5000Permission denied on startupScapy needs rootRun with sudo (Linux/Mac) or as Administrator (Windows)ModuleNotFoundError: scapyDependencies not installedRun pip install flask flask-cors scapy requests0 packets capturedBPF filter too strict or site unreachableConfirm network access; try a simpler URL like https://example.com502 Bad Gateway errorDNS failed or site unreachableCheck the URL; make sure you have internet accessCharts not renderingChart.js CDN blockedEnsure cdnjs.cloudflare.com is accessible from your network

Known Limitations

Root privileges required — Scapy must run as root/Administrator to open a raw socket
Sequential comparison — /api/compare runs two 20-second captures back-to-back (~45s total)
requests.get() only — JavaScript-rendered resources on SPAs may not appear in the capture
Single-threaded Flask — concurrent requests from multiple users will queue
No authentication — the API is open to anyone who can reach port 5000


Roadmap / Future Ideas

 Replace requests.get() with Playwright headless browser for full SPA support
 Parallel captures for the comparison endpoint
 GeoIP annotation for destination IPs (country + ASN)
 SQLite storage to track a site's fingerprint over time
 Export fingerprint as JSON / PDF report
 Dark/light theme toggle


Contributing
Pull requests are welcome. For major changes, please open an issue first to discuss what you would like to change.

Fork the repository
Create your feature branch (git checkout -b feature/my-feature)
Commit your changes (git commit -m 'Add my feature')
Push to the branch (git push origin feature/my-feature)
Open a Pull Request



