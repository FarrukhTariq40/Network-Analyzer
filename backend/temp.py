import capture
import extract
import fingerprints
import classify
url = "https://www.bbc.com"
filepath, cap_time, ips =capture.capture_packets(url)
record = extract.extract_features(filepath, ips)
record = fingerprints.getFingerprints(record)
record = classify.doClassification(record)
print(record)

