# The Investigator's Field Guide to PCAP Analysis

## 1. What is a PCAP?

A **PCAP** (Packet Capture) file is a digital recording of network traffic. Think of it as a "black box" flight recorder for your network. It captures the raw data packets exactly as they traversed the wire (or airwaves), preserving headers, payloads, and timing.

### PCAP vs. PCAPNG: The Difference Matters

You will commonly encounter two formats:

| Format | Extension | Description | Key Investigator Difference |
| --- | --- | --- | --- |
| **Libpcap** | `.pcap` | The classic standard. Simple, widely supported. | Limited metadata. Cannot store comments or interface names natively. |
| **PCAP-NG** | `.pcapng` | The modern standard (Next Gen). | **Superior.** Supports comments, multiple interfaces (e.g., wifi + eth0), and high-precision timestamps. |

> **Investigator Tip:** If you can't open a file, check the "Magic Bytes" (the first 4 bytes of the file).
> * Standard PCAP: `D4 C3 B2 A1` (or `A1 B2 C3 D4`)
> * PCAP-NG: `0A 0D 0D 0A`
> * *Note:* Snort binary logs often lack the `.pcap` extension but contain valid PCAP data with these magic bytes.
> 
> 

---

## 2. The Three Pillars of Detection

When opening a capture, an investigator rarely reads every packet. Instead, they hunt for **Anomalies**, **Signatures**, and **Beacons**.

### A. The Beacon (Heartbeat of Malware)

Malware often calls home to a Command & Control (C2) server at regular intervals.

* **What to look for:**
* Periodic connections (e.g., every 5 seconds or exactly every 60 minutes).
* "Jitter" (Malware tries to hide by waiting 60s, then 63s, then 58s).
* Small, uniform payload sizes (e.g., always sending 128 bytes).



### B. The Signature (Known Bad)

Specific patterns in the payload that match known threats.

* **What to look for:**
* User-Agents that look fake (e.g., `Mozilla/5.0` with no OS details).
* Magic bytes in the wrong place (e.g., an executable `MZ` header inside a `.jpg` download).
* Specific strings (e.g., `uid=0(root)` in a cleartext HTTP response).



### C. The Anomaly (The "Weird")

Traffic that violates the "normal" behavior of a protocol.

* **What to look for:**
* **Port Mismatches:** SSH traffic on port 80, or SSL traffic on port 443 that isn't actually SSL.
* **Volume Spikes:** A 2GB upload at 3 AM from a workstation to a foreign IP.
* **DNS Tunneling:** Thousands of DNS queries for random subdomains (e.g., `a1b2.malicious.com`, `c3d4.malicious.com`).



---

## 3. How to Run Detections (The Tooling)

### Manual Analysis (Wireshark/TShark)

Best for deep-diving into a single stream.

* **Filter for Beacons:** `http.request.method == "POST" && ip.dst == [Suspect_IP]`
* **Filter for Files:** `export_object` (Extract binaries from the stream).

### Automated Detection (Snort/Suricata)

Best for scanning massive files for "Signatures".

* **How it works:** You write a "Rule" to match a pattern.
* **Example Snort Rule:**
```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Possible C2 Beacon"; content:"/login.php"; depth:10; flow:established,to_server; sid:1000001;)

```


* *Translation:* "Alert me if an internal IP sends a TCP packet to an external Web Port containing '/login.php' within the first 10 bytes."



### Statistical Analysis (Zeek/RITA)

Best for finding "Beacons" and "Anomalies" (Math-based).

* These tools calculate the **variance** of connection times. Low variance = High probability of a machine (beacon). High variance = High probability of a human.

---

## 4. Cheat Sheet: Common Red Flags

| Protocol | Red Flag | Potential Meaning |
| --- | --- | --- |
| **HTTP** | `POST` request with no `Referer` or weird `User-Agent`. | C2 Callback / Data Exfiltration |
| **DNS** | High volume of `NXDOMAIN` (Domain Not Found) or huge TXT records. | DGA (Domain Generation Algorithm) or Tunneling |
| **HTTPS** | Self-Signed Certs or `JA3` hash matches malware. | Encrypted C2 Channel |
| **SMB** | Admin share access (`C$`, `ADMIN$`) between workstations. | Lateral Movement (Worm/Ransomware) |
| **RDP** | Connections at odd hours or from non-IT subnets. | Unauthorized Access |

---

## 5. Recommended Training Workflow

1. **Start with "Traffic Analysis":** Use Wireshark to understand what *normal* DNS/HTTP looks like.
2. **Move to "Threat Hunting":** Download malicious PCAPs from [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/) and try to find the infection vector.
3. **Master "Detection Engineering":** Write your own Snort/Suricata rules to detect the malware you just analyzed.
4. **Automate:** Use tools like the one we built (`pcap-analyzer`) to triage files before opening them.