# Real-World Use Case: Cisco ASA IPS Threat Intelligence Matrix

## Executive Summary
In a global enterprise environment, security teams manage dozens or even hundreds of **Cisco ASA (Adaptive Security Appliance)** firewalls. These devices generate massive volumes of **Intrusion Prevention System (IPS)** logs that identify potential malicious activity, such as port scans, DoS attacks, and exploit attempts. 

The `asa_ips_analyzer.py` script serves as a **Security Data Normalization** tool. It transforms unstructured, high-volume syslog data into a structured "Threat Matrix" that allows Security Operations Center (SOC) analysts to identify which infrastructure assets are under the most significant stress.

---

## Business Scenario
Imagine a global retail corporation with 50 regional distribution centers. Each center has its own firewall. During a peak holiday season, the Cybersecurity team notices a spike in network latency across several regions.

### 1. The Challenge: "Data Blindness"
The raw log files from these 50 firewalls contain millions of lines of text. A human analyst cannot manually identify which specific firewall is being targeted or which attack signature is most prevalent across the entire company fleet.

### 2. The Solution: Automated Logic
By running this script, the analyst can instantly aggregate logs from all 50 firewalls to see:
* **The "Hot" Hostnames:** Which specific firewalls have the highest `total` alert counts, indicating they are primary targets.
* **The Attack Vectors:** Which `ASA-4-4000nn` signatures (like ICMP Echo Requests or TCP SYN floods) are trending across the network.

### 3. Technical Implementation
The script dynamically parses the logs to extract the **hostname** and the **Signature ID**. It then builds a frequency distribution table, sorted by the volume of attacks, to provide immediate clarity to stakeholders.
