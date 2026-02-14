
---

## Task Assignment
```yaml
To: Security Engineering Intern
From: Senior Security Engineer
Subject: Cisco ASA IPS Log Analysis - Attack Pattern Investigation
```

We need a script to analyze Cisco ASA (Adaptive Security Appliance) firewall logs to understand attack patterns across our infrastructure and identify which firewalls are being targeted most heavily.

**What is IPS?**

IPS (Intrusion Prevention System) is a network security technology that monitors network traffic for malicious activity and can take action to block or prevent threats in real-time. 

Our Cisco ASA firewalls have built-in IPS capabilities that detect various attack signatures—from port scans and DoS attempts to more sophisticated exploit attempts. When the IPS detects suspicious activity matching a known attack pattern, it generates a log message with a specific signature ID in the format `%ASA-4-4000nn`.

Please provide a script (`asa_ips_analyzer.py`) that takes in a Cisco ASA log file and generates a tab-delimited table showing attack patterns across our firewalls:
```
hostname	total	ASA-4-400001	ASA-4-400002	ASA-4-400003	ASA-4-400011	...
FW18	100	7	4	10	14	...
FW13	93	4	15	13	6	...
FW11	92	3	13	11	6	...
```

The output table should include:
- Each unique hostname/firewall as a row
- A "total" column showing total IPS alerts per firewall
- One column for each unique attack signature type found in the logs (sorted alphabetically)
- Sorted by total (descending), then by hostname (ascending)

**Important:** Your code must dynamically discover both the hostnames and attack signature types from the log data. Don't hard-code any values—the number of firewalls and which specific `ASA-4-4000nn` signatures appear will vary by dataset. Only output what exists in the input data.

---
## Technical Reference & Specifications

### Cisco ASA IPS log format

**Note:** The log file provided is synthetic data for educational purposes and may not be fully compliant with all Cisco ASA specifications. However, the IPS message format (4000nn series) follows the official Cisco documentation.

According to Cisco documentation, IPS messages (4000nn series) follow this format:
```
%ASA-4-4000nn: IPS:number string from IP_address to IP_address on interface interface_name
```

**Official Cisco documentation:** [Cisco ASA Syslog Messages](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog/about.html)

For reference, here's what a full ASA log line with an IPS alert looks like in the provided dataset:
```
May 17 2020 10:23:45 FW18 : %ASA-4-400001: IPS:2004 ICMP Echo Request from 192.168.1.50 to 10.0.0.100 on interface outside
```

The format structure is:
- Timestamp (Month Day Year Time)
- Hostname/Firewall identifier
- Colon separator
- Message ID (`%ASA-4-4000nn`)
- "IPS:signature_number description from source_IP to dest_IP on interface interface_name"

**Parsed values from the example above:**

| Field | Value from Example |
|-------|-------------------|
| Timestamp | May 17 2020 10:23:45 |
| Hostname | **FW18** |
| Colon | : |
| Message ID | **%ASA-4-400001** |
| Signature number | 2004 |
| Description | ICMP Echo Request |
| Source IP | 192.168.1.50 |
| Destination IP | 10.0.0.100 |
| Interface | outside |

**What you need to extract:**
- The hostname (e.g., `FW18`)
- The message ID/attack signature type (e.g., `ASA-4-400001`)

**Note:** The message IDs in the 4000nn series range from `ASA-4-400000` through `ASA-4-400051`, but not all message IDs will appear in every log file. Your code should only create columns for message IDs that actually exist in the data.

---
### Running the Program

The program must be run from the command line with two arguments:
```bash
python asa_ips_analyzer.py <log_file> <output_file>
```

- `<log_file>` - the input Cisco ASA log file (e.g., asa_logs.txt)
- `<output_file>` - the output file where results will be written (e.g., output.txt)

**Example command:**
```bash
python asa_ips_analyzer.py asa_logs.txt output.txt
```

**Note:** If `python` doesn't work, try `python3` instead.

**Getting Command-Line Arguments in Python:**

Your program needs to access both file names provided by the user. Use the `sys` module to get these:
```python
import sys

log_file = sys.argv[1]      # First argument - input file
output_file = sys.argv[2]   # Second argument - output file
```

- `sys.argv[0]` is always the program name itself
- `sys.argv[1]` is the first argument (the log file)
- `sys.argv[2]` is the second argument (the output file)

---
### Output format

The output must be tab-delimited (columns separated by a single tab character `\t`, each line ending with `\n`) and written to the specified output file.

**Example output (shown as table for clarity):**

| hostname | total | ASA-4-400001 | ASA-4-400002 | ASA-4-400003 | ... |
|----------|-------|--------------|--------------|--------------|-----|
| FW18     | 100   | 7            | 4            | 10           | ... |
| FW13     | 93    | 4            | 15           | 13           | ... |

**Actual tab-delimited format (this is what your program should output):**
```
hostname	total	ASA-4-400001	ASA-4-400002	ASA-4-400003	...
FW18	100	7	4	10	...
FW13	93	4	15	13	...
```

**Column ordering:**
1. `hostname` - the firewall identifier
2. `total` - sum of all IPS events for that firewall
3. Message IDs in alphabetical order (e.g., `ASA-4-400001`, `ASA-4-400002`, `ASA-4-400003`, `ASA-4-400011`, etc.)

**Row sorting:**
- Primary: By total count (descending - highest first)
- Secondary: By hostname (ascending - alphabetical)

---
### Python Usage and Restrictions

**You may use:**
- Dictionaries (basic operations: `dict[key]`, `dict[key] = value`, `for key in dict:`)
- List sort methods (`.sort()`)
- String methods (`.split()`, `.strip()`, `.startswith()`, etc.)
- Functions as arguments (`sorted(key=...)`)
- Lambda expressions

**Do not use:**
- Regular expressions (`re` module)
- Exception handling (`try`/`except`/`finally`)
- Functions as arguments for: `map()`, `filter()`, `reduce()`
- Built-in helpers: `any()`, `all()`, `enumerate()`, `zip()`
- Dictionary iteration methods: `.items()`, `.keys()`, `.values()`
- Comprehensions (list/dict/set)
- External libraries: `pandas`, `numpy`, `csv` module