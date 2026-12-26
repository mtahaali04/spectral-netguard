# Benchmark PCAP Drop Directory

Place real-world packet captures and ground-truth label files in this directory to run `benchmarks/eval_pcap.py`.

> **Safety & Git Hygiene:** Everything inside `benchmarks/pcaps/` except this `README.md` is gitignored (`*.pcap`, `*.pcapng`, `*.cap`, `*.zip`, `*.bin`, `.binetflow`, etc.). **Never** commit raw captures, password-protected malware archives, or executable binaries to Git.

## Supported Label Formats

### 1. JSON Manifest (`--label-format json`)
Useful for Malware-Traffic-Analysis (MTA) exercises or custom lab captures:

```json
{
  "name": "mta-2026-02-28",
  "source_url": "https://www.malware-traffic-analysis.net/...",
  "notes": "Infected workstation performing HTTPS C2 beaconing.",
  "infected_hosts": ["10.2.28.101"],
  "c2_ips": ["198.51.100.42", "203.0.113.77"],
  "c2_endpoints": [
    {"dst_ip": "198.51.100.42", "dst_port": 443, "protocol": "TCP"}
  ],
  "malicious_flows": [
    "10.2.28.101->198.51.100.42:443/TCP"
  ],
  "attackers": ["192.0.2.55"],
  "benign_ignore_ips": ["10.2.28.1"]
}
```

- Flows matching `malicious_flows`, `attackers` (as source IP), `c2_endpoints`, or bidirectional `infected_hosts` ↔ `c2_ips` pairs are labeled `malicious`.
- Flows involving `benign_ignore_ips` (without matching a malicious rule) are labeled `background` and excluded from primary `Normal` metrics (while also reported separately).
- All remaining flows are labeled `normal`.

### 2. Stratosphere CTU-13 `.binetflow` CSV (`--label-format binetflow`)
Standard Argus flow-label export with header:

```text
StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label
```

- Labels containing `Botnet` or `C&C` (case-insensitive) map to `malicious`.
- Labels containing `Normal` map to `normal`.
- Labels containing `Background` map to `background` (reported separately in primary metrics, and also included in a secondary `normal_plus_background` breakdown).
- When multiple `.binetflow` rows map to the same 5-tuple (`src_ip->dst_ip:dst_port/proto`), precedence is `malicious > normal > background`.

## Example Commands

```bash
# Malware-Traffic-Analysis capture + JSON manifest
python benchmarks/eval_pcap.py \
  --pcap benchmarks/pcaps/exercise.pcap \
  --labels benchmarks/pcaps/exercise.json \
  --out benchmarks/results/

# Stratosphere CTU-13 capture + .binetflow CSV
python benchmarks/eval_pcap.py \
  --pcap benchmarks/pcaps/botnet-capture.pcap \
  --labels benchmarks/pcaps/capture.binetflow \
  --label-format binetflow \
  --window-sec 60 --step-sec 30 \
  --method welch --filter none \
  --out benchmarks/results/

# Synthetic sanity check (no real PCAP required)
python benchmarks/eval_pcap.py --self-test
```
