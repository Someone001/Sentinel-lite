# SentinelLite Safe Detector Verification Guide

Run these tests **only on your own home/lab network** against machines or VMs you own.

---

## 1. Port Scan (`PORT_SCAN` - HIGH)

Trigger from a second device on your LAN (for example, a Kali VM or Linux laptop) against your Windows laptop's IP (`<LAPTOP_IP>`):

```bash
# TCP SYN scan across 30 ports (exceeds the 15-port / 10s threshold)
sudo nmap -sS -p 1-30 --max-retries 0 -T4 <LAPTOP_IP>
```

Expected result:
- `PORT_SCAN` (`HIGH`) alert appears in the right panel within 1-2 seconds.
- Source node turns red on the LIVE NETWORK MAP with a pulsing ring.

---

## 2. Cleartext Credentials (`CLEARTEXT_CREDENTIALS` - HIGH)

On your Windows laptop (or another VM on the LAN), start a minimal temporary HTTP listener on port `80` that accepts POST requests (run as Administrator):

```powershell
python -c "from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        _ = self.rfile.read(n)
        self.send_response(200); self.end_headers(); self.wfile.write(b'OK')
HTTPServer(('0.0.0.0', 80), H).serve_forever()"
```

Then from another device on the LAN (not `127.0.0.1`, so packets traverse the real Wi-Fi/Ethernet adapter), send a dummy test POST:

```bash
curl -X POST http://<LAPTOP_IP>:80/login -d "username=testuser&password=not-a-real-password"
```

Expected result:
- `CLEARTEXT_CREDENTIALS` (`HIGH`) alert fires showing only the field name (`password`) and host (`<LAPTOP_IP>:80`).
- Verify in `alerts.db` or `/api/alerts` that `"not-a-real-password"` is **never stored**.

---

## 3. Malicious DNS Lookup (`MALICIOUS_DNS` - HIGH)

Pick any domain listed in `blocklist.txt` (do **not** visit it in a browser—only perform a raw DNS lookup):

```powershell
# View the first domain in blocklist.txt
Get-Content .\blocklist.txt | Where-Object { $_ -and -not $_.StartsWith('#') } | Select-Object -First 1
```

Run `nslookup` for that domain (replace `<BLOCKLISTED_DOMAIN>` with the domain printed above):

```powershell
nslookup <BLOCKLISTED_DOMAIN>
```

Expected result:
- DNS query packet appears in cyan-green in the Live Packet Stream.
- `MALICIOUS_DNS` (`HIGH`) alert fires with plain-English explanation and recommended action.

---

## 4. ARP Spoofing Simulation (`ARP_SPOOF` - CRITICAL / HIGH)

Run this **only inside an isolated lab network / Kali VM** so you do not disrupt real household devices.

First, verify your gateway IP (`<GATEWAY_IP>`, visible in SentinelLite's top/inspector state or `ipconfig`) has already sent at least one normal ARP packet so `ARPSpoofDetector` knows its real MAC.

From your Kali VM on the same L2 subnet, send a single spoofed ARP reply claiming `<GATEWAY_IP>` belongs to a bogus MAC (`02:11:22:33:44:55`) targeting `<LAPTOP_IP>`:

```bash
sudo python3 -c "from scapy.all import Ether, ARP, sendp; sendp(Ether(dst='ff:ff:ff:ff:ff:ff', src='02:11:22:33:44:55')/ARP(op=2, psrc='<GATEWAY_IP>', hwsrc='02:11:22:33:44:55', pdst='<LAPTOP_IP>'))"
```

Expected result:
- `ARP_SPOOF` (`CRITICAL`) alert fires with:
  - What happened: *"Another device is pretending to be your router."*
  - Why it matters: *"Someone on this network may be intercepting your traffic."*
  - What to do now: *"Disconnect from this Wi-Fi and do not log in to anything."*

---

## 5. Outbound Traffic Spike (`TRAFFIC_SPIKE` - MEDIUM)

First allow 3 quiet 30-second windows (~90 seconds) where a device sends at least ~50 KB per window (for example, steady browsing or a small periodic transfer). Then send a sudden >5x outbound burst to a temporary receiver on another LAN machine:

On the LAN receiver:
```bash
nc -l -p 9999 > /dev/null
```

On the sender:
```bash
dd if=/dev/zero bs=65536 count=20 | nc <RECEIVER_IP> 9999
```

Expected result:
- `TRAFFIC_SPIKE` (`MEDIUM`) alert fires showing the upload volume and multiplier over the device's rolling 30-second average.

---

## 6. Threat Intel IP (`THREAT_INTEL_IP` - CRITICAL)

Pick an IP from `feodo_ips.txt` and attempt a single TCP handshake (do **not** transfer payloads):

```powershell
$ip = Get-Content .\feodo_ips.txt | Where-Object { $_ -and -not $_.StartsWith('#') } | Select-Object -First 1
Test-NetConnection -ComputerName $ip -Port 443
```

---

## 7. Beaconing (`BEACONING` - MEDIUM)

Send 8 evenly spaced connections (every 6 seconds) to a non-allowlisted test server you own:

```powershell
1..8 | ForEach-Object { curl.exe -s -o NUL https://example.com; Start-Sleep -Seconds 6 }
```

---

## 8. DNS Tunneling / DGA (`DNS_TUNNELING` - MEDIUM)

Perform a lookup for a synthetic high-entropy or >40-character subdomain:

```powershell
nslookup a9f3k8m2q7z1x5p4w0n6.com
nslookup aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com
```

---

## 9. Offline Synthetic Suite (`test_detectors.py`)

To demo or verify all 8 detectors without generating live attacks on your network:

```powershell
.\venv\Scripts\python.exe test_detectors.py
```
