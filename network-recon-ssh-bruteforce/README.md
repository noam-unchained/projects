# 🔍 Network Recon & SSH Brute-Force Tool

A Python-based penetration testing utility for lab and CTF environments.  
Combines host discovery, port scanning, and SSH credential brute-forcing into a single interactive workflow.

> ⚠️ **For educational and authorized use only.** Only run against systems you own or have explicit permission to test.

---

## 🚀 What It Does

### Step 1 — Host Discovery
Sends an ICMP ping packet using **Scapy** and checks whether the target responds.  
Uses `sr()` (not `sr1()`) to get both answered and unanswered results for accurate detection.

### Step 2 — TCP SYN Port Scan
Sends SYN packets to a list of commonly targeted ports.  
Identifies open ports by checking for a **SYN-ACK (0x12)** response.  
Sends a RST packet after each open port to avoid leaving half-open connections.

**Scanned ports:**
`20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080`

### Step 3 — SSH Brute-Force
If port 22 is open, attempts login using a list of common default credentials via **Paramiko**.  
Handles authentication errors, SSH exceptions, socket timeouts, and network failures gracefully.  
Allows adding custom passwords before the attempt begins.

### Step 4 — Interactive SSH Session
On successful login, opens an interactive shell session.  
Send commands and receive output in real time. Type `finish` to disconnect.

---

## 🛠️ Installation

```bash
git clone https://github.com/YOUR_USERNAME/network-recon-ssh-bruteforce.git
cd network-recon-ssh-bruteforce
pip install -r requirements.txt
```

---

## ▶️ Usage

> Root privileges are required for raw packet crafting.

```bash
sudo python recon.py
```

**Example flow:**
```
Enter target IP address: 192.168.1.105

Checking if target is alive via ICMP ping...
[+] Target is UP — proceeding to port scan.

Scanning common TCP ports...
[+] Open ports found: [22, 80, 443]

[+] Port 22 (SSH) is open — starting credential brute-force...
Add a custom password to try (or type 'nah' to skip): nah

[-] Failed with 'admin' — trying next...
[+] SSH login successful!
    Username : root
    Password : root

Interactive SSH session started. Type 'finish' to disconnect.
ssh> whoami
root
ssh> finish
Closing connection...
```

---

## 🧰 Tech Stack

| Library | Purpose |
|---|---|
| `scapy` | Raw packet crafting — ICMP ping, SYN scan, RST teardown |
| `paramiko` | SSH client — brute-force + interactive shell |
| `socket` | Network error handling |
| `time` | Output buffering delay for SSH responses |

---

## 📚 Key Concepts

**Why `sr()` over `sr1()` for ping?**  
`sr1()` returns the first response it receives, which can be misleading — it returns a value even on timeout, making host detection unreliable. `sr()` gives back both answered and unanswered lists, letting us accurately determine whether the target responded.

**Why send a RST after finding an open port?**  
A SYN scan leaves connections in a "half-open" state (SYN sent, SYN-ACK received, but no ACK sent back). Sending a RST closes this cleanly and avoids flooding the target with stale connections.

**Why `AutoAddPolicy` in Paramiko?**  
In lab/CTF environments, the SSH host key is often unknown. `AutoAddPolicy` automatically trusts it instead of throwing an error. In production environments, this should be replaced with proper host key verification.

---

## ⚠️ Disclaimer

This tool is intended for **educational purposes** in controlled lab environments (e.g., VMware, TryHackMe, HackTheBox).  
Unauthorized use against systems you do not own is illegal.

---

## 📄 License

MIT
