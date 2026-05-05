# 🌐 DNS Lookup & Troubleshooting Tool

A comprehensive **DNS diagnostics tool** for network engineers. Queries all DNS record types, checks propagation across 6 major resolvers, measures latency, detects email security misconfigurations (SPF/DKIM/DMARC), and exports JSON reports.

---

## 🚀 Features

- ✅ **Full DNS Audit** — A, AAAA, MX, NS, TXT, CNAME, SOA records
- ✅ **Propagation Check** — Verifies consistency across Google, Cloudflare, OpenDNS, Quad9
- ✅ **Latency Benchmarking** — Compares response time from 6 resolvers
- ✅ **Email Security Audit** — Detects missing SPF, DKIM, DMARC records
- ✅ **Reverse DNS Lookup** — PTR record resolution for any IP
- ✅ **JSON Report Export**

---

## 📋 Requirements

```bash
pip install dnspython
```

---

## ⚙️ Usage

```bash
git clone https://github.com/suhaill-codes/dns-tool.git
cd dns-tool
pip install dnspython

python dns_tool.py example.com
python dns_tool.py example.com --propagation
python dns_tool.py example.com --latency
python dns_tool.py example.com --reverse 93.184.216.34
python dns_tool.py example.com --record MX
python dns_tool.py example.com --propagation --latency --save
```

---

## 🛠️ Tech Stack

`Python` `dnspython` `socket` `JSON` `argparse`

---

## 👤 Author

**Suhail Ahmed** — IT Graduate | Network & Sysadmin Enthusiast
🔗 [GitHub](https://github.com/suhaill-codes)

---

⭐ *Star this repo if it helped you!*
