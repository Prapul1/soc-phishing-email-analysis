# Phishing Email Analysis — SOC Investigation

**Type:** Blue Team / SOC Tier 1 Investigation  
**Analyst:** Prapul  
**Severity:** HIGH  
**Verdict:** Confirmed Phishing  

---

## Scenario

A user at `companyxyz.com` reported a suspicious email claiming to be from PayPal, warning that their account would be permanently suspended in 24 hours unless they verified immediately. The email was escalated to the SOC for investigation.

---

## The Email

```
From:     "PayPal Security" <noreply@paypa1-secure.com>
To:       victim@companyxyz.com
Reply-To: support@paypa1-helpdesk.net
Subject:  [URGENT] Your PayPal account has been limited - Action Required
Date:     Fri, 14 Jun 2024 15:22:08 +0000
X-Originating-IP: 185.220.101.47
```

First thing I noticed — the sender domain is `paypa1-secure.com`, not `paypal.com`. The letter `l` is replaced with the number `1`. This is **typosquatting** — a classic phishing technique where the attacker registers a domain that looks identical at a glance.

Also, the `Reply-To` address points to a completely different domain (`paypa1-helpdesk.net`), meaning any victim who replies goes straight to a separate attacker-controlled inbox.

---

## Step 1 — Email Header Analysis (MXToolbox)

I pasted the raw email headers into [MXToolbox Email Header Analyzer](https://mxtoolbox.com/EmailHeaders.aspx) to check SPF, DKIM, and DMARC authentication.

![MXToolbox Delivery Info](01_mxtoolbox_delivery_info.png)

Every single authentication check failed — DMARC, SPF Alignment, SPF Authentication, DKIM Alignment, DKIM Authentication — all red.

![MXToolbox SPF DKIM Detail](02_mxtoolbox_spf_dkim.png)

- **DMARC:** No DMARC record found for `paypa1-secure.com` — the attacker deliberately picked a domain with zero enforcement, so even with everything failing, nothing blocked it at the gateway
- **SPF:** The sending IP is not authorized by the domain's SPF record
- **DKIM:** No DKIM-Signature header found at all — the email was sent completely unsigned

![MXToolbox Headers Found](03_mxtoolbox_headers_found.png)

The full parsed header table confirmed:
- `Received-SPF: softfail` — IP not authorized
- `Authentication-Results: dkim=fail, spf=softfail, dmarc=fail`
- `Reply-To` domain is different from `From` domain — reply hijack confirmed
- `X-Originating-IP: 185.220.101.47` — this is the IP the email actually came from

---

## Step 2 — IP Reputation Check (185.220.101.47)

The originating IP `185.220.101.47` is the first hard IOC. I ran it through AbuseIPDB and VirusTotal.

### AbuseIPDB

![AbuseIPDB Result](04_abuseipdb_185.220.101.47.png)

| Field | Value |
|-------|-------|
| Reports | 6,580 |
| Abuse Confidence | **99%** |
| Type | **Tor exit node** |
| ISP | Network for Tor-Exit traffic |
| ASN | AS60729 |
| Hostname | tor-exit-47.for-privacy.net |
| Country | Germany |

99% confidence with 6,580 reports — this IP is well known as malicious infrastructure. More importantly, it's a **Tor exit node**, which means the attacker deliberately routed their email traffic through Tor to anonymize their real location. This is not accidental — it shows intent to evade attribution.

### VirusTotal

![VirusTotal IP](05_virustotal_ip_185.220.101.47.png)

**15 out of 91 security vendors flagged this IP as malicious.** Community score: -21.

Vendors flagging it include Abusix, ADMINUSLabs, alphaMountain.ai, BitDefender (Phishing), CyRadar, G-Data (Phishing), GreyNoise, Criminal IP, SOCRadar — a strong cross-vendor consensus.

---

## Step 3 — URL Analysis

The email contained a credential harvesting link:

```
hxxp://paypa1-secure[.]com/verify?token=a1b2c3d4e5f6&redirect=hxxp://185[.]220[.]101[.]47/harvest[.]php
```

The `?redirect=` parameter points directly to the attacker's IP at `/harvest.php` — a credential harvesting script. The token parameter is likely used to track individual victims.

### VirusTotal URL Scan

![VirusTotal URL](06_virustotal_url_scan.png)

1 out of 92 vendors flagged the URL as malicious (Chong Lua Dao). Low detection is expected — the domain was freshly registered so most reputation feeds haven't caught up yet. This is a known blind spot in URL reputation tools against newly created phishing infrastructure.

### URLScan.io

![URLScan Result](07_urlscan_dns_error.png)

URLScan returned a DNS resolution error — the domain `paypa1-secure.com` doesn't resolve to any live server. Consistent with short-lived phishing infrastructure that was either taken down or never fully deployed.

---

## Step 4 — Domain WHOIS

![WHOIS Result](08_whois_paypa1_secure.png)

No WHOIS data found for `paypa1-secure.com`. The domain either doesn't exist in public registries or is privacy-shielded — both common with phishing domains.

---

## Step 5 — Social Engineering Analysis

Beyond the technical indicators, the email itself was engineered to bypass rational thinking:

| Technique | Evidence |
|-----------|----------|
| Urgency | `[URGENT]` in subject line, 24-hour deadline |
| Fear | Threat of permanent account suspension |
| Authority impersonation | Fake PayPal branding, colors, logo |
| Typosquatting | `paypa1-secure.com` vs `paypal.com` |
| Reply-To hijack | Replies go to separate attacker inbox |
| Open redirect | `?redirect=` param bypasses URL reputation tools |

---

## IOCs (Defanged)

| Type | Indicator | Risk |
|------|-----------|------|
| IP | 185[.]220[.]101[.]47 | HIGH — Tor exit node, 99% abuse confidence |
| Domain | paypa1-secure[.]com | HIGH — typosquat of paypal.com |
| Domain | paypa1-helpdesk[.]net | HIGH — Reply-To harvesting domain |
| URL | hxxp://paypa1-secure[.]com/verify?token=a1b2c3d4e5f6 | HIGH |
| Email | noreply[@]paypa1-secure[.]com | HIGH |
| Email | support[@]paypa1-helpdesk[.]net | HIGH |

---

## MITRE ATT&CK Mapping

| Technique | Name | What I Observed |
|-----------|------|-----------------|
| T1566.001 | Spearphishing Link | Malicious link embedded in email body |
| T1036 | Masquerading | Typosquatting paypal.com |
| T1598.003 | Phishing for Information | Credential harvesting page |
| T1589.002 | Gather Victim Identity Info | harvest.php collecting credentials |
| T1090.003 | Multi-hop Proxy (Tor) | SMTP routed through Tor exit node to hide origin |

---

## Containment Actions

- [x] Email quarantined from user mailbox
- [x] `paypa1-secure.com` blocked at email gateway and DNS
- [x] `paypa1-helpdesk.net` blocked at email gateway and DNS  
- [x] `185.220.101.47` blocked at perimeter firewall
- [x] Phishing URL blocked at web proxy
- [x] IOCs shared with threat intel team
- [x] User notified and given phishing awareness guidance

---

## Key Takeaways

1. **No DMARC = open door** — the attacker chose a domain with no DMARC record on purpose. If the target org had enforced `p=reject`, this email would never have reached the inbox.
2. **Tor-routed SMTP is a major red flag** — routing email through a Tor exit node (99% AbuseIPDB, 6,580 reports) is a deliberate evasion technique, not a coincidence.
3. **Low VT detection ≠ safe** — 1/92 on a fresh domain is expected. Age of domain matters more than vendor count for newly registered phishing infrastructure.
4. **User awareness works** — the victim reported it before clicking. That's the last line of defense and it held.

---

## Tools Used

| Tool | Purpose | Link |
|------|---------|-------|
| MXToolbox | Email header analysis | https://mxtoolbox.com/EmailHeaders.aspx |
| AbuseIPDB | IP abuse reputation | https://www.abuseipdb.com |
| VirusTotal | Multi-vendor IP + URL scan | https://www.virustotal.com |
| URLScan.io | URL sandbox | https://urlscan.io |
| who.is | Domain WHOIS | https://who.is |

---

*Prapul | Aspiring SOC Analyst*  
*[LinkedIn](https://linkedin.com/in/prapul123) · [TryHackMe](https://tryhackme.com/p/prapul.2004) · [GitHub](https://github.com/Prapul1)*
