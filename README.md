# Anomalous HTTP User-Agent Detection - Suricata Ruleset

## Overview

This ruleset provides behavioral detection for anomalous HTTP user-agent strings
and C2 communication patterns. Rules are written to be durable across malware
families without reliance on specific IOCs or threat actor infrastructure.

The ruleset was developed in response to the March 31, 2026 Axios npm supply
chain compromise attributed to UNC1069 (North Korea-nexus, also tracked as
Sapphire Sleet by Microsoft). The WAVESHAPER.V2 backdoor deployed during that
attack used an Internet Explorer 8 on Windows XP user-agent string for C2
beaconing - a string that is immediately anomalous in any modern environment.

Rather than writing a point-in-time IOC rule for that specific string, this
ruleset addresses the broader behavioral class: any HTTP user-agent that could
not plausibly originate from legitimate software in a defined environment.

---

## Detection Philosophy

**Base policy detections should be durable. IOCs should be overlays.**

IOC-based detections (specific domains, IPs, file hashes, exact strings) expire
when threat actors rotate infrastructure. They also create false confidence -
a rule that matches one campaign variant may miss the next. Base policy rules
should catch the class of behavior, not the specific instance.

This ruleset separates concerns accordingly:

- **Base policy (this file):** Behavioral and structural anomalies that indicate
  malicious intent regardless of specific actor or campaign
- **TI overlay (separate):** IOC-specific rules derived from threat intelligence
  feeds, applied on top of base policy and managed with appropriate TTLs

This approach mirrors the allowlist philosophy applied in detection engineering:
define the known-good universe, alert on everything outside it. The known-good
set is smaller and more stable than the known-bad set, making it more resilient
once tuned.

---

## Environment Assumptions

The following user agents and behaviors are treated as allowlisted and will
not generate alerts:

**Browsers:**
- Chrome on Windows 10, Windows 11, Linux
- Edge on Windows 10, Windows 11, Linux
- Firefox on Windows 10, Windows 11, Linux
- Vivaldi on Windows 10, Windows 11, Linux

**Infrastructure and System Agents:**
- Windows Update (Microsoft-CryptoAPI, Windows-Update-Agent, BITS, MSAppHost)
- ProtonVPN client
- OPNsense outbound calls (libcurl-based)
- ntopng monitoring agent

**Linux Package Managers:**
- apt (Debian/Ubuntu)
- yum / libdnf / urlgrabber (RHEL/CentOS/Fedora)
- pacman (Arch)
- zypper (SUSE)

Adjust suppression rules in the ruleset to match your specific environment
before deploying.

---

## Rule Summary

| SID     | Tier       | Risk Score | Description                                              |
|---------|------------|------------|----------------------------------------------------------|
| 9000001 | CRITICAL   | 100        | Internet Explorer user agent (extinct)                   |
| 9000002 | CRITICAL   | 100        | Windows XP / 2000 / NT4 kernel string                   |
| 9000003 | CRITICAL   | 95         | PowerShell in outbound HTTP user agent                   |
| 9000004 | HIGH       | 90         | Windows Vista / 7 / 8 / 8.1 kernel string               |
| 9000005 | HIGH       | 85         | Python-requests library user agent                       |
| 9000006 | HIGH       | 80         | Go HTTP client user agent                                |
| 9000007 | HIGH       | 80         | libwww-perl user agent                                   |
| 9000008 | MEDIUM     | 80         | curl user agent (suppress for infrastructure IPs)        |
| 9000009 | MEDIUM     | 70         | wget user agent                                          |
| 9000010 | MEDIUM     | 75         | Bare Mozilla 3.x or 4.x version string                  |
| 9000011 | MEDIUM     | 65         | Empty or missing HTTP user agent                         |
| 9000012 | BEHAVIORAL | --         | High frequency beaconing to single destination           |
| 9000013 | BEHAVIORAL | 75         | Outbound HTTP POST with Base64-encoded body              |
| 9000014 | BEHAVIORAL | 85         | Direct-to-IP HTTP connection bypassing DNS               |

---

## MITRE ATT&CK Mapping

| Tactic              | Technique                                        |
|---------------------|--------------------------------------------------|
| Command and Control | T1071.001 - Application Layer Protocol: Web      |

All rules in this ruleset map to T1071.001. The behavioral rules additionally
provide coverage for:

- T1071 - Application Layer Protocol (general)
- T1048 - Exfiltration Over Alternative Protocol (SID 9000013)
- T1095 - Non-Application Layer Protocol (SID 9000014, direct-to-IP)

---

## Tier Definitions

### CRITICAL (SIDs 9000001-9000003)
User agents that cannot appear in legitimate modern traffic under any
circumstances. A single alert from this tier warrants immediate investigation.
Threshold is set to 1 occurrence in 300 seconds - one hit is enough signal.

### HIGH (SIDs 9000004-9000007)
Obsolete OS identifiers and automation tooling user agents. Suspicious from
endpoint hosts. May require brief context before escalation but should be
reviewed within the same shift.

### MEDIUM (SIDs 9000008-9000011)
Context-dependent agents that have legitimate uses in some environments but
are anomalous from endpoint workstations. Review suppression rules carefully
before enabling. Threshold is more permissive to account for occasional
legitimate occurrences.

### BEHAVIORAL (SIDs 9000012-9000014)
Pattern-based detections that fire on C2 communication behavior independent
of user agent content or known IOCs. These are the most durable rules in the
set - they catch new variants and rotated infrastructure that evade all
signature-based detection. Tune thresholds carefully against your environment
baseline before enabling.

---

## WAVESHAPER.V2 Coverage Analysis

The March 2026 Axios npm compromise deployed WAVESHAPER.V2, a cross-platform
RAT attributed to UNC1069. As implemented, the malware would have triggered
the following rules from this set with zero IOC-specific content:

| SID     | Trigger Reason                                              |
|---------|-------------------------------------------------------------|
| 9000001 | IE 8 user agent string in C2 beacon                        |
| 9000002 | Windows NT 5.1 (XP) kernel string in C2 beacon             |
| 9000012 | 60-second no-jitter beacon cadence to single destination   |
| 9000013 | Base64-encoded JSON POST body to C2 server                 |
| 9000014 | Direct-to-IP HTTP connections observed in some samples     |

Five independent behavioral detections fire on this malware family with no
reference to WAVESHAPER, UNC1069, Sapphire Sleet, or any campaign-specific
infrastructure. A future variant rotating the user agent string and C2
infrastructure would still trigger SIDs 9000012, 9000013, and 9000014.

---

## Deployment Notes

### SID Range
SIDs 9000001-9000014 are in the local rules range. Verify these do not
conflict with existing custom rules in your local.rules file before deploying.

### Recommended Deployment Order
1. Deploy all rules in alert-only mode
2. Run for 48-72 hours and review alert volume by SID
3. Tune thresholds on SIDs 9000012 and 9000013 to match your baseline
4. Uncomment and configure suppression rules for infrastructure IPs
5. Promote CRITICAL tier rules to drop/reject if policy permits
6. Enable remaining tiers progressively

### Suppression Configuration
The following suppression rules are included in the ruleset (commented out).
Uncomment and populate with your actual IP addresses before deploying:

```
# OPNsense curl suppression
suppress gen_id 1, sig_id 9000008, track by_src, ip <opnsense_ip>

# ntopng curl suppression
suppress gen_id 1, sig_id 9000008, track by_src, ip <ntopng_ip>

# Windows Update beaconing suppression
suppress gen_id 1, sig_id 9000012, track by_dst, ip <windows_update_cidr>

# Known legitimate API Base64 POST suppression
suppress gen_id 1, sig_id 9000013, track by_dst, ip <known_good_api_ip>

# Known legitimate direct-to-IP destination suppression
suppress gen_id 1, sig_id 9000014, track by_dst, ip <known_good_ip>
```

### Integration with NextDNS and OPNsense
This ruleset is designed to complement DNS-layer blocking. SID 9000014
specifically addresses the gap where DNS blocking is ineffective - direct-to-IP
C2 connections that bypass DNS resolution entirely. Deploy both controls for
defense in depth.

---

## Companion Splunk Detection

A companion Splunk SPL query providing equivalent user-agent detection with
risk scoring is available in the SPL directory of this repository. The Splunk
query adds tiered risk scoring, browser/OS classification output, and MITRE
tagging suitable for use with Splunk ES Risk-Based Alerting.

---

## Related Threat Intelligence

- Google GTIG: UNC1069 Axios npm Supply Chain Attack (2026-04-01)
- Microsoft Security Blog: Sapphire Sleet Axios npm Compromise (2026-04-01)
- Elastic Security Labs: Inside the Axios Supply Chain Compromise (2026-04-01)
- Huntress: Supply Chain Compromise of axios npm Package (2026-03-31)
- Tenable RSO: Axios npm Supply Chain Attack FAQ (2026-04-03)

---

## Changelog

| Version | Date       | Change                                              |
|---------|------------|-----------------------------------------------------|
| 1.0     | 2026-04-06 | Initial release                                     |
| 1.1     | 2026-04-06 | Removed IOC-specific WAVESHAPER.V2 rule             |
|         |            | Added empty UA detection (SID 9000011)              |
|         |            | Added Base64 POST body detection (SID 9000013)      |
|         |            | Added direct-to-IP detection (SID 9000014)          |
|         |            | Renumbered SIDs after IOC rule removal              |

---

## Author

Dale Elfes
linkedin.com/in/delfes
github.com/packet-mangler
