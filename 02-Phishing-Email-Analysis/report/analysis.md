# Executive Summary

A phishing-oriented URL investigation was conducted against `gruporecoverydigital.com` after identifying the domain through PhishTank. Public threat intelligence sources, domain registration information, and manual website inspection were used to assess potential risk.

# Investigation Methodology

1. Reviewed the URL using PhishTank.
2. Analyzed reputation data using VirusTotal.
3. Examined registration records through WHOIS.
4. Performed manual inspection of website content.
5. Documented observed Indicators of Compromise (IOCs).

# Analysis Findings

## PhishTank Analysis

The domain was identified through a PhishTank submission and selected for investigation. The listing indicated the URL was under community review at the time of analysis.

## VirusTotal Analysis

VirusTotal reported:

- Detection Ratio: 0/93
- HTTP Status: 200
- Content Type: text/html
- Server IP: 2.29.193.50

Although no vendor detections were reported, newly created phishing domains may remain undetected during early stages of operation.

## WHOIS Analysis

WHOIS records revealed:

- Registrar: Cloudflare, Inc.
- Registration Date: 2026-11-19
- Registrant information partially redacted

The domain had been registered only a few days before the investigation, making it a newly created domain.

## Website Observation

Manual inspection showed a website offering debt recovery and payment negotiation services. The website requested financial information and provided functionality for payment-related activities.

Observed characteristics included:

- Financial-services theme
- User data collection
- Payment processing workflow
- Active website operation

# Risk Assessment

Risk Level: Medium

Factors contributing to the assessment:

- Newly registered domain
- Presence on a threat intelligence platform
- Financial-services functionality
- Limited reputation history
- Registrant privacy enabled

# Indicators of Compromise

- Domain: gruporecoverydigital.com
- URL: hxxps://gruporecoverydigital[.]com/
- IP Address: 2.29.193.50
- Registrar: Cloudflare, Inc.

# Conclusion

The investigation identified multiple indicators that warrant caution. While no malicious detections were reported by VirusTotal at the time of analysis, the domain's recent registration date, financial-services functionality, and appearance within threat intelligence sources justify additional scrutiny. Users should independently verify legitimacy before providing sensitive information or interacting with the website.