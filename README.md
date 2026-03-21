# dnsenum-ng

A hybrid DNS enumeration and infrastructure mapping tool. It combines active reconnaissance (AXFR) with passive data mining (Certificate Transparency logs) to build a comprehensive map of a target's attack surface.

## Key Features
- **AXFR Zone Transfers:** Identifies misconfigured name servers that leak full DNS zone records.
- **Passive Enumeration:** Scrapes Certificate Transparency (CT) logs via `crt.sh` to find subdomains that won't show up in standard brute-forcing.
- **Multi-Threaded Performance:** Rapidly resolves found subdomains to confirm active IP addresses.
- **SQLite Backend:** Automatically saves all findings into a local database for long-term tracking.
- **Dynamic HTML Reporting:** Generates a modern, searchable report using Bootstrap and DataTables.

## Install dependencies
pip3 install dnspython requests pandas

## Usage
python3 dnsenum.py -d example.com google.com -t 50 -o my_report.html

## Legal Disclaimer
This tool is for educational and authorized security testing purposes only. Running AXFR attacks or scraping logs against targets without explicit permission may be illegal.

## Author
[Yuriy Stanchev](iuri.stanchev@gmail.com)
