import sqlite3
import dns.resolver
import dns.query
import dns.zone
import requests
import argparse
import pandas as pd
import os
from concurrent.futures import ThreadPoolExecutor, as_completed

# --- DATABASE LOGIC ---
def setup_db():
    """Initializes the database with the new 'axfr_possible' column."""
    conn = sqlite3.connect('network_map.db', check_same_thread=False)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT,
            subdomain TEXT,
            ip_address TEXT,
            method TEXT,
            axfr_possible INTEGER DEFAULT 0,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    return conn

# --- METHOD 1: STANDALONE AXFR ---
def attempt_axfr(domain, conn):
    """
    Attempts AXFR and records '1' in axfr_possible if the transfer succeeds.
    """
    cursor = conn.cursor()
    found_subs = set()
    is_vulnerable = 0
    
    try:
        ns_answers = dns.resolver.resolve(domain, 'NS')
        ns_servers = [str(ns.target) for ns in ns_answers]
    except Exception:
        return found_subs

    for ns in ns_servers:
        try:
            # Attempting the transfer
            zone_data = dns.query.xfr(ns, domain, timeout=5)
            zone = dns.zone.from_xfr(zone_data)
            
            # If we reach here, the transfer was successful
            is_vulnerable = 1
            print(f"[!] VULNERABILITY CONFIRMED: AXFR successful on {ns}")
            
            for name, node in zone.nodes.items():
                for dataset in node.datasets:
                    if dataset.rdtype == dns.rdatatype.A:
                        sub = f"{name}.{domain}".rstrip('.')
                        for rdata in dataset:
                            ip = str(rdata)
                            cursor.execute(
                                '''INSERT INTO inventory 
                                (domain, subdomain, ip_address, method, axfr_possible) 
                                VALUES (?, ?, ?, ?, ?)''',
                                (domain, sub, ip, "AXFR", 1)
                            )
            conn.commit()
        except Exception:
            continue
            
    return found_subs

# --- METHOD 2: CRT.SH RESOLUTION ---
def resolve_sub(sub, domain):
    try:
        answers = dns.resolver.resolve(sub, 'A')
        # Passive discovery usually implies AXFR was NOT possible for these specific records
        return [(domain, sub, str(rdata), "crt.sh", 0) for rdata in answers]
    except Exception:
        return []

def query_crt_sh(domain, conn, existing_subs, threads):
    cursor = conn.cursor()
    print(f"[*] Querying crt.sh for additional subdomains...")
    discovered = set()
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        response = requests.get(url, timeout=25)
        if response.status_code == 200:
            for entry in response.json():
                name = entry['name_value'].lower().replace('*.', '')
                for s in name.split("\n"):
                    s = s.strip()
                    if s.endswith(domain) and s not in existing_subs:
                        discovered.add(s)
    except Exception:
        pass

    if not discovered:
        return 0

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(resolve_sub, s, domain) for s in discovered]
        for future in as_completed(futures):
            for entry in future.result():
                cursor.execute(
                    '''INSERT INTO inventory 
                    (domain, subdomain, ip_address, method, axfr_possible) 
                    VALUES (?,?,?,?,?)''', 
                    entry
                )
    conn.commit()

# --- FINAL HTML REPORT ---
def export_report(conn, filename):
    df = pd.read_sql_query("SELECT * FROM inventory", conn)
    if df.empty:
        print("[!] No records found.")
        return
    
    rows = []
    for r in df.itertuples():
        # Logic for the new Vulnerability column in HTML
        vuln_badge = '<span class="badge bg-danger">VULNERABLE</span>' if r.axfr_possible == 1 else '<span class="badge bg-success">SECURE</span>'
        
        rows.append(f"""
            <tr>
                <td>{r.id}</td>
                <td>{r.domain}</td>
                <td>{r.subdomain}</td>
                <td>{r.ip_address}</td>
                <td>{r.method}</td>
                <td>{vuln_badge}</td>
                <td>{r.timestamp}</td>
            </tr>
        """)
    
    table_content = "".join(rows)
    
    html = f"""
    <html>
    <head>
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.2.3/dist/css/bootstrap.min.css">
        <link rel="stylesheet" href="https://cdn.datatables.net/1.13.4/css/dataTables.bootstrap5.min.css">
    </head>
    <body class="p-4 bg-light">
        <div class="card shadow p-4">
            <h2 class="text-primary mb-4">dnsenum Recon Report</h2>
            <table id="t" class="table table-hover">
                <thead class="table-dark">
                    <tr><th>ID</th><th>Domain</th><th>Subdomain</th><th>IP</th><th>Method</th><th>AXFR Status</th><th>Time</th></tr>
                </thead>
                <tbody>{table_content}</tbody>
            </table>
        </div>
        <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
        <script src="https://cdn.datatables.net/1.13.4/js/jquery.dataTables.min.js"></script>
        <script src="https://cdn.datatables.net/1.13.4/js/dataTables.bootstrap5.min.js"></script>
        <script>$(document).ready(function(){{ $('#t').DataTable(); }});</script>
    </body>
    </html>"""
    
    with open(filename, "w") as f:
        f.write(html)
    print(f"[+] Report exported to {filename}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-d", "--domains", nargs='+', required=True)
    parser.add_argument("-t", "--threads", type=int, default=30)
    parser.add_argument("-o", "--output", default="dnsenum_report.html")
    args = parser.parse_args()

    db_conn = setup_db()
    for domain in args.domains:
        print(f"\n--- Processing {domain} ---")
        found = attempt_axfr(domain, db_conn)
        query_crt_sh(domain, db_conn, found, args.threads)
    
    export_report(db_conn, args.output)
    db_conn.close()

if __name__ == "__main__":
    main()