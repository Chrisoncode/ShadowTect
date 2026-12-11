 # debug_vulns.py
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.database.models import SQLiteScannerDB

db = SQLiteScannerDB()

# Get all scans for user 1
scans = db.get_user_scans(1, limit=10, offset=0)
print(f"\n📊 Found {len(scans)} scans")

for scan in scans:
    print(f"\n{'='*60}")
    print(f"Scan ID: {scan.get('scan_id')}")
    print(f"Target: {scan.get('target_url')}")
    print(f"Status: {scan.get('status')}")
    print(f"Vulnerabilities reported: {scan.get('vulnerabilities_found', 0)}")
    
    # Get vulnerabilities for this scan
    vulns = db.get_vulnerabilities(scan['id'])
    print(f"Actual vulnerabilities in DB: {len(vulns)}")
    
    if vulns:
        for v in vulns:
            print(f"  - {v.get('vulnerability_type')} ({v.get('severity')}): {v.get('url')[:60]}")
    else:
        print("  - No vulnerabilities found in database")

print("\n" + "="*60)
print("If you see vulnerabilities here but not in GUI, the issue is in the widget.")
print("If no vulnerabilities are shown, the scanner didn't find any or didn't save them.")