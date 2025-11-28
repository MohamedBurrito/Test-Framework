import argparse
import requests
import sys
import time
from difflib import SequenceMatcher
import urllib3

# Disable SSL warnings for localhost/DVWA
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def similarity(a, b):
    return SequenceMatcher(None, a, b).ratio()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--url', required=True, help="Target URL with parameter")
    parser.add_argument('--cookie', help="Session cookie")
    args = parser.parse_args()

    # Parse URL to find the parameter to fuzz
    if "=" not in args.url:
        print("[-] Error: URL must have a parameter (e.g. ?id=1)")
        sys.exit(1)

    base_url, param_string = args.url.split("?", 1)
    
    # Simple parser to find the first parameter
    try:
        # Example: id=1&Submit=Submit -> gets "id=1" -> param="id", val="1"
        first_pair = param_string.split("&")[0]
        param_name, original_value = first_pair.split("=")
    except ValueError:
        print("[-] Error: Could not parse parameter. Use format ?id=1")
        sys.exit(1)

    print(f"[*] Target: {base_url}")
    print(f"[*] Fuzzing Parameter: '{param_name}' (Original: {original_value})")

    session = requests.Session()
    headers = {'User-Agent': 'Depi-IDOR-Scanner'}
    if args.cookie:
        headers['Cookie'] = args.cookie

    # 1. Get Baseline (Original Page)
    try:
        base_resp = session.get(args.url, headers=headers, verify=False)
        base_len = len(base_resp.text)
        print(f"[*] Baseline Response: Code {base_resp.status_code}, Length {base_len}")
    except Exception as e:
        print(f"[-] Connection failed: {e}")
        sys.exit(1)

    # 2. Generate Candidates (If number, range +/- 5)
    candidates = []
    if original_value.isdigit():
        val = int(original_value)
        # Generate IDs like 1, 2, 3, 4, 5...
        for i in range(max(1, val - 5), val + 6):
            if i != val: candidates.append(str(i))
    else:
        # Fallback for text IDs
        candidates = ["admin", "test", "guest", "100", "101"]

    print(f"[*] Testing candidates: {candidates}")
    print("-" * 40)

    # 3. Attack Loop
    found_vuln = False
    for cand in candidates:
        # Reconstruct URL: Replace id=1 with id=cand
        # Simple string replace for the first occurrence to avoid breaking other params
        attack_url = args.url.replace(f"{param_name}={original_value}", f"{param_name}={cand}")
        
        try:
            resp = session.get(attack_url, headers=headers, verify=False)
            
            # COMPARE: Is this page valid?
            # If status is 200 AND length/content is different from baseline, likely an IDOR
            sim_score = similarity(base_resp.text, resp.text)
            
            # Logic: If different content (Sim < 0.95) but successful request
            if resp.status_code == 200 and sim_score < 0.98:
                print(f"[+] IDOR FOUND: ID={cand} | Sim: {sim_score:.2f} | Link: {attack_url}")
                found_vuln = True
            elif resp.status_code == 200:
                print(f"[-] ID={cand}: Valid page, but looks identical to original (Sim: {sim_score:.2f})")
            else:
                print(f"[-] ID={cand}: Failed (Status {resp.status_code})")
                
        except Exception as e:
            print(f"[-] Error testing {cand}: {e}")

    if not found_vuln:
        print("\n[-] Scan finished. No obvious IDORs found.")
    else:
        print("\n[+] Scan finished. Vulnerabilities detected.")

if __name__ == "__main__":
    main()
