import subprocess
import os
import sys
from urllib.parse import urlparse, parse_qs

def run(context):
    target = context.target_url
    
    # Path to the tool
    tool_path = os.path.join("tools", "ssrf_scanner.py")
    
    if not os.path.exists(tool_path):
        print(f"[!] Error: SSRF tool not found at {tool_path}")
        return

    # 1. Auto-Detect Parameters
    parsed = urlparse(target)
    params = parse_qs(parsed.query)
    
    if not params:
        print("[-] Error: URL must have parameters to test (e.g. ?url=http://...)")
        return

    param_list = ",".join(params.keys())
    print(f"[*] Launching SSRF Scanner against: {target}")
    print(f"[*] Auto-detected parameters: {param_list}")

    # 2. Build Command
    command = [
        sys.executable, 
        tool_path, 
        "--url", target,
        "--params", param_list
    ]

    # 3. Add Cookie (Crucial for DVWA)
    if context.cookie:
        print(f"[*] Using Authentication Cookie.")
        command.extend(["--cookie", context.cookie])

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )
        
        findings_count = 0
        
        for line in process.stdout:
            print(line, end='')
            
            # 4. Reporting Logic
            if "SSRF FOUND" in line:
                findings_count += 1
                context.vulnerabilities.append({
                    "module": "SSRF",
                    "target": target,
                    "details": line.strip()
                })

        process.wait()
        
        if findings_count > 0:
            print(f"\n[+] Scan complete. {findings_count} potential SSRF payloads found.")
        else:
            print("\n[-] Scan complete. No vulnerabilities found.")

    except Exception as e:
        print(f"[!] Error running SSRF module: {e}")
