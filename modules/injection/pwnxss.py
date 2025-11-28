import subprocess
import os
import sys

def run(context):
    target = context.target_url
    tool_path = os.path.join("tools", "PwnXSS", "pwnxss.py")
    
    if not os.path.exists(tool_path):
        print(f"[!] Error: PwnXSS not found at {tool_path}")
        return

    print(f"[*] Launching PwnXSS against: {target}")

    command = [sys.executable, tool_path, "-u", target]

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )

        is_vulnerable = False
        
        for line in process.stdout:
            print(line, end='') # Stream to console
            # PwnXSS prints "[CRITICAL]" when it finds XSS
            if "[CRITICAL]" in line and "Detected XSS" in line:
                is_vulnerable = True
                # Clean up the line for the report
                clean_line = line.strip()
                context.vulnerabilities.append({
                    "module": "Cross-Site Scripting",
                    "target": target,
                    "details": clean_line
                })

        process.wait()

    except Exception as e:
        print(f"[!] PwnXSS failed: {e}")
