import subprocess
import os
import sys

def run(context):
    target = context.target_url
    
    # 1. MAINTENANCE: Define the correct path based on your folder structure
    tool_path = os.path.join("tools", "LFImap", "lfimap", "lfimap.py")
    
    if not os.path.exists(tool_path):
        print(f"[!] Error: LFImap script not found at {tool_path}")
        return

    # 2. EFFICIENCY: Check if URL has a parameter
    if "=" not in target:
        print("[-] Error: LFImap requires a parameter to test (e.g., ?file= or ?page=).")
        print("[-] Tip: Use WebRecon (Option 8) first to find URLs with parameters.")
        return

    print(f"[*] Launching LFImap against: {target}")
    print("[*] Mode: Full Audit (Wrappers, Filters, RCE, Path Traversal)")

    # 3. MAINTENANCE: Create a clean environment that ignores Python SyntaxWarnings
    env = os.environ.copy()
    env["PYTHONWARNINGS"] = "ignore"

    # 4. EFFICIENCY: The Command Arguments
    # -U : The Target URL
    # -a : All attack methods (The most important flag for results)
    # --no-stop : Don't stop on the first error, keep digging
    command = [
        sys.executable, 
        tool_path, 
        "-U", target,
        "-a", 
        "--no-stop"
    ]

    try:
        # Run the tool with the clean environment
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env 
        )
        
        is_vulnerable = False
        
        for line in process.stdout:
            # Stream output to console so you don't wait in silence
            print(line, end='') 
            
            # 5. REPORTING: Parse the useful bits
            if "[+]" in line:
                clean_line = line.strip()
                
                # Categorize findings
                if "RCE" in line:
                    context.vulnerabilities.append({
                        "module": "LFImap (Critical)",
                        "target": target,
                        "details": f"RCE Detected: {clean_line}"
                    })
                    is_vulnerable = True
                elif "Vulnerability" in line or "LFI" in line or "disclosure" in line:
                    context.vulnerabilities.append({
                        "module": "LFImap (LFI)",
                        "target": target,
                        "details": clean_line
                    })
                    is_vulnerable = True

        process.wait()
        
        if not is_vulnerable:
            print("\n[-] Scan finished. No high-confidence vulnerabilities found.")
        else:
            print("\n[+] Scan finished. Vulnerabilities have been logged to the report.")

    except Exception as e:
        print(f"[!] Error running LFImap: {e}")
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
