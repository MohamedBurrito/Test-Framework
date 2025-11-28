import subprocess
import os
import sys

def run(context):
    target = context.target_url
    
    # Path to the tool we just created
    tool_path = os.path.join("tools", "idor_scanner.py")
    
    if not os.path.exists(tool_path):
        print(f"[!] Error: IDOR tool not found at {tool_path}")
        return

    print(f"[*] Launching IDOR Scanner against: {target}")

    # Build the command
    command = [
        sys.executable, 
        tool_path, 
        "--url", target
    ]

    # Add Cookie if the framework has one (Important for DVWA)
    if context.cookie:
        print(f"[*] Using Authentication Cookie.")
        command.extend(["--cookie", context.cookie])

    try:
        # Run the tool and capture output
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )
        
        for line in process.stdout:
            print(line, end='')
            
            # Save findings to report
            if "IDOR FOUND" in line:
                context.vulnerabilities.append({
                    "module": "IDOR",
                    "target": target,
                    "details": line.strip()
                })

        process.wait()

    except Exception as e:
        print(f"[!] Error running IDOR module: {e}")
