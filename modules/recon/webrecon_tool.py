# File: modules/recon/webrecon_tool.py

import subprocess
import os
import sys
import datetime

def run(context):
    target = context.target_url
    
    # Path to WebRecon
    tool_path = os.path.join("tools", "webrecon_dir", "webrecon.py")
    
    # Create an output directory for reports
    output_dir = os.path.join("reports", "recon")
    os.makedirs(output_dir, exist_ok=True)
    
    # Generate a filename based on timestamp
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = os.path.join(output_dir, f"webrecon_{timestamp}.json")
    
    if not os.path.exists(tool_path):
        print(f"[!] Error: WebRecon not found at {tool_path}")
        return

    print(f"[*] Launching WebRecon Pro against: {target}")
    print(f"[*] Output will be saved to: {output_file}")

    # Construct the command
    # We disable whois/dns/wayback by default for speed in this example, 
    # but you can remove the --no-flags to enable them.
    command = [
        sys.executable,
        tool_path,
        target,
        "--output", output_file,
        "--max-pages", "50",
        "--max-depth", "2"
    ]

    try:
        subprocess.run(command, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[!] WebRecon failed with error code: {e.returncode}")
    except KeyboardInterrupt:
        print("\n[!] Recon scan interrupted by user.")
