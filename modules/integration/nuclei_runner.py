import subprocess
import shutil

def run(context):
    target = context.target_url
    nuclei_conf = context.config.get('tools', {}).get('nuclei', {})
    nuclei_cmd = nuclei_conf.get('path', 'nuclei')
    nuclei_args = nuclei_conf.get('args', '-ni -silent')

    if shutil.which(nuclei_cmd) is None:
        print(f"[ERROR] '{nuclei_cmd}' not found in PATH.")
        return

    print(f"[*] Running Nuclei against {target}...")
    
    args_list = nuclei_args.split()
    cmd = [nuclei_cmd, "-u", target] + args_list
    
    try:
        subprocess.run(cmd, check=False)
    except Exception as e:
        print(f"[!] Nuclei execution failed: {e}")
