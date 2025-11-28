import subprocess
from utils.logger import Logger

def run(context):
    logger = Logger()
    logger.info("Starting Nuclei Scanner...")
    
    # Ensure 'nuclei' is in your config.yaml or installed globally
    target = context.target_url
    
    # Basic nuclei command
    command = ['nuclei', '-u', target, '-silent', '-json']
    
    print(f"[*] Running Nuclei on {target}...")
    
    # Logic to run nuclei (simplified)
    try:
        # This assumes nuclei is installed on your system path
        process = subprocess.run(command, capture_output=True, text=True)
        if process.stdout:
            print(process.stdout)
            # Add parsing logic here to context.add_vulnerability()
            logger.info("Nuclei scan finished.")
        else:
            logger.info("Nuclei finished with no output.")
    except FileNotFoundError:
        logger.error("Nuclei tool not found. Please install it or check path.")
