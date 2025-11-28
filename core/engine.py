import sys
from utils.context import Context
from utils.logger import Logger
from utils.reporting import Reporting
# [NEW] Import the AutoLogin handler
from utils.auth_handler import AutoLogin 

# Importing Modules
try:
    from modules.injection import sqli, pwnxss
    from modules.server_side import lfi, ssrf
    from modules.logic import idor, race_condition
    from modules.integration import nuclei_runner
    from modules.recon import webrecon_tool 
except ImportError as e:
    print(f"[ERROR] Failed to import a module: {e}")
    sys.exit(1)

class Engine:
    def __init__(self, config_file='config.yaml'):
        try:
            self.context = Context(config_file)
            self.logger = Logger()
        except FileNotFoundError:
            print(f"[ERROR] Configuration file '{config_file}' not found.")
            sys.exit(1)

    def set_target(self):
        print("\n" + "="*50)
        print("          Target Configuration")
        print("="*50)
        
        # 1. Get URL (The ONLY thing user types)
        url_input = input("Enter the Target URL: ").strip()
        
        if not url_input:
            print("[!] URL cannot be empty. Exiting.")
            sys.exit(1)
        if not url_input.startswith("http"):
            url_input = "http://" + url_input
            
        self.context.target_url = url_input

        # 2. [NEW] Automatic Cookie Generation
        login_bot = AutoLogin(self.context.target_url)
        generated_cookie = login_bot.attempt_auto_login()

        if generated_cookie:
            self.context.cookie = generated_cookie
            self.logger.info(f"Authenticated Session Generated: {generated_cookie}")
        else:
            self.logger.info("No login required or auto-login failed. Proceeding as Guest.")

        self.logger.info(f"Target set to: {self.context.target_url}")

    def display_menu(self):
        print("\n" + "="*50)
        print("          Depi Framework - Select a Module")
        print("="*50)
        print(f"  Target: {self.context.target_url}")
        if self.context.cookie:
            # Show user that cookies are handled
            print(f"  [+] Auth: Cookies Loaded Automatically") 
        print("--------------------------------------------------")
        print("  1) SQL Injection (sqlmap)")
        print("  2) Cross-Site Scripting (PwnXSS)")
        print("  3) Local File Inclusion (LFImap)")
        print("  4) Server-Side Request Forgery (SSRF)")
        print("  5) Insecure Direct Object Reference (IDOR)")
        print("  6) Race Condition Testing")
        print("  7) Nuclei Vulnerability Scanner")
        print("  8) Web Reconnaissance (WebRecon Pro)") 
        print("\n  9) Run ALL Modules")
        print("  0) Exit & Generate Report")
        print("="*50)

    def run(self):
        self.logger.info("Framework started.")
        self.set_target()

        module_map = {
            '1': sqli.run,
            '2': pwnxss.run,
            '3': lfi.run,
            '4': ssrf.run,
            '5': idor.run,
            '6': race_condition.run,
            '7': nuclei_runner.run,
            '8': webrecon_tool.run
        }

        while True:
            self.display_menu()
            choice = input("Enter your choice: ")

            if choice == '0':
                break
            elif choice == '9':
                self.logger.info("Running all modules...")
                for name, module_func in module_map.items():
                    try:
                        print(f"\n[+] Starting Module {name}...")
                        module_func(self.context)
                    except Exception as e:
                        self.logger.error(f"Error running module {name}: {e}")
            elif choice in module_map:
                try:
                    module_map[choice](self.context)
                except Exception as e:
                    self.logger.error(f"Error running module {choice}: {e}")
            else:
                print("Invalid choice, please try again.")
        
        try:
            report_generator = Reporting(self.context)
            report_path = report_generator.generate_report()
            print(f"\n[+] Report generated: {report_path}")
        except Exception as e:
            self.logger.error(f"Failed to generate report: {e}")

if __name__ == "__main__":
    engine = Engine()
    engine.run()
