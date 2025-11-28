import requests
from bs4 import BeautifulSoup
import urllib.parse

class AutoLogin:
    def __init__(self, target_url):
        self.target_url = target_url
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })

    def get_login_url(self):
        try:
            response = self.session.get(self.target_url, allow_redirects=True)
            if "login" in response.url or "Login" in response.text:
                return response.url, response.text
            return None, None
        except:
            return None, None

    def attempt_auto_login(self):
        print("[*] Checking if target requires authentication...")
        
        login_url, html_content = self.get_login_url()
        
        if not login_url:
            print("[*] No login page detected. Continuing anonymously.")
            return None

        print(f"[!] Login page detected at: {login_url}")
        print("[*] Attempting Auto-Login (admin/password)...")

        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            form = soup.find('form')
            
            if not form:
                print("[-] Could not find login form.")
                return None

            # 1. Extract CSRF Token (Crucial for DVWA)
            user_token = ""
            token_input = form.find('input', {'name': 'user_token'})
            if token_input:
                user_token = token_input.get('value')

            # 2. Construct DVWA-Specific Payload
            # DVWA checks: username, password, AND the submit button named "Login"
            login_data = {
                'username': 'admin',
                'password': 'password',
                'Login': 'Login', 
                'user_token': user_token
            }

            # 3. Send POST
            # Handle relative action URLs (e.g. action="login.php")
            action = form.get('action')
            if action:
                post_url = urllib.parse.urljoin(login_url, action)
            else:
                post_url = login_url

            response = self.session.post(post_url, data=login_data)

            # 4. Verify Login
            if "login.php" not in response.url and "failed" not in response.text.lower():
                print("[+] Login Successful!")
                
                # Build Cookie String
                cookies = self.session.cookies.get_dict()
                cookie_parts = [f"{k}={v}" for k, v in cookies.items()]
                
                # Force security=low for DVWA
                if "security" not in cookies:
                    cookie_parts.append("security=low")
                
                cookie_string = "; ".join(cookie_parts)
                return cookie_string
            else:
                print("[-] Auto-login failed. Check credentials or server logs.")
                return None

        except Exception as e:
            print(f"[-] Error during auto-login: {e}")
            return None
