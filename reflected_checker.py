#!/usr/bin/env python3
"""
Reflected Values & Custom Search Scanner
---------------------------------------
A Python 3 tool to read URLs from a text file, execute GET and POST requests,
detect parameter reflection (in body/headers, exact or encoded), and search
for specific user-defined target values in HTTP responses.
"""

import argparse
import concurrent.futures
import html
import json
import os
import re
import secrets
import sys
import time
from typing import Dict, List, Optional, Tuple, Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("[!] Error: 'requests' library is required. Install it using: pip install requests")
    sys.exit(1)

# ANSI Colors
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'

    @classmethod
    def disable(cls):
        cls.GREEN = ''
        cls.RED = ''
        cls.YELLOW = ''
        cls.BLUE = ''
        cls.CYAN = ''
        cls.BOLD = ''
        cls.DIM = ''
        cls.RESET = ''

def extract_snippet(text: str, match_str: str, context_len: int = 50, ignore_case: bool = False) -> List[str]:
    """Extract context snippets surrounding a match string within text."""
    snippets = []
    if not text or not match_str:
        return snippets
    
    flags = re.IGNORECASE if ignore_case else 0
    pattern = re.escape(match_str)
    
    for match in re.finditer(pattern, text, flags):
        start = max(0, match.start() - context_len)
        end = min(len(text), match.end() + context_len)
        
        prefix = ("..." if start > 0 else "")
        suffix = ("..." if end < len(text) else "")
        
        snippet = prefix + text[start:end].replace('\n', ' ').replace('\r', '') + suffix
        snippets.append(snippet)
        if len(snippets) >= 5: # Limit max snippets per response
            break
            
    return snippets

def analyze_reflection(response_body: str, response_headers: Dict[str, str], probe: str) -> Dict[str, Any]:
    """
    Analyze if probe value is reflected in response body or headers,
    checking exact, HTML-encoded, and URL-encoded variants.
    """
    html_probe = html.escape(probe)
    url_probe = quote(probe)
    
    results = {
        "reflected": False,
        "locations": [],
        "variants_found": [],
        "snippets": []
    }
    
    # Body checks
    if probe in response_body:
        results["reflected"] = True
        results["locations"].append("body")
        results["variants_found"].append("exact")
        results["snippets"].extend(extract_snippet(response_body, probe))
    elif html_probe != probe and html_probe in response_body:
        results["reflected"] = True
        results["locations"].append("body")
        results["variants_found"].append("html_encoded")
        results["snippets"].extend(extract_snippet(response_body, html_probe))
    elif url_probe != probe and url_probe in response_body:
        results["reflected"] = True
        results["locations"].append("body")
        results["variants_found"].append("url_encoded")
        results["snippets"].extend(extract_snippet(response_body, url_probe))
        
    # Header checks
    for header_name, header_val in response_headers.items():
        if probe in header_val or (url_probe != probe and url_probe in header_val):
            results["reflected"] = True
            if "headers" not in results["locations"]:
                results["locations"].append("headers")
            results["variants_found"].append(f"header:{header_name}")
            results["snippets"].append(f"Header '{header_name}': {header_val}")
            
    return results


class ReflectedScanner:
    def __init__(
        self,
        urls: List[str],
        search_value: Optional[str] = None,
        method: str = "BOTH",
        custom_probe: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
        verify_ssl: bool = True,
        ignore_case: bool = False,
        threads: int = 10
    ):
        self.urls = urls
        self.search_value = search_value
        self.method = method.upper()
        self.custom_probe = custom_probe
        self.headers = headers or {"User-Agent": "ReflectedScanner/1.0"}
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.ignore_case = ignore_case
        self.threads = threads
        self.results = []
        
        self.session = requests.Session()
        self.session.headers.update(self.headers)

    def _prepare_url(self, raw_url: str) -> Tuple[str, Dict[str, List[str]]]:
        """Normalize URL and extract existing query parameters."""
        raw_url = raw_url.strip()
        if not raw_url.startswith(("http://", "https://")):
            raw_url = "http://" + raw_url
            
        parsed = urlparse(raw_url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        return raw_url, params

    def scan_single_target(self, raw_url: str) -> List[Dict[str, Any]]:
        """Perform scan on a single URL for GET and/or POST methods."""
        target_url, existing_params = self._prepare_url(raw_url)
        parsed = urlparse(target_url)
        
        probe = self.custom_probe or f"ref_{secrets.token_hex(4)}"
        
        # Prepare parameters to test
        params_to_test = {}
        if existing_params:
            for k, v in existing_params.items():
                params_to_test[k] = v[0] if v else ""
        else:
            # If no parameters present, inject a default parameter for testing
            params_to_test["test_param"] = "default"

        target_results = []
        methods_to_run = ["GET", "POST"] if self.method == "BOTH" else [self.method]
        
        for http_method in methods_to_run:
            if http_method == "GET":
                # Build GET URL with probe injected into params
                probed_params = {k: f"{v}_{probe}" if v else probe for k, v in params_to_test.items()}
                query_str = urlencode(probed_params)
                
                clean_url_base = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, "", parsed.fragment))
                test_url = f"{clean_url_base}?{query_str}" if query_str else clean_url_base
                
                res_data = self._execute_request("GET", test_url, probe=probe, probed_params=probed_params)
                target_results.append(res_data)
                
            elif http_method == "POST":
                clean_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
                probed_params = {k: f"{v}_{probe}" if v else probe for k, v in params_to_test.items()}
                
                # Test Form POST
                res_data_form = self._execute_request(
                    "POST", clean_url, data=probed_params, probe=probe, probed_params=probed_params, post_type="form"
                )
                target_results.append(res_data_form)

        return target_results

    def _execute_request(
        self,
        method: str,
        url: str,
        data: Optional[Dict[str, str]] = None,
        probe: str = "",
        probed_params: Optional[Dict[str, str]] = None,
        post_type: str = ""
    ) -> Dict[str, Any]:
        result = {
            "method": f"{method}{' (' + post_type + ')' if post_type else ''}",
            "url": url,
            "params_sent": probed_params or {},
            "probe_used": probe,
            "status_code": None,
            "elapsed_ms": None,
            "error": None,
            "reflection_analysis": {"reflected": False, "locations": [], "variants_found": [], "snippets": []},
            "custom_search": {"found": False, "count": 0, "snippets": [], "target_value": self.search_value}
        }
        
        start_time = time.time()
        try:
            if method == "GET":
                resp = self.session.get(url, timeout=self.timeout, verify=self.verify_ssl, allow_redirects=True)
            else:
                resp = self.session.post(url, data=data, timeout=self.timeout, verify=self.verify_ssl, allow_redirects=True)
                
            result["status_code"] = resp.status_code
            result["elapsed_ms"] = round((time.time() - start_time) * 1000, 2)
            
            resp_body = resp.text
            resp_headers = dict(resp.headers)
            
            # 1. Analyze Parameter Reflection
            if probe:
                result["reflection_analysis"] = analyze_reflection(resp_body, resp_headers, probe)
                
            # 2. Analyze Custom Value Search (if requested by user)
            if self.search_value:
                text_to_search = resp_body
                target = self.search_value
                
                if self.ignore_case:
                    count = len(re.findall(re.escape(target), text_to_search, re.IGNORECASE))
                else:
                    count = text_to_search.count(target)
                    
                if count > 0:
                    result["custom_search"]["found"] = True
                    result["custom_search"]["count"] = count
                    result["custom_search"]["snippets"] = extract_snippet(
                        text_to_search, target, ignore_case=self.ignore_case
                    )
                    
        except requests.RequestException as e:
            result["error"] = str(e)
            result["elapsed_ms"] = round((time.time() - start_time) * 1000, 2)

        return result

    def print_result(self, res: Dict[str, Any]):
        """Print colored summary of request result to console."""
        method_str = f"[{res['method']}]"
        url_str = res['url']
        
        if res.get('error'):
            print(f"{Colors.RED}{method_str} {url_str} -> ERROR: {res['error']}{Colors.RESET}")
            return
            
        status = res['status_code']
        status_color = Colors.GREEN if 200 <= status < 300 else Colors.YELLOW if 300 <= status < 400 else Colors.RED
        
        refl = res['reflection_analysis']
        search = res['custom_search']
        
        refl_tag = ""
        if refl['reflected']:
            locs = ",".join(refl['locations'])
            vars_found = ",".join(refl['variants_found'])
            refl_tag = f" {Colors.BOLD}{Colors.GREEN}[REFLECTED: {locs} ({vars_found})]{Colors.RESET}"
        else:
            refl_tag = f" {Colors.DIM}[No Reflection]{Colors.RESET}"
            
        search_tag = ""
        if self.search_value:
            if search['found']:
                search_tag = f" {Colors.BOLD}{Colors.CYAN}[FOUND '{self.search_value}': {search['count']} match(es)]{Colors.RESET}"
            else:
                search_tag = f" {Colors.DIM}['{self.search_value}' Not Found]{Colors.RESET}"

        print(f"{Colors.BOLD}{method_str}{Colors.RESET} {url_str} -> Status: {status_color}{status}{Colors.RESET} ({res['elapsed_ms']}ms){refl_tag}{search_tag}")
        
        # Print Reflection Snippets
        if refl['reflected']:
            for snip in refl['snippets'][:2]:
                print(f"   {Colors.YELLOW}↳ Reflection Context:{Colors.RESET} {snip}")
                
        # Print Custom Search Snippets
        if search['found']:
            for snip in search['snippets'][:2]:
                print(f"   {Colors.CYAN}↳ Search Context ('{self.search_value}'):{Colors.RESET} {snip}")

    def run(self):
        """Run concurrent scan across all target URLs."""
        print(f"\n{Colors.BOLD}{Colors.BLUE}=== Starting Reflected Values & Custom Search Scanner ==={Colors.RESET}")
        print(f"[*] Target URLs: {len(self.urls)}")
        print(f"[*] Methods: {self.method}")
        if self.search_value:
            print(f"[*] Target Search Value: '{self.search_value}' (Ignore Case: {self.ignore_case})")
        print(f"[*] Threads: {self.threads}")
        print("-" * 75 + "\n")
        
        all_results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_url = {executor.submit(self.scan_single_target, url): url for url in self.urls}
            
            for future in concurrent.futures.as_completed(future_to_url):
                target_url = future_to_url[future]
                try:
                    res_list = future.result()
                    for r in res_list:
                        all_results.append(r)
                        self.print_result(r)
                except Exception as exc:
                    print(f"{Colors.RED}[!] Exception scanning {target_url}: {exc}{Colors.RESET}")
                    
        self.results = all_results
        return all_results

    def save_output(self, output_filepath: str):
        """Save results to text or JSON file."""
        is_json = output_filepath.lower().endswith(".json")
        
        try:
            with open(output_filepath, "w", encoding="utf-8") as f:
                if is_json:
                    json.dump(self.results, f, indent=2)
                else:
                    f.write("=== Reflected Values & Custom Search Scanner Report ===\n")
                    f.write(f"Generated at: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                    
                    for r in self.results:
                        f.write(f"Method: {r['method']}\n")
                        f.write(f"URL: {r['url']}\n")
                        f.write(f"Params Sent: {json.dumps(r['params_sent'])}\n")
                        f.write(f"Probe Used: {r['probe_used']}\n")
                        f.write(f"Status Code: {r['status_code']}\n")
                        f.write(f"Elapsed Time: {r['elapsed_ms']} ms\n")
                        if r['error']:
                            f.write(f"Error: {r['error']}\n")
                            
                        refl = r['reflection_analysis']
                        f.write(f"Reflected: {'YES' if refl['reflected'] else 'NO'}\n")
                        if refl['reflected']:
                            f.write(f"  Locations: {', '.join(refl['locations'])}\n")
                            f.write(f"  Variants: {', '.join(refl['variants_found'])}\n")
                            for snip in refl['snippets']:
                                f.write(f"  Context Snippet: {snip}\n")
                                
                        search = r['custom_search']
                        if search['target_value']:
                            f.write(f"Search Target Value '{search['target_value']}': {'FOUND' if search['found'] else 'NOT FOUND'} (Count: {search['count']})\n")
                            for snip in search['snippets']:
                                f.write(f"  Search Snippet: {snip}\n")
                                
                        f.write("-" * 60 + "\n")
            print(f"\n{Colors.GREEN}[+] Output successfully saved to: {output_filepath}{Colors.RESET}")
        except IOError as e:
            print(f"\n{Colors.RED}[!] Failed to write output file '{output_filepath}': {e}{Colors.RESET}")


def parse_headers(header_list: List[str]) -> Dict[str, str]:
    """Parse HTTP headers from CLI arguments (-H 'Key: Value')."""
    headers = {}
    if header_list:
        for h in header_list:
            if ":" in h:
                key, val = h.split(":", 1)
                headers[key.strip()] = val.strip()
    return headers


def main():
    parser = argparse.ArgumentParser(
        description="Read URLs from a text file, test GET and POST requests for reflected values, and search for specific text in responses.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python3 reflected_checker.py -f urls.txt
  python3 reflected_checker.py -f urls.txt -s "admin" -m BOTH -o report.txt
  python3 reflected_checker.py -f urls.txt -s "secret_key" --ignore-case -o report.json -t 20
  python3 reflected_checker.py -f urls.txt -H "Authorization: Bearer xyz" -H "User-Agent: CustomScanner"
"""
    )
    
    parser.add_argument("-f", "--file", required=True, help="Path to input .txt file containing URLs (one per line)")
    parser.add_argument("-s", "--search", help="Target value/string to search for in HTTP responses")
    parser.add_argument("-m", "--method", choices=["GET", "POST", "BOTH"], default="BOTH", help="HTTP method(s) to test (default: BOTH)")
    parser.add_argument("-o", "--output", help="Path to save output results file (.json or .txt)")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of concurrent worker threads (default: 10)")
    parser.add_argument("--probe", help="Custom probe token string to test reflection (default: auto-generated)")
    parser.add_argument("-H", "--header", action="append", help="Custom HTTP header in 'Name: Value' format (can be used multiple times)")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds (default: 10.0)")
    parser.add_argument("--ignore-case", action="store_true", help="Perform case-insensitive search for --search value")
    parser.add_argument("--insecure", action="store_true", help="Disable SSL certificate verification")
    parser.add_argument("--no-color", action="store_true", help="Disable colored console output")
    
    args = parser.parse_args()
    
    if args.no_color:
        Colors.disable()

    if not os.path.exists(args.file):
        print(f"{Colors.RED}[!] Error: Input file '{args.file}' does not exist.{Colors.RESET}")
        sys.exit(1)
        
    with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
        urls = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
        
    if not urls:
        print(f"{Colors.RED}[!] Error: No valid URLs found in file '{args.file}'.{Colors.RESET}")
        sys.exit(1)
        
    headers = parse_headers(args.header)
    
    scanner = ReflectedScanner(
        urls=urls,
        search_value=args.search,
        method=args.method,
        custom_probe=args.probe,
        headers=headers,
        timeout=args.timeout,
        verify_ssl=not args.insecure,
        ignore_case=args.ignore_case,
        threads=args.threads
    )
    
    scanner.run()
    
    if args.output:
        scanner.save_output(args.output)


if __name__ == "__main__":
    main()
