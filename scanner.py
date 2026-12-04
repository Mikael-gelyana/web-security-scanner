import requests
import base64
import binascii
import re
import json



#gets the headers from the url
def fetch_headers(url):

    with requests.get(url, timeout = 5, stream=True,) as response:
        return response.status_code, response.url, response.headers


#anlyzes and checks if certain security headers are there
def analyze_headers(headers):

    findings = []
    header_value = headers.get("X-Content-Type-Options")

    if header_value == None or header_value.strip().lower() != "nosniff":

        findings.append({
            "check": "X-Content-Type-Options",
            "severity": "LOW",
            "issue" : "Missing or invalid security header",
            "evidence": f"X-Content-Type-Options header is invalid or missing from HTTPS response",
            "recommendation" : "set X-Content-Type-Options to nosniff"
        })

    return findings


#checks if max-age header is valid
def parse_hsts_max_age(header_value):

    for directive in header_value.split(";"):
        directive = directive.strip()
        
        parts = directive.split("=", 1)
        elements = len(parts)

        if elements == 2:
            
            if parts[0].strip().lower() == "max-age":

                try:
                    max_age = int(parts[1])
                    return max_age
                
                except ValueError:
                    return None
        
    return None    


#checks if header hsts is valid
def check_hsts(headers, final_url):
    findings = []
    

    if final_url.startswith("https://"):
        hsts_value = headers.get("Strict-Transport-Security")
        
        if hsts_value is None:
            findings.append({
                "check": "HSTS",
                "severity": "MEDIUM",
                "issue": "Missing HSTS security header",
                "evidence": f"Strict-Transport-Security header is missing from HTTPS response {final_url}",
                "recommendation": "Implement HSTS"
            })
        else:
            max_age = parse_hsts_max_age(hsts_value)
            
            if max_age is None or max_age <= 0:
                findings.append({
                    "check": "HSTS",
                    "severity": "MEDIUM",
                    "issue": "Invalid HSTS configuration",
                    "evidence": f"Strict-Transport-Security {hsts_value}",
                    "recommendation": "Configure HSTS with a positive max-age"
                })
                

    return findings


#checks if https is used.
def check_https(final_url):

    findings = []

    if final_url.startswith("http://"):
        findings.append({
            "check": "HTTPS",
            "severity": "HIGH",
            "issue": "website is using unencrypted HTTPS",
            "evidence": f"Final URL: {final_url}",
            "recommendation": "Enable HTTPS"
        })
    return findings


#checks if website has Content-Type-Security header
def check_csp(headers):
    findings = []

    content_type= headers.get("Content-Type", "")
    csp_value = headers.get("Content-Security-Policy")

    if "text/html" in content_type.lower():
        if csp_value is None:
            findings.append({
                "check": "CSP",
                "severity": "MEDIUM",
                "issue": "Missing Content Security Policy",
                "evidence": "CSP header missing from HTML response",
                "recommendation": "Implement a Content Security Policy"
            })
    
        else:
            directives = parse_csp(csp_value)

            if "script-src" not in directives and "default-src" not in directives:
                findings.append({
                    "check": "CSP",
                    "severity": "MEDIUM",
                    "issue": "Missing JavaScript restrictions",
                    "evidence": f"CSP: {csp_value}",
                    "recommendation": "Configure script-src or an appropriate default-src policy"
                })
            
            if "script-src" in directives:
                source_name = "script-src"
                script_sources = directives.get("script-src", [])
            
            else:
                source_name = "default-src"
                script_sources = directives.get("default-src", [])


            hash_sources = [
                source for source in script_sources
                if source.startswith(("'sha256-", "'sha384-", "'sha512-"))
            ]

            nonce_sources = [
                source for source in script_sources
                if source.startswith(("'nonce-"))
            ]

            for source in nonce_sources: 
                if not is_csp_nonce_source(source):
                    findings.append({
                        "check": "CSP",
                        "severity": "MEDIUM",
                        "issue": "Invalid nonce",
                        "evidence": f"Nonce is {source}",
                        "recommendation": "Rewiew the nonce and replace it with a valid nonce"
                    })

            for source in hash_sources:
                if not is_valid_csp_hash(source):
                    findings.append({
                        "check": "CSP",
                        "severity": "MEDIUM",
                        "issue": "Invalid hash",
                        "evidence": f"Hash is: {source}",
                        "recommendation": "Rewiew the hash and replace it with a valid hash"
                    })

            has_unsafe_inline = "'unsafe-inline'" in script_sources

            has_nonce = any(
                is_csp_nonce_source(source) for source in script_sources
                )

            has_hash = any(is_csp_hash_source(source) for source in hash_sources)


            uses_script_src_fallback = (
                "script-src-elem" not in directives
                or "script-src-attr" not in directives
            )


            if has_unsafe_inline and not has_hash and not has_nonce and uses_script_src_fallback:
                findings.append({
                    "check": "CSP",
                    "severity": "MEDIUM",
                    "issue": "Potetiallly unsafe inline scripts",
                    "evidence": f"CSP directive: {source_name}, Values: {script_sources}",
                    "recommendation": "Review the CSP script policy and avoid unrestricted inline scripts"
                })

            if "script-src-attr" in directives:
                attr_sources = directives["script-src-attr"]

                if "'unsafe-inline'" in attr_sources:
                    findings.append({
                        "check": "CSP",
                        "severity": "MEDIUM",
                        "issue": "Potentially unsafe inline event handlers",
                        "evidence": f"script-src-attr values: {attr_sources}",
                        "recommendation": "Avoid unsafe-inline in script-src-attr and use JavaScript event listeners instead."                        
                    }) 

            if "script-src-elem" in directives:
                elem_sources = directives["script-src-elem"]

                if "'unsafe-inline'" in elem_sources:
                    findings.append({
                        "check": "CSP",
                        "severity": "MEDIUM",
                        "issue": "Potentially unsafe inline script elements",
                        "evidence": f"script-src-elem values: {elem_sources}",
                        "recommendation": "Avoid unsafe-inline in script-src-elem. Use external JavaScript files or nonce/hash-based authorization instead."
                    })                            


    return findings


def parse_csp(csp_value):
    directives = {}

    for directive in csp_value.split(";"):
        parts = directive.strip().split()

        if parts:
            name = parts[0]
            values = parts[1:]
            
            if name not in directives:
                directives[name] = values

                
    return directives


def is_csp_nonce_source(source):
    pattern = r"'nonce-[A-Za-z0-9+/_-]+={0,2}'"

    return re.fullmatch(pattern, source) is not None


def is_csp_hash_source(source):
    pattern = r"'(?:sha256|sha384|sha512)-[A-Za-z0-9+/_-]+={0,2}'"
    
    return re.fullmatch(pattern, source) is not None


def is_valid_csp_hash(source):
    content = source[1:-1]

    algorithm, separator, digest = content.partition("-")

    if algorithm not in ("sha256", "sha384", "sha512"): 
        return False
    
    if not separator:
        return False
    
    try:
        decoded = base64.b64decode(digest, validate=True)

    except (binascii.Error, ValueError):
        return False 
    
    expected_lenghts = {
        "sha256": 32,
        "sha384": 48,
        "sha512": 64
    }

    return len(decoded) == expected_lenghts[algorithm]


def save_report(findings, filename="report.json"):
    with open(filename, "w") as file:
        json.dump(findings, file, indent=4)


def main():

    website = input("Enter a website URL: ")
    try:
        (status, url, headers) = fetch_headers(website)

    except requests.exceptions.RequestException as error:
        print(f"Request failed: {error}")
        return

    print(f"\nStatus: {status}")
    print(f"Final URL: {url}")

    print("\nResponse Headers:")
    for header_name, header_value in headers.items():
        print(f"{header_name}: {header_value}")


    #collect findings
    findings = analyze_headers(headers)
    findings.extend(check_hsts(headers, url))
    findings.extend(check_https(url))
    findings.extend(check_csp(headers))


    print("\n=== SECURITY ANALYSIS ===")
    if not findings:
        print("no issues found by the current checks")

    else:
        for finding in findings:
            print(f"\n{finding['severity']} [WARNING] {finding['check']}")
            print(f"Issue: {finding['issue']}")
            print(f"Evidence: {finding['evidence']}")
            print(f"Recommendation: {finding['recommendation']}")



    filename = input("JSON file name (Enter for report.JSON): ").strip()
    save_report(findings, filename or "report.json")




if __name__ == "__main__":
    main()
