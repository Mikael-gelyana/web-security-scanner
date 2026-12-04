import unittest
import json
import tempfile
import os

from scanner import analyze_headers, check_hsts, check_https, parse_hsts_max_age, check_csp, parse_csp, is_valid_csp_hash, save_report

class TestContentTypeOptions(unittest.TestCase):

    def test_missing_header(self):
        headers = {}
        
        findings = analyze_headers(headers)

        self.assertEqual(len(findings), 1)


    def test_valid_header(self):
        headers = {"X-Content-Type-Options": "nosniff"}

        findings = analyze_headers(headers)

        self.assertEqual(len(findings), 0)

    
    def test_invalid_header(self):
        headers = {"X-Content-Type-Options": "invalid"}

        findings = analyze_headers(headers)

        self.assertEqual(len(findings), 1)


    def test_case_insensitive(self):
        headers = {"X-Content-Type-Options": "nOSNifF"}
        
        findings = analyze_headers(headers)
        
        self.assertEqual(len(findings), 0)




class TestHSTS(unittest.TestCase):

    def test_missing_hsts(self):

        headers = {}
        final_url = "https://example.com"

        findings = check_hsts(headers, final_url)

        self.assertEqual(len(findings), 1)



    def test_valid_hsts(self):

        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomain"
        }
        final_url = "https://example.com"

        findings = check_hsts(headers, final_url)

        self.assertEqual(len(findings), 0)
    

    def test_http_url(self):
        headers = {}
        final_url = "http://example.com"

        findings = check_hsts(headers, final_url)

        self.assertEqual(len(findings), 0)




class TestsHTTPS(unittest.TestCase):

    def test_https_url(self):
        final_url = "https://example.com"

        findings = check_https(final_url)

        self.assertEqual(len(findings), 0)
    

    def test_http_url(self):
        final_url = "http://example.com"

        findings = check_https(final_url)

        self.assertEqual(len(findings), 1)




class TestHSTSparser(unittest.TestCase):

    def test_valid_max_age(self):
        header_value = "max-age=31536000"

        result = parse_hsts_max_age(header_value)

        self.assertEqual(result, 31536000)

    def test_zero_max_age(self):
        header_value = "max-age=0"

        result = parse_hsts_max_age(header_value)

        self.assertEqual(result, 0)

    def test_invalid_max_age(self):
        header_value = "max-age=abc"
        
        result = parse_hsts_max_age(header_value)

        self.assertIsNone(result)

    def test_missing_max_age(self):
        header_value = "includeSubdomains"

        result = parse_hsts_max_age(header_value)

        self.assertIsNone(result)

    def test_zero_hsts(self):
        headers = {"Strict-Transport-Security": "max-age=0"}
        final_url = "https://example.com"

        findings = check_hsts(headers, final_url)

        self.assertEqual(len(findings), 1)

        self.assertEqual(findings[0]["check"], "HSTS")
        self.assertEqual(findings[0]["severity"], "MEDIUM")

        self.assertIn("max-age=0", findings[0]["evidence"])

    def test_invalid_hsts(self):
        headers = {"Strict-Transport-Security": "max-age=abc"}
        final_url = "https://example.com"
        
        findings = check_hsts(headers, final_url)

        self.assertEqual(len(findings), 1)




class TestCSP(unittest.TestCase):

    def test_missing_csp(self):
        headers = {
            "Content-Type": "text/html"
        }

        findings = check_csp(headers)
        
        self.assertEqual(len(findings), 1)
    

    def test_valid_csp(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "default-src 'self'"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 0)
    

    def test_json_without_csp(self):
        headers = {
            "Content-Type": "applictaion/json"
        }
        
        findings = check_csp(headers)

        self.assertEqual(len(findings), 0)
    

    def test_html_with_charset(self):
        headers = {
            "Content-Type": "text/html; charset=utf-8"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 1)



    def test_unsafe_inline_csp(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'self' 'unsafe-inline'"
        }
        findings = check_csp(headers)
        
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "CSP")
        self.assertIn("'unsafe-inline'", findings[0]["evidence"])
        self.assertIn("script-src", findings[0]["evidence"])

    
    
    def test_restrictive_csp(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'self'"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 0)
    

    def test_default_src_fallback(self):
        headers ={
            "Content-Type": "text/html",
            "Content-Security-Policy": "default-src 'unsafe-inline'"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "CSP")
        self.assertIn("default-src", findings[0]["evidence"])

    
    def test_script_src_overrides_default(self):
        headers ={
            "Content-Type": "text/html",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'"
        }
        findings = check_csp(headers)
        
        self.assertEqual(len(findings), 0)

    
    def test_csp_with_nonce(self):
        headers ={
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'unsafe-inline' 'nonce-8IBTHwOdqNKAWeKl7plt8g='"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 0)


    def test_csp_with_hash(self):
        headers ={
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'unsafe-inline' 'sha256-s2Nlyi7pg3Su7kawAznMHdRaREUIP6hP4uLewduGAOE='"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 0)
    

    
    def test_csp_hash_too_short(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'unsafe-inline' 'sha256-Ashton'"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 1)

    
    def test_invalid_hash_syntax(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'unsafe-inline' 'sha256-!!!'"
        }
        findings = check_csp(headers)

        self.assertEqual(len(findings), 2)


    def test_invalid_nonce_syntax(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'unsafe-inline' 'nonce-!!!'"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 2)

    def test_csp_without_restriction(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "img-src 'self'"
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 1)

    
    def test_duplicate_script_src(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'unsafe-inline'; script-src 'self'"
        }

        findings = check_csp(headers)
        self.assertEqual(len(findings), 1)

    def test_unsafe_inline_script_attributes(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": (
                "script-src 'self'; "
                "script-src-elem 'self'; "
                "script-src-attr 'unsafe-inline'"
            )
        }

        findings = check_csp(headers)

        self.assertEqual(len(findings), 1)

    def test_unsafe_inline_script_elements(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": (
                "script-src 'self'; "
                "script-src-elem 'unsafe-inline'; "
                "script-src-attr 'none'"
            )
        }
        findings = check_csp(headers)

        self.assertEqual(len(findings), 1)

    def test_specific_directives_override_script_src(self):
        headers = {
            "Content-Type": "text/html",
            "Content-Security-Policy": (
                "script-src 'unsafe-inline'; "
                "script-src-elem 'self'; "
                "script-src-attr 'none'"
                )
        }

        findings = check_csp(headers)
        self.assertEqual(len(findings), 0)


class TestCSPparser(unittest.TestCase):
    def test_single_dirative(self):
        cps_value = "default-src 'self'"
        
        result = parse_csp(cps_value)

        self.assertEqual(result, {
            "default-src": ["'self'"]
        })


    def test_multiple_diractives(self):
        cps_value = "default-src 'self'; script-src 'unsafe-inLine'"

        result = parse_csp(cps_value)

        self.assertEqual(result, {
            "default-src": ["'self'"],
            "script-src": ["'unsafe-inLine'"]
        })



    def test_empty_cps(self):
        cps_value = ""

        result = parse_csp(cps_value)

        self.assertEqual(result, {})


class TestCSPHashValidator(unittest.TestCase):
    def test_valid_sha256_hash(self):
        result = is_valid_csp_hash("'sha256-s2Nlyi7pg3Su7kawAznMHdRaREUIP6hP4uLewduGAOE='")
        self.assertTrue(result)

        
    def test_invalid_sha256_has(self):
        result = is_valid_csp_hash("'sha256-Ashton")
        self.assertFalse(result)

class TestJSONReport(unittest.TestCase):
    def test_save_report(self):
        findings = [
        {
            "check": "CSP",
            "severity": "MEDIUM",
            "issue": "Invalid hash"
        }
    ]

        with tempfile.TemporaryDirectory() as temp_dir:
            filename = os.path.join(temp_dir, "report.json")
            save_report(findings, filename)

            with open(filename, "r") as file:
                saved_findings = json.load(file)

            self.assertEqual(saved_findings, findings)


    def test_save_empty_report(self):
        findings = []

        with tempfile.TemporaryDirectory() as temp_dir:
            filename = os.path.join(temp_dir, "empty_report.json")
        
            save_report(findings, filename)

            with open(filename, "r") as file:
                saved_findings = json.load(file)
            

            self.assertEqual(saved_findings, findings)

if __name__ == "__main__":
    unittest.main()
