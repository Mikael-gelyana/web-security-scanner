
# Web Security Scanner
A Python-based command-line security scanner that analyzes HTTP response headers to identify potential security misconfigurations.

## Features
- Detects websites using HTTP instead of HTTPS
- Checks the X-Content-Type-Options header
- Analyzes HTTP Strict Transport Security (HSTS)
- Examines Content Security Policy (CSP) configurations
- Checks CSP nonce and hash formatting
- Identifies potentially unsafe inline JavaScript policies
- Exports security findings to JSON
- Includes automated unit tests

## Technologies
- Python
- Requests
- Unittest
- JSON
- Regular Expressions (Regex)

## Installation
Clone the repository and navigate into its directory.

Install the required dependency:

```bash
python3 -m pip install -r requirements.txt
```

## Usage
Run the scanner:

```bash
python3 scanner.py
```

Enter a website URL when prompted:
```text
Enter a website URL: https://example.com
```

The scanner displays its findings in the terminal and allows you to save them as a JSON report.

## Testing
Run the automated unit tests:

```bash
python3 -m unittest -v
```

## Limitations
This project performs basic HTTP security-header analysis. It does not exploit vulnerabilities or guarantee that a website is secure.

CSP analysis uses simplified checks and may not cover every browser behavior or policy configuration.

## Future Improvements
- Refactor CSP analysis into a rule-based evaluation engine
- Expand security-header coverage
- Improve reporting and configuration options

## Purpose
This project was developed to strengthen practical skills in Python programming, web security, HTTP, automated testing, and secure software development.
