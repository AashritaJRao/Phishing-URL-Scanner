# Phishing URL Scanner

A Python tool to automate phishing incident response by extracting URLs from suspicious emails and checking their reputation using VirusTotal.

## Features
- Extracts URLs from email text.
- Checks URL reputation via VirusTotal API.
- Generates a timestamped incident report.

## Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/<your-username>/Phishing-URL-Scanner.git
   cd Phishing-URL-Scanner
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage
1. Run the script:
   ```bash
   python phishing_url_scanner.py
   ```
2. Enter the email text, sender email, and VirusTotal API key.
3. The script will check URLs and save a report in the current directory.

## Notes
- You need a VirusTotal API key: [https://www.virustotal.com](https://www.virustotal.com)
- Incident reports are saved as `incident_report_YYYYMMDD_HHMMSS.txt`.

## License
MIT License