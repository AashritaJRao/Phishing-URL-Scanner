import re
import requests
from datetime import datetime

def extract_urls(email_text):
    url_pattern = re.compile(r'https?://\S+')
    return url_pattern.findall(email_text)

def check_url_virustotal(url, api_key):
    vt_url = "https://www.virustotal.com/api/v3/urls"
    headers = {"x-apikey": api_key}
    data = {"url": url}
    response = requests.post(vt_url, headers=headers, data=data)
    if response.status_code == 200:
        return response.json()
    else:
        return None

def save_report(sender, urls, verdicts):
    report_name = f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(report_name, "w") as f:
        f.write("Incident Report\n")
        f.write("-" * 40 + "\n")
        f.write(f"Sender: {sender}\n")
        for i, url in enumerate(urls):
            f.write(f"URL {i+1}: {url}\n")
            f.write(f"Verdict: {verdicts[i]}\n\n")
        f.write("Recommended Action: Block sender and verify domain reputation.\n")
    print(f"[+] Report saved as {report_name}")

if __name__ == "__main__":
    print("=== Phishing Incident Response Automation ===")
    email_text = input("Paste suspicious email text: ")
    sender = input("Enter sender email: ")
    api_key = input("Enter VirusTotal API key: ")

    urls = extract_urls(email_text)
    verdicts = []

    for url in urls:
        print(f"[+] Checking URL: {url}")
        result = check_url_virustotal(url, api_key)
        if result:
            verdict = result.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            verdicts.append(str(verdict))
        else:
            verdicts.append("Error checking URL")

    save_report(sender, urls, verdicts)