from .models import Indicator
STAMP = "2026-12-26T08:00:00+00:00"
def sample_indicators():
    # Synthetic/reserved examples for offline reproducibility; not live threat claims.
    return [
      Indicator("203.0.113.44","ipv4","SentinelIntel Sample Bundle","https://example.org/sample/ransomware",STAMP,"Synthetic ransomware exercise indicator","ransomware;sample"),
      Indicator("malicious-example.invalid","domain","SentinelIntel Sample Bundle","https://example.org/sample/ransomware",STAMP,"Synthetic domain for pipeline testing","ransomware;sample"),
      Indicator("CVE-2024-3400","cve","CISA KEV sample reference","https://www.cisa.gov/known-exploited-vulnerabilities-catalog",STAMP,"PAN-OS command injection vulnerability","vulnerability;kev","CVE-2024-3400"),
      Indicator("198.51.100.27","ipv4","SentinelIntel Sample Bundle","https://example.org/sample/infostealer",STAMP,"Synthetic infostealer exercise indicator","infostealer;sample"),
      Indicator("a"*64,"sha256","SentinelIntel Sample Bundle","https://example.org/sample/infostealer",STAMP,"Synthetic file hash for tests","infostealer;sample"),
      Indicator("CVE-2023-34362","cve","CISA KEV sample reference","https://www.cisa.gov/known-exploited-vulnerabilities-catalog",STAMP,"MOVEit Transfer SQL injection vulnerability","vulnerability;kev","CVE-2023-34362")
    ]
