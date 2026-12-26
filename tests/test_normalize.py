import pytest
from sentinelintel.normalize import normalise
def test_domain(): assert normalise("EXAMPLE.COM")==("example.com","domain")
def test_ip(): assert normalise("203.0.113.7")==("203.0.113.7","ipv4")
def test_cve(): assert normalise("cve-2024-3400")==("CVE-2024-3400","cve")
def test_hash(): assert normalise("A"*64)==("a"*64,"sha256")
def test_invalid():
 with pytest.raises(ValueError): normalise("not a valid indicator")
