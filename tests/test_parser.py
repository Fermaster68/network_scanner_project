import unittest

from src.network_scanner import cidr_contains_ip, is_auto_cidr_value, parse_nmap_host_output, parse_ports


class TestParsers(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports("80, 443,22,80"), [22, 80, 443])

    def test_parse_ports_invalid(self):
        with self.assertRaises(ValueError):
            parse_ports("0,22")

    def test_parse_nmap_host_output(self):
        sample = """
Nmap scan report for 192.168.1.1
Host is up (0.0010s latency).
Nmap scan report for printer.local (192.168.1.20)
Host is up (0.0050s latency).
"""
        self.assertEqual(parse_nmap_host_output(sample), {"192.168.1.1", "192.168.1.20"})

    def test_is_auto_cidr_value(self):
        self.assertTrue(is_auto_cidr_value(None))
        self.assertTrue(is_auto_cidr_value(""))
        self.assertTrue(is_auto_cidr_value("auto"))
        self.assertTrue(is_auto_cidr_value("AUTO"))
        self.assertFalse(is_auto_cidr_value("192.168.1.0/24"))

    def test_cidr_contains_ip(self):
        self.assertTrue(cidr_contains_ip("192.168.12.0/24", "192.168.12.239"))
        self.assertFalse(cidr_contains_ip("192.168.1.0/24", "192.168.12.239"))
        self.assertFalse(cidr_contains_ip("invalid", "192.168.12.239"))


if __name__ == "__main__":
    unittest.main()
