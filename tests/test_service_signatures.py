from reconx.scanners.service_signatures import ServiceIdentifier


def make_identifier():
    return ServiceIdentifier.from_files()


def test_openssh_banner():
    identity = make_identifier().identify(22, "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8")
    assert identity.name == "ssh"
    assert identity.product == "OpenSSH"
    assert identity.version == "7.2p2"


def test_vsftpd_banner():
    identity = make_identifier().identify(21, "220 (vsFTPd 2.3.4)")
    assert identity.product == "vsftpd"
    assert identity.version == "2.3.4"


def test_apache_header():
    banner = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n"
    identity = make_identifier().identify(80, banner)
    assert identity.product == "Apache"
    assert identity.version == "2.4.49"


def test_port_name_without_banner():
    identity = make_identifier().identify(22, None)
    assert identity.name == "ssh"
    assert identity.product is None


def test_unknown_banner_keeps_port_name():
    identity = make_identifier().identify(3306, "garbage-bytes")
    assert identity.name == "mysql"
