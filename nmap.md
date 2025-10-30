-v verbose output more detailed
nmap {target target target}
nmap {target/CIDR} -> 192.168.100.1/24
nmap {ip-range} -> 192.168.100.1-10
--exclude target
-e interface
-6 target ipv6
--reason why port open
--open show onlyopen ports
-F 100 ports
-sU udp scan
-sT tcp connect scan
-sS full handshake
-r random ports
-Pn donot ping
-sP ping only
-O OS detection
-sV service version detection
-A aggressive/advanced mode
-n donot resolve domain ip
-oN normal output
