#!/usr/bin/env python3
"""
Wireshark Lab PCAP File Generator
Generates a realistic packet capture file for network analysis training
"""

from scapy.all import *
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
import random
from PIL import Image, ImageDraw, ImageFont
import io

# Disable verbose output
conf.verb = 0

packets = []

# Define IP addresses
client_ip = "192.168.1.100"
dns_server = "8.8.8.8"
bing_server1 = "204.79.197.200"
bing_server2 = "13.107.21.200"
cnet_server = "104.108.115.67"
random_servers = [
    "172.217.14.206", "151.101.1.140", "93.184.216.34",
    "199.232.69.194", "185.199.108.153", "140.82.121.3",
    "52.84.150.90", "13.225.78.75", "104.244.42.129"
]

# Counter for timestamps
base_time = 1634567890.0
time_offset = 0

def get_time():
    global time_offset
    time_offset += random.uniform(0.001, 0.5)
    return base_time + time_offset

# Create PNG image with "Password Hacking" text
print("[+] Creating PNG image with 'Password Hacking' text...")
img = Image.new('RGB', (400, 200), color='white')
draw = ImageDraw.Draw(img)

# Try to use a default font, fall back to basic if not available
try:
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 36)
except:
    try:
        font = ImageFont.truetype("arial.ttf", 36)
    except:
        font = ImageFont.load_default()

# Draw text on image
text = "Password Hacking"
# Get text bounding box for centering
bbox = draw.textbbox((0, 0), text, font=font)
text_width = bbox[2] - bbox[0]
text_height = bbox[3] - bbox[1]
x = (400 - text_width) // 2
y = (200 - text_height) // 2

# Draw background rectangle
draw.rectangle([x-10, y-10, x+text_width+10, y+text_height+10], fill='#2c3e50')
# Draw text
draw.text((x, y), text, fill='#ecf0f1', font=font)

# Save to bytes
img_bytes = io.BytesIO()
img.save(img_bytes, format='PNG')
png_data = img_bytes.getvalue()

print(f"[+] PNG image created ({len(png_data)} bytes)")

# ===== DNS TRAFFIC =====
print("[+] Generating DNS traffic...")

# Q1: First DNS request for bing.com
dns_query = Ether()/IP(src=client_ip, dst=dns_server)/UDP(sport=54321, dport=53)/\
            DNS(rd=1, qd=DNSQR(qname="bing.com"))
dns_query.time = get_time()
packets.append(dns_query)

# Q2: DNS response with first IP 204.79.197.200
dns_response = Ether()/IP(src=dns_server, dst=client_ip)/UDP(sport=53, dport=54321)/\
               DNS(id=dns_query[DNS].id, qr=1, aa=0, qd=DNSQR(qname="bing.com"),
                   an=DNSRR(rrname="bing.com", ttl=300, rdata=bing_server1)/
                      DNSRR(rrname="bing.com", ttl=300, rdata=bing_server2))
dns_response.time = get_time()
packets.append(dns_response)

# Additional DNS queries for realism
domains = ["google.com", "facebook.com", "youtube.com", "twitter.com", 
           "download.cnet.com", "microsoft.com", "cloudflare.com"]

for domain in domains:
    query = Ether()/IP(src=client_ip, dst=dns_server)/UDP(sport=random.randint(50000,60000), dport=53)/\
            DNS(rd=1, qd=DNSQR(qname=domain))
    query.time = get_time()
    packets.append(query)
    
    resp_ip = random.choice(random_servers)
    response = Ether()/IP(src=dns_server, dst=client_ip)/UDP(sport=53, dport=query[UDP].sport)/\
               DNS(id=query[DNS].id, qr=1, aa=0, qd=DNSQR(qname=domain),
                   an=DNSRR(rrname=domain, ttl=300, rdata=resp_ip))
    response.time = get_time()
    packets.append(response)

# ===== HTTP TRAFFIC TO BING =====
print("[+] Generating HTTP traffic to Bing...")

# TCP handshake to bing.com
syn = Ether()/IP(src=client_ip, dst=bing_server1)/TCP(sport=49152, dport=80, flags='S', seq=1000)
syn.time = get_time()
packets.append(syn)

syn_ack = Ether()/IP(src=bing_server1, dst=client_ip)/TCP(sport=80, dport=49152, flags='SA', seq=2000, ack=1001)
syn_ack.time = get_time()
packets.append(syn_ack)

ack = Ether()/IP(src=client_ip, dst=bing_server1)/TCP(sport=49152, dport=80, flags='A', seq=1001, ack=2001)
ack.time = get_time()
packets.append(ack)

# Q3: HTTP GET request with User-Agent
http_get = """GET /search?q=password+hacking HTTP/1.1\r
Host: www.bing.com\r
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:38.0) Gecko/20100101 Firefox/38.0 Iceweasel/38.7.1\r
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r
Accept-Language: en-US,en;q=0.5\r
Accept-Encoding: gzip, deflate\r
Connection: keep-alive\r
\r
"""

get_pkt = Ether()/IP(src=client_ip, dst=bing_server1)/TCP(sport=49152, dport=80, flags='PA', seq=1001, ack=2001)/Raw(load=http_get)
get_pkt.time = get_time()
packets.append(get_pkt)

# Q4: HTTP response with Server header
http_response = """HTTP/1.1 200 OK\r
Cache-Control: private, max-age=0\r
Content-Type: text/html; charset=utf-8\r
Content-Encoding: gzip\r
Vary: Accept-Encoding\r
Server: Microsoft-IIS/8.5\r
X-MSEdge-Ref: Ref A: 3F4C8B9D2E1A4F5B8C7D6E5F4G3H2I1J Ref B: CH1EDGE0101 Ref C: 2021-10-18T12:34:56Z\r
Date: Mon, 18 Oct 2021 12:34:56 GMT\r
Content-Length: 1532\r
\r
<html><head><title>Bing Search Results</title></head><body><h1>Search Results for: password hacking</h1></body></html>"""

resp_pkt = Ether()/IP(src=bing_server1, dst=client_ip)/TCP(sport=80, dport=49152, flags='PA', seq=2001, ack=1001+len(http_get))/Raw(load=http_response)
resp_pkt.time = get_time()
packets.append(resp_pkt)

# ===== HTTP TRAFFIC FOR IMAGE DOWNLOAD =====
print("[+] Generating image download traffic...")

# TCP handshake for image server
syn2 = Ether()/IP(src=client_ip, dst=bing_server1)/TCP(sport=49153, dport=80, flags='S', seq=3000)
syn2.time = get_time()
packets.append(syn2)

syn_ack2 = Ether()/IP(src=bing_server1, dst=client_ip)/TCP(sport=80, dport=49153, flags='SA', seq=4000, ack=3001)
syn_ack2.time = get_time()
packets.append(syn_ack2)

ack2 = Ether()/IP(src=client_ip, dst=bing_server1)/TCP(sport=49153, dport=80, flags='A', seq=3001, ack=4001)
ack2.time = get_time()
packets.append(ack2)

# Q5: HTTP GET for the specific PNG image
img_get = """GET /th?id=OIP.imgingest-5015644562731850884.png HTTP/1.1\r
Host: www.bing.com\r
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:38.0) Gecko/20100101 Firefox/38.0 Iceweasel/38.7.1\r
Accept: image/png,image/*;q=0.8,*/*;q=0.5\r
Accept-Language: en-US,en;q=0.5\r
Referer: https://www.bing.com/search?q=password+hacking\r
Connection: keep-alive\r
\r
"""

img_get_pkt = Ether()/IP(src=client_ip, dst=bing_server1)/TCP(sport=49153, dport=80, flags='PA', seq=3001, ack=4001)/Raw(load=img_get)
img_get_pkt.time = get_time()
packets.append(img_get_pkt)

# HTTP response with real PNG image
img_response = f"""HTTP/1.1 200 OK\r
Content-Type: image/png\r
Content-Length: {len(png_data)}\r
Content-Disposition: inline; filename="imgingest-5015644562731850884.png"\r
Server: Microsoft-IIS/8.5\r
Cache-Control: public, max-age=31536000\r
Last-Modified: Mon, 18 Oct 2021 10:00:00 GMT\r
Accept-Ranges: bytes\r
Date: Mon, 18 Oct 2021 12:35:10 GMT\r
\r
""".encode() + png_data

img_resp_pkt = Ether()/IP(src=bing_server1, dst=client_ip)/TCP(sport=80, dport=49153, flags='PA', seq=4001, ack=3001+len(img_get))/Raw(load=img_response)
img_resp_pkt.time = get_time()
packets.append(img_resp_pkt)

# ===== CNET DOWNLOAD TRAFFIC =====
print("[+] Generating CNET download traffic...")

# TCP handshake to CNET
syn3 = Ether()/IP(src=client_ip, dst=cnet_server)/TCP(sport=49154, dport=80, flags='S', seq=5000)
syn3.time = get_time()
packets.append(syn3)

syn_ack3 = Ether()/IP(src=cnet_server, dst=client_ip)/TCP(sport=80, dport=49154, flags='SA', seq=6000, ack=5001)
syn_ack3.time = get_time()
packets.append(syn_ack3)

ack3 = Ether()/IP(src=client_ip, dst=cnet_server)/TCP(sport=49154, dport=80, flags='A', seq=5001, ack=6001)
ack3.time = get_time()
packets.append(ack3)

# Q6: HTTP GET request to CNET with search query
cnet_get = """GET /download/search/?q=hacking+tools HTTP/1.1\r
Host: download.cnet.com\r
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:38.0) Gecko/20100101 Firefox/38.0 Iceweasel/38.7.1\r
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r
Accept-Language: en-US,en;q=0.5\r
Referer: https://www.bing.com/search?q=Hacking+Tools\r
Connection: keep-alive\r
\r
"""

cnet_pkt = Ether()/IP(src=client_ip, dst=cnet_server)/TCP(sport=49154, dport=80, flags='PA', seq=5001, ack=6001)/Raw(load=cnet_get)
cnet_pkt.time = get_time()
packets.append(cnet_pkt)

cnet_response = """HTTP/1.1 200 OK\r
Content-Type: text/html; charset=UTF-8\r
Server: Apache/2.4.41\r
Content-Length: 2048\r
Date: Mon, 18 Oct 2021 12:36:00 GMT\r
\r
<html><head><title>CNET Download Search Results</title></head><body><h1>Search Results for Hacking Tools</h1></body></html>"""

cnet_resp = Ether()/IP(src=cnet_server, dst=client_ip)/TCP(sport=80, dport=49154, flags='PA', seq=6001, ack=5001+len(cnet_get))/Raw(load=cnet_response)
cnet_resp.time = get_time()
packets.append(cnet_resp)

# ===== ADDITIONAL TRAFFIC FOR Q7 (89 IPv4 conversations) =====
print("[+] Generating additional traffic for multiple conversations...")

# Generate traffic to create approximately 89 IPv4 conversations
conversation_servers = random_servers + [
    f"10.0.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(30)
] + [
    f"172.16.{random.randint(1,31)}.{random.randint(1,255)}" for _ in range(25)
] + [
    f"192.168.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(25)
]

# Ensure we have enough unique servers
conversation_servers = list(set(conversation_servers))

for i, server in enumerate(conversation_servers[:85]):  # Already have 4 conversations above
    sport = 50000 + i
    
    # TCP conversation
    syn_x = Ether()/IP(src=client_ip, dst=server)/TCP(sport=sport, dport=80, flags='S', seq=7000+i*100)
    syn_x.time = get_time()
    packets.append(syn_x)
    
    syn_ack_x = Ether()/IP(src=server, dst=client_ip)/TCP(sport=80, dport=sport, flags='SA', seq=8000+i*100, ack=7001+i*100)
    syn_ack_x.time = get_time()
    packets.append(syn_ack_x)
    
    ack_x = Ether()/IP(src=client_ip, dst=server)/TCP(sport=sport, dport=80, flags='A', seq=7001+i*100, ack=8001+i*100)
    ack_x.time = get_time()
    packets.append(ack_x)
    
    # Some HTTP traffic
    if i % 3 == 0:
        http_req = f"""GET /page{i}.html HTTP/1.1\r
Host: server{i}.example.com\r
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:38.0) Gecko/20100101 Firefox/38.0 Iceweasel/38.7.1\r
Connection: keep-alive\r
\r
"""
        req_pkt = Ether()/IP(src=client_ip, dst=server)/TCP(sport=sport, dport=80, flags='PA', seq=7001+i*100, ack=8001+i*100)/Raw(load=http_req)
        req_pkt.time = get_time()
        packets.append(req_pkt)
        
        http_resp = f"""HTTP/1.1 200 OK\r
Content-Type: text/html\r
Server: nginx/1.18.0\r
Content-Length: 512\r
\r
<html><body>Page {i}</body></html>"""
        resp_pkt = Ether()/IP(src=server, dst=client_ip)/TCP(sport=80, dport=sport, flags='PA', seq=8001+i*100, ack=7001+i*100+len(http_req))/Raw(load=http_resp)
        resp_pkt.time = get_time()
        packets.append(resp_pkt)

# Add some ICMP and UDP traffic for variety
print("[+] Adding ICMP and UDP traffic...")
for i in range(20):
    icmp_pkt = Ether()/IP(src=client_ip, dst=random.choice(random_servers))/ICMP()
    icmp_pkt.time = get_time()
    packets.append(icmp_pkt)

# Add more DNS queries
print("[+] Adding additional DNS queries...")
additional_domains = [
    "github.com", "stackoverflow.com", "reddit.com", "amazon.com",
    "netflix.com", "linkedin.com", "instagram.com", "whatsapp.com",
    "zoom.us", "dropbox.com", "adobe.com", "apple.com"
]

for domain in additional_domains:
    query = Ether()/IP(src=client_ip, dst=dns_server)/UDP(sport=random.randint(50000,60000), dport=53)/\
            DNS(rd=1, qd=DNSQR(qname=domain))
    query.time = get_time()
    packets.append(query)
    
    resp_ip = random.choice(random_servers)
    response = Ether()/IP(src=dns_server, dst=client_ip)/UDP(sport=53, dport=query[UDP].sport)/\
               DNS(id=query[DNS].id, qr=1, aa=0, qd=DNSQR(qname=domain),
                   an=DNSRR(rrname=domain, ttl=300, rdata=resp_ip))
    response.time = get_time()
    packets.append(response)

# Write packets to PCAP file
print(f"[+] Writing {len(packets)} packets to wireshark_lab.pcap...")
wrpcap("wireshark_lab.pcap", packets)

print("[✓] PCAP file generated successfully!")
print(f"[✓] Total packets: {len(packets)}")
print("\n[*] Expected answers:")
print("    Q1: bing.com")
print("    Q2: 204.79.197.200")
print("    Q3: Mozilla/5.0 (X11; Linux x86_64; rv:38.0) Gecko/20100101 Firefox/38.0 Iceweasel/38.7.1")
print("    Q4: Microsoft-IIS/8.5")
print("    Q5: Password Hacking (visible text on image)")
print("    Q6: ~89 IPv4 conversations")
print("    Q7: Hacking Tools")
print("\n[!] Note: Requires PIL/Pillow library: pip install pillow")
