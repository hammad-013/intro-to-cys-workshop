
- filter -> http
- filter -> http.request.method == "POST" 
- follow http stream
- filter -> ftp
- tshark -r pcaps/http-sample.pcap -Y "http.request.method == POST"
- tshark -r pcaps/http-sample.pcap -T fields -e ip.src -e ip.dst | head -10 -> show only ip
- tshark -r pcaps/http-sample.pcap -T fields -e ip.src -e ip.dst | sort | uniq -> unique ip
- tshark -r pcaps/http-sample.pcap -Y "http.request" -T fields -e http.host -e http.request.uri -> extract http hosts **"Now you can see everywhere the user went. Imagine doing this on 1000 PCAP files at once."**

## anomaly detection

**port scans**
```
tshark -r port-scan.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e ip.src -e tcp.dstport | \
  awk '{count[$1]++} END {for(ip in count) print count[ip], ip}' | \
  sort -rn
  ```

**which ports are scanned**
```
tshark -r port-scan.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e tcp.dstport | sort -n | head -20
```

**dns-tunneling**
```
tshark -r pcaps/dns-tunneling.pcap -Y "dns.qry.name" \
  -T fields -e dns.qry.name | \
  awk '{if(length($0) > 40) print length($0), $0}'
```

```
echo "aGVsbG93b3JsZHRoaXNpc2RhdGFleGZpbHRyYXRpb24" | base64 -d
```

## brute-force

**identying rst flags**
```
tshark -r pcaps/brute-force.pcap -Y "tcp.flags.reset==1" \
  -T fields -e ip.dst | sort | uniq -c | sort -rn
```
