
---
## Objective
Capture my own network traffic with Wireshark and identify the building blocks of a normal web connection : DNS query and response, the TCP three-way handshake, HTTP vs HTTPS traffic, and the source/destination IPs and ports. 
The goal is to learn what "normal" looks like, so I can spot abnormal traffic later as a SOC analyst.
## Environment

| Item               | Detail                                                                      |
| ------------------ | --------------------------------------------------------------------------- |
| Machine            | Laptop (Dell Vostro, Ryzen 3, 24GB RAM)                                     |
| Capture tool       | Wireshark (version :  4.6.10)                                               |
| Traffic generator  | `curl` (HTTP and HTTPS requests to `neverssl.com`)                          |
| Interface captured | Wi-Fi                                                                       |
| Test site          | `neverssl.com` (a site that serves plain HTTP on purpose, safe for testing) |

## What I captured
- File : lab01_basic_capture.pcapng (322 packets, about 27 seconds)
- Actions performed during capture :
	1. curl http://neverssl.com (plain HTTP, port 80)
	2. curl https://neverssl.com (HTTPS, port 443)
- Note : the raw capture also contains unrelated background traffic from my laptop (other DNS lookups and reverse lookups). I used display filters to isolate only the `neverssl.com` traffic, below. The raw file is not published because it contains personal network details.
#### Filters used

| Purpose                          | Filter                                     |
| -------------------------------- | ------------------------------------------ |
| DNS for the test site            | dns.qry.name == "neverssl.com"             |
| HTTP handshake and request       | frame.number >= 234 && frame.number <= 238 |
| HTTPS handshake and Client Hello | frame.number >= 281 && frame.number <= 285 |
| All SYN packets                  | tcp.flags.syn == 1                         |

## Screenshots
![[01-dns-query.png]]
1. *DNS query (packet #230). My laptop (`10.221.170.186`, source port 65384) asks the DNS server (`10.221.170.51`, destination port 53) for the IPv4 address of `neverssl.com`.*
![[02-dns-response.png]]
2. *DNS response (packet #232). The DNS server answers with `34.223.124.45`, the address of `neverssl.com`. Wireshark links it back to the request in packet #230.*
![[03-tcp-handshake-http.png]]
3. *TCP three-way handshake to port 80 (packets #234, #236, #237). My laptop sends SYN, the server replies SYN-ACK, and my laptop confirms with ACK. Packet #235 is the parallel IPv4 attempt, which got no reply.*
![[04-http-get.png]]
4. *HTTP GET request (packet #238). The plain-text request shows `Host: neverssl.com` and `User-Agent: curl`. HTTP is readable because it is not encrypted.*
![[05-tls-client-hello.png]]
5. *TLS Client Hello over HTTPS (packet #285). The server name `neverssl.com` is visible in the `server_name` extension, even though the rest of the HTTPS session is encrypted.*
![[06-ip-and-ports.png]]
6. *Source and destination IPs and ports (packet #234). Source port 63673 is random, and destination port 80 identifies HTTP. The laptop's IPv6 address and the server's IPv6 address are shown above the ports.*
## DNS Observation
Before connecting, my laptop had to find the IP address of neverssl.com

| Packet  | Direction                     | Detail                                                                                  |
| ------- | ----------------------------- | --------------------------------------------------------------------------------------- |
| 230     | Query (A record)              | `10.221.170.186:65384` → `10.221.170.51:53` asks for the IPv4 address of `neverssl.com` |
| 232     | Response                      | `10.221.170.51:53` → `10.221.170.186:65384` answers `34.223.124.45`                     |
| 231/233 | Query/response  (AAAA record) | The IPv6 lookup, answered with <br>`2600:1f13:37c:1400:ba21:7165:5fc7:736e`             |
#### What I noticed :
- DNS runs over UDP, destination port 53, to my network's DNS server (`10.221.170.51`)
- The source port (65384) is random. My laptop picks a new one for each request, and the reply comes back to the same port.
- The query and the response have source and destination swapped.
- The answer IP from DNS is the same address my laptop then connected to.
## TCP Observation
Three-way handshake (HTTP, port 80)

| Packet | Flag    | Meaning                                                                                                                              |
| ------ | ------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| 234    | SYN     | Laptop (`2409:40d0:3106:dd34:1523:48f4:f112:d3f0`, port 63673) asks to connect to `2600:1f13:37c:1400:ba21:7165:5fc7:736e` , port 80 |
| 236    | SYN-ACK | Server accepts                                                                                                                       |
| 237    | ACK     | Laptop confirms, connection open                                                                                                     |
Right after the handshake, packet 238 is `GET / HTTP/1.1` with `Host : neverssl.com` and `User-Agent : curl`. It is readable plain text, and The server's `HTTP/1.1 200 OK` response starts in packet 242, and Wireshark reassembles it in packet 245.
#### HTTPS (port 443)
- Packets 281 (SYN), 283 (SYN-ACK), 284 (ACK) are the same handshake, but to destination port 443.
- Packet 285 is the TLS Client Hello. The server name neverssl.com is visible in it, but HTTPS content after the handshake is encrypted, unlike the readable HTTP request.
#### Addresses and ports summary

| Field                   | Value                                                                                |
| ----------------------- | ------------------------------------------------------------------------------------ |
| Source IP   (laptop)    | `10.221.170.186` (IPv4, private) /  `2409:40d0:3106:dd34:1523:48f4:f112:d3f0` (IPv6) |
| Destination IP (server) | `34.223.124.45` (IPv4) / `2600:1f13:37c:1400:ba21:7165:5fc7:736e` (IPv6)             |
| Source ports            | Random high numbers (e.g. 63673, 63675)                                              |
| Destination ports       | 53 (DNS), 80 (HTTP), 443 (HTTPS)                                                     |
#### Interesting finding : IPv4 and IPv6 at the same time.
My laptop sent SYNs over both IPv6 (234, 281) and IPv4 (235, 282) at once. The IPv6 connection completed and was used. The IPv4 SYN at 235 got no reply in my capture. At 282 the server did answer with a SYN-ACK (287), but my laptop never sent the final ACK, so the server repeated the SYN-ACK(314, 319). This is the normal "try both, keep the faster one" behavior, not an attack. The same pattern, with many handshakes that never finish, could point to a port scan.
#### How this applies in a SOC
- DNS : malware often contacts strange or random-looking domains. Knowing a normal query and response helps me spot those in DNS logs.
- Handshake : a normal handshake is SYN, SYN-ACK, ACK. Many SYNs without completion from one IP is a pattern worth checking for scanning.
- HTTP vs HTTPS : plain HTTP exposes the request and any credentials. For HTTPS I can still see the destination IP, port, and server name, so I investigate those and the traffic volume.
- IPs and ports : SOC alerts report source IP, destination IP, and destination port. This lab practiced reading them quickly.
## What I learned
- A web connection follows a fixed order : DNS lookup, then TCP handshake, then HTTP (readable) or HTTPS (encrypted).
- Source ports are random and temporary, while destination ports identify the service (53, 80, 443).
- One capture contains a lot of unrelated traffic, so display filters are essential for finding what matters.
- Unusual-looking packets are not always malicious.  The unanswered IPv4 SYN was normal behavior, and I confirmed it by checking the surrounding packets before judging it.
