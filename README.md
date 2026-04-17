# SNI-Spoof Scanner

A lightweight scanner designed to verify **SNI-spoof–compatible IP/SNI combinations** during heavy censorship environments—specifically inspired by the nationwide internet blackouts in Iran.

Traditional scanners fail because SNI-spoofing doesn’t behave like normal connectivity:  
- You *can’t* ping the server  
- DNS doesn’t resolve  
- You *can’t* open the whitelisted site directly  
- Yet the connection **works perfectly** when tunneled through real SNI-spoof logic  

So I built a scanner that connects **exactly** the same way the SNI-spoof client does.

This project uses a raw-socket sniffer + custom TLS ClientHello injection to reproduce the real bypass flow and accurately detect valid endpoints.

I'm not a networking expert, and I had never written a single line of Go before. This entire project was developed with the help of AI—turning an idea into a fully working tool.  
It is built on top of the source code from this project:  
https://github.com/selfishblackberry177/sni-spoof/

---

## Build Instructions

You need **Go 1.22+** installed.

Clone the repository:

```bash
git clone https://github.com/yourusername/sni-spoof-scanner
cd sni-spoof-scanner
```

Build the binary:

```bash
go build -o scanner
```

Because this tool uses raw sockets, you must run it as **root** (or with CAP_NET_RAW on Linux).

---

## Usage

```bash
sudo ./scanner \
  -cidrs=104.16.0.0/24 \
  -domain=cloudflare.com \  # random blocked website behind cloudflare
  -fake-snis=hcaptcha.com \ # white listed domain
  -threads=50 \
  -timeout=2 \
  -retries=1 \
  -out=live.txt
```

Results are saved in:

```
IP,Domain,FakeSNI
```

---

## Why I Wrote This

During the Iranian internet shutdowns, people had almost no reliable way to test whether an IP actually worked with SNI-spoofing.  
I needed a tool that behaved *exactly like the real bypass method*, not like regular scanners that fail immediately.  

This project exists to help people survive censorship—not to harm or exploit anything.

---

## Disclaimer

This tool is provided **for research, censorship-circumvention testing, and educational use only.**  
Use responsibly and in accordance with local laws.