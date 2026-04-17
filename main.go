// === FILE NAME: main.go ===
package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---- TLS ClientHello template (517 bytes) ----
const tplHexBody = "1603010200010001fc030341d5b549d9cd1adfa7296c8418d157dc7b624c842824ff493b9375bb48d34f2b20bf018bcc90a7c89a230094815ad0c15b736e38c01209d72d282cb5e2105328150024130213031301c02cc030c02bc02fcca9cca8c024c028c023c027009f009e006b006700ff0100018f0000000b00090000066d63692e6972000b000403000102000a00160014001d0017001e0019001801000101010201030104002300000010000e000c02683208687474702f312e310016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d0020435bacc4d05f9d41fef44ab3ad55616c36e0613473e2338770efdaa98693d217001500d5"

var tpl []byte

func init() {
	body, err := hex.DecodeString(tplHexBody)
	if err != nil {
		panic(err)
	}
	tpl = append(body, make([]byte, 517-len(body))...)
}

func buildClientHello(sni string) []byte {
	if len(sni) > 219 {
		panic("sni too long")
	}
	random := make([]byte, 32)
	sessID := make([]byte, 32)
	keyShare := make([]byte, 32)
	rand.Read(random)
	rand.Read(sessID)
	rand.Read(keyShare)

	sniBytes := []byte(sni)
	padLen := 219 - len(sniBytes)
	out := make([]byte, 0, 517)
	out = append(out, tpl[:11]...)
	out = append(out, random...)
	out = append(out, 0x20)
	out = append(out, sessID...)
	out = append(out, tpl[76:120]...)
	out = be16(out, uint16(len(sniBytes)+5))
	out = be16(out, uint16(len(sniBytes)+3))
	out = append(out, 0x00)
	out = be16(out, uint16(len(sniBytes)))
	out = append(out, sniBytes...)
	out = append(out, tpl[127+6:262+6]...)
	out = append(out, keyShare...)
	out = append(out, 0x00, 0x15)
	out = be16(out, uint16(padLen))
	out = append(out, make([]byte, padLen)...)
	if len(out) != 517 {
		panic(fmt.Sprintf("bad size: %d", len(out)))
	}
	return out
}

func be16(b []byte, v uint16) []byte {
	var x [2]byte
	binary.BigEndian.PutUint16(x[:], v)
	return append(b, x[:]...)
}

// ---- Globals ----

var (
	localIP        net.IP
	ifaceName      string
	ifaceIdx       int
	rawFd          int
	targetPort     int
	activePayloads sync.Map // Map: target IP string -> active fake ClientHello []byte
)

type portState struct {
	mu       sync.Mutex
	synSeq   uint32
	fakeSent bool
	done     chan struct{}
	fake     []byte // Specific fake payload for this connection
}

var ports sync.Map // Map: local ephemeral port -> *portState

// ---- Checksums ----

func ipHdrLen(b []byte) int { return int(b[0]&0x0f) * 4 }

func sum16(b []byte) uint32 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)&1 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return s
}

func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

func ipChecksum(iph []byte) uint16 { return fold(sum16(iph)) }

func tcpChecksum(iph, tcpAndPayload []byte) uint16 {
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], iph[12:16])
	copy(pseudo[4:8], iph[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcpAndPayload)))
	return fold(sum16(pseudo) + sum16(tcpAndPayload))
}

func buildFakeFrame(tpl []byte, isn uint32, fake []byte) []byte {
	ipOff := 14
	ihl := ipHdrLen(tpl[ipOff:])
	tcpOff := ipOff + ihl
	tcpHL := int(tpl[tcpOff+12]>>4) * 4

	hdrs := tpl[:tcpOff+tcpHL]
	out := make([]byte, 0, len(hdrs)+len(fake))
	out = append(out, hdrs...)
	out = append(out, fake...)

	binary.BigEndian.PutUint16(out[ipOff+2:ipOff+4], uint16(len(out)-ipOff))
	id := binary.BigEndian.Uint16(out[ipOff+4 : ipOff+6])
	binary.BigEndian.PutUint16(out[ipOff+4:ipOff+6], id+1)
	out[ipOff+10], out[ipOff+11] = 0, 0
	binary.BigEndian.PutUint16(out[ipOff+10:ipOff+12], ipChecksum(out[ipOff:ipOff+ihl]))

	out[tcpOff+13] |= 0x08 // PSH
	seq := isn + 1 - uint32(len(fake))
	binary.BigEndian.PutUint32(out[tcpOff+4:tcpOff+8], seq)
	out[tcpOff+16], out[tcpOff+17] = 0, 0
	binary.BigEndian.PutUint16(out[tcpOff+16:tcpOff+18],
		tcpChecksum(out[ipOff:ipOff+ihl], out[tcpOff:]))
	return out
}

// ---- Sniffer ----

func sniffLoop() {
	buf := make([]byte, 65536)
	for {
		n, err := recvFrame(buf)
		if err != nil {
			continue
		}
		if n < 14+20+20 {
			continue
		}
		pkt := buf[:n]
		if binary.BigEndian.Uint16(pkt[12:14]) != 0x0800 {
			continue
		}
		ip := pkt[14:]
		if ip[0]>>4 != 4 || ip[9] != 6 {
			continue
		}
		ihl := ipHdrLen(ip)
		src := net.IP(ip[12:16])
		dst := net.IP(ip[16:20])
		tcp := ip[ihl:]
		flags := tcp[13]
		dataOff := int(tcp[12]>>4) * 4
		plen := len(tcp) - dataOff

		srcPort := binary.BigEndian.Uint16(tcp[0:2])
		dstPort := binary.BigEndian.Uint16(tcp[2:4])

		const (
			FIN = 1 << 0
			SYN = 1 << 1
			RST = 1 << 2
			ACK = 1 << 4
		)

		outbound := src.Equal(localIP) && dstPort == uint16(targetPort)
		inbound := dst.Equal(localIP) && srcPort == uint16(targetPort)

		if outbound {
			seq := binary.BigEndian.Uint32(tcp[4:8])

			if flags&SYN != 0 && flags&ACK == 0 {
				// Determine which fake payload to inject based on the IP being processed
				v, ok := activePayloads.Load(dst.String())
				if !ok {
					continue // Not an IP actively being checked by our workers
				}
				fakePayload := v.([]byte)

				ps := &portState{
					synSeq: seq,
					done:   make(chan struct{}),
					fake:   fakePayload,
				}
				ports.Store(srcPort, ps)
				continue
			}

			if flags&ACK != 0 && flags&(SYN|FIN|RST) == 0 && plen == 0 {
				v, ok := ports.Load(srcPort)
				if !ok {
					continue
				}
				ps := v.(*portState)
				ps.mu.Lock()
				if ps.fakeSent {
					ps.mu.Unlock()
					continue
				}
				ps.fakeSent = true
				synSeq := ps.synSeq
				fakePayload := ps.fake
				ps.mu.Unlock()

				tplCopy := append([]byte(nil), pkt...)
				go func() {
					time.Sleep(1 * time.Millisecond)
					frame := buildFakeFrame(tplCopy, synSeq, fakePayload)
					_ = sendFrame(frame)
				}()
			}
		}

		if inbound {
			ackNum := binary.BigEndian.Uint32(tcp[8:12])
			if flags&ACK != 0 && flags&(SYN|FIN|RST) == 0 && plen == 0 {
				v, ok := ports.Load(dstPort)
				if !ok {
					continue
				}
				ps := v.(*portState)
				ps.mu.Lock()
				if ps.fakeSent && ackNum == ps.synSeq+1 {
					select {
					case <-ps.done:
					default:
						close(ps.done) // Fake Confirmed!
					}
				}
				ps.mu.Unlock()
			}
		}
	}
}

// ---- Scanner Logic ----

func tryCheck(ip net.IP, domain string, timeout time.Duration) bool {
	addr := fmt.Sprintf("%s:%d", ip.String(), targetPort)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()

	port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	defer ports.Delete(port)

	var ps *portState
	for i := 0; i < 100; i++ {
		if v, ok := ports.Load(port); ok {
			ps = v.(*portState)
			break
		}
		time.Sleep(1 * time.Millisecond)
	}
	if ps == nil {
		return false
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ps.done:
		// Spoof ignored by server, bypassed DPI successfully.
	case <-timer.C:
		return false
	}

	// Final verification: Initiate real TLS payload.
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true,
	})
	tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		return false
	}

	return true
}

func checkTarget(ip net.IP, domain string, fakeSNI string, timeout time.Duration, retries int) bool {
	// Register the active fake payload for this target IP in the map
	// so the sniffer knows what to inject when it sees the SYN
	payload := buildClientHello(fakeSNI)
	activePayloads.Store(ip.String(), payload)
	defer activePayloads.Delete(ip.String())

	for r := 0; r <= retries; r++ {
		if tryCheck(ip, domain, timeout) {
			return true
		}
	}
	return false
}

// ---- Setup & Helpers ----

func getLocalIPAndIface() (net.IP, string, int) {
	c, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		log.Fatal("Could not determine default route: ", err)
	}
	defer c.Close()
	lip := c.LocalAddr().(*net.UDPAddr).IP.To4()
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if ok && ipn.IP.To4() != nil && ipn.IP.Equal(lip) {
				return lip, iface.Name, iface.Index
			}
		}
	}
	log.Fatalf("no interface for local IP %s", lip)
	return nil, "", 0
}

func getIPsFromCIDR(cidrStr string) []net.IP {
	ip, ipnet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		parsedIP := net.ParseIP(cidrStr)
		if parsedIP != nil {
			return []net.IP{parsedIP.To4()}
		}
		log.Fatalf("Invalid CIDR or IP: %s", cidrStr)
		return nil
	}
	var ips []net.IP
	for i := ip.Mask(ipnet.Mask); ipnet.Contains(i); inc(i) {
		if len(i) == 4 || i.To4() != nil {
			v4 := i.To4()
			if v4[3] == 0 || v4[3] == 255 {
				continue // Skip .0 network and .255 broadcast
			}
		}
		clone := make(net.IP, len(i))
		copy(clone, i)
		ips = append(ips, clone.To4())
	}
	return ips
}

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func parseCIDRs(cidrsStr string) []net.IP {
	var ips []net.IP
	for _, part := range strings.Split(cidrsStr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		ips = append(ips, getIPsFromCIDR(part)...)
	}
	return ips
}

func main() {
	cidrsFlag := flag.String("cidrs", "", "Comma-separated target IPs or CIDRs (e.g., 104.16.0.0/24,1.1.1.1)")
	domainFlag := flag.String("domain", "", "Single blocked domain to check")
	fakeSNIsFlag := flag.String("fake-snis", "mci.ir", "Comma-separated whitelisted SNIs to spoof")
	threadsFlag := flag.Int("threads", 5, "Number of concurrent threads")
	timeoutFlag := flag.Int("timeout", 2, "Timeout in seconds per phase")
	retriesFlag := flag.Int("retries", 1, "Number of retries per target")
	outFileFlag := flag.String("out", "live.txt", "File to save successful combinations")
	portFlag := flag.Int("port", 443, "Target port")

	flag.Parse()

	if *cidrsFlag == "" || *domainFlag == "" {
		fmt.Println("Usage: sudo ./scanner -cidrs=1.1.1.1,104.16.0.0/24 -domain=blocked.com -fake-snis=mci.ir,zharf.ir")
		flag.PrintDefaults()
		os.Exit(1)
	}

	targetPort = *portFlag
	localIP, ifaceName, ifaceIdx = getLocalIPAndIface()

	if err := openRaw(); err != nil {
		log.Fatal("Could not open raw socket (are you root?): ", err)
	}

	fmt.Printf("Interface: %s (%s)\n", ifaceName, localIP)
	go sniffLoop()

	ips := parseCIDRs(*cidrsFlag)
	
	fakeSNIs := strings.Split(*fakeSNIsFlag, ",")
	for i := range fakeSNIs {
		fakeSNIs[i] = strings.TrimSpace(fakeSNIs[i])
	}

	totalTasks := len(ips) * len(fakeSNIs)
	fmt.Printf("Starting scan. Loaded %d IPs and %d Fake SNIs (Total %d checks)\n", len(ips), len(fakeSNIs), totalTasks)

	type Result struct {
		IP      net.IP
		FakeSNI string
		Valid   bool
	}

	ipTasks := make(chan net.IP, len(ips))
	results := make(chan Result, totalTasks)
	var wg sync.WaitGroup
	timeoutDur := time.Duration(*timeoutFlag) * time.Second

	// Worker Pool (Tasks are grouped by IP to ensure zero thread collision on activePayloads)
	for i := 0; i < *threadsFlag; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range ipTasks {
				// One thread processes all fake SNIs for a given IP
				for _, sni := range fakeSNIs {
					valid := checkTarget(ip, *domainFlag, sni, timeoutDur, *retriesFlag)
					if valid {
						fmt.Printf("[+] SUCCESS: %s -> %s (Fake: %s)\n", ip, *domainFlag, sni)
					}
					results <- Result{IP: ip, FakeSNI: sni, Valid: valid}
				}
			}
		}()
	}

	// Output writer setup
	outFile, err := os.OpenFile(*outFileFlag, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatal(err)
	}
	defer outFile.Close()

	var checked, worked, invalid int32

	// Collect Results
	go func() {
		for res := range results {
			atomic.AddInt32(&checked, 1)
			if res.Valid {
				atomic.AddInt32(&worked, 1)
				outFile.WriteString(fmt.Sprintf("%s,%s,%s\n", res.IP.String(), *domainFlag, res.FakeSNI))
			} else {
				atomic.AddInt32(&invalid, 1)
			}
		}
	}()

	// Feed IPs to workers
	for _, ip := range ips {
		ipTasks <- ip
	}
	close(ipTasks)
	
	wg.Wait()
	close(results)

	fmt.Println("----------------------------------------")
	fmt.Printf("Done! Checked: %d | Worked: %d | Invalid: %d\n", checked, worked, invalid)
	fmt.Printf("Results saved to %s (Format: IP,Domain,FakeSNI)\n", *outFileFlag)
}