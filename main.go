package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dpiChain    = "TORRENT_DPI"
	banChain    = "TORRENT_BAN"
	peerChain   = "TORRENT_PEERS"
	banTable    = "raw"
	banHook     = "PREROUTING"
	storageFile = "/var/lib/torrent-blocker/blocked.json"
)

var (
	banDuration = 10 * time.Minute
	logFile     = ""
	torrentTag  = "TORRENT"
	ipRegex     = regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)`)
	bypassIPs   = map[string]bool{"127.0.0.1": true, "::1": true}
)

var (
	blockedMu  sync.Mutex
	blockedIPs = map[string]*blockInfo{}
)

var (
	peerMu  sync.Mutex
	peerIPs = map[string]bool{}
)

type blockInfo struct {
	IP      string    `json:"ip"`
	Blocked time.Time `json:"blocked"`
	Until   time.Time `json:"until"`
}

type signature struct {
	proto   string
	pattern string
	hex     string
	dport   int
}

var signatures = []signature{
	{proto: "tcp", hex: "|13|BitTorrent protocol"},
	{proto: "tcp", pattern: "announce?info_hash="},
	{proto: "tcp", pattern: "/scrape?info_hash="},
	{proto: "udp", hex: "|0000041727101980|"},
	{proto: "udp", pattern: "d1:ad2:id20:"},
	{proto: "udp", pattern: "d1:rd2:id20:"},
	{proto: "udp", pattern: "1:q9:get_peers"},
	{proto: "udp", pattern: "1:q13:announce_peer"},
	{proto: "udp", pattern: "1:q9:find_node"},
	{proto: "udp", pattern: "1:q4:vote"},
	{proto: "udp", pattern: "1:q17:sample_infohashes"},
	{proto: "udp", pattern: "1:eli201e"},
	{proto: "udp", pattern: "1:eli203e"},
	{pattern: "d8:announce"},
	{pattern: "d13:announce-list"},
	{pattern: "13:piece length"},
	{pattern: "4:infod"},
	{pattern: "11:ut_metadata"},
	{pattern: "5:ut_pex"},
	{pattern: "8:msg_type"},
	{proto: "tcp", pattern: "User-Agent: uTorrent"},
	{proto: "tcp", pattern: "User-Agent: BitTorrent"},
	{proto: "tcp", pattern: "User-Agent: qBittorrent"},
	{proto: "tcp", pattern: "User-Agent: Transmission"},
	{proto: "tcp", pattern: "User-Agent: Deluge"},
	{proto: "tcp", pattern: "User-Agent: libtorrent"},
	{proto: "tcp", pattern: "User-Agent: Aria2"},
	{proto: "tcp", pattern: "utorrent.com"},
	{proto: "udp", pattern: "utorrent.com"},
	{proto: "tcp", pattern: "bench.utp.st"},
	{proto: "udp", pattern: "bench.utp.st"},
	{dport: 53, pattern: "router.bittorrent.com"},
	{dport: 53, pattern: "router.utorrent.com"},
	{dport: 53, pattern: "dht.transmissionbt.com"},
	{dport: 53, pattern: "dht.libtorrent.org"},
	{dport: 53, pattern: "dht.aelitis.com"},
	{dport: 53, pattern: "opentrackr"},
	{dport: 53, pattern: "openbittorrent"},
	{dport: 53, pattern: "explodie.org"},
	{dport: 53, pattern: "internetwarriors"},
	{dport: 53, pattern: "leechers-paradise"},
	{dport: 53, pattern: "coppersurfer"},
	{dport: 53, pattern: "torrent.eu.org"},
	{dport: 53, pattern: "9.rarbg"},
	{dport: 53, pattern: "tracker2.itzmx"},
	{dport: 53, pattern: "retracker"},
	{dport: 53, pattern: "nyaa.tracker"},
	{dport: 53, pattern: "open.stealth.si"},
	{dport: 53, pattern: "tracker.tiny-vps"},
	{dport: 53, pattern: "tracker.bt-hash"},
	{dport: 53, pattern: "bt1.archive.org"},
	{dport: 53, pattern: "bt2.archive.org"},
}

var torrentPorts = []string{
	"6881:6999", "6969", "2710", "1337",
	"4662", "4661", "4672", "4665", "6880",
	"411", "412", "1214", "4242",
}

func cleanupDPI() {
	for _, chain := range []string{"OUTPUT", "FORWARD"} {
		exec.Command("iptables", "-D", chain, "-j", dpiChain).Run()
		exec.Command("ip6tables", "-D", chain, "-j", dpiChain).Run()
	}
	exec.Command("iptables", "-F", dpiChain).Run()
	exec.Command("iptables", "-X", dpiChain).Run()
	exec.Command("ip6tables", "-F", dpiChain).Run()
	exec.Command("ip6tables", "-X", dpiChain).Run()
	for _, ipt := range []string{"iptables", "ip6tables"} {
		for _, proto := range []string{"tcp", "udp"} {
			for _, port := range torrentPorts {
				for _, chain := range []string{"OUTPUT", "FORWARD"} {
					exec.Command(ipt, "-D", chain, "-p", proto, "--dport", port, "-j", "DROP").Run()
				}
			}
		}
	}
}

func cleanupBan() {
	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-t", banTable, "-D", banHook, "-j", banChain).Run()
		exec.Command(ipt, "-t", banTable, "-F", banChain).Run()
		exec.Command(ipt, "-t", banTable, "-X", banChain).Run()
	}
}

func cleanupPeers() {
	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-D", "OUTPUT", "-j", peerChain).Run()
		exec.Command(ipt, "-D", "FORWARD", "-j", peerChain).Run()
		exec.Command(ipt, "-F", peerChain).Run()
		exec.Command(ipt, "-X", peerChain).Run()
	}
}

func cleanup() {
	cleanupDPI()
	cleanupBan()
	cleanupPeers()
}

func initBanChain() {
	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-t", banTable, "-N", banChain).Run()
		exec.Command(ipt, "-t", banTable, "-I", banHook, "1", "-j", banChain).Run()
	}
}

func initPeerChain() {
	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-N", peerChain).Run()
		exec.Command(ipt, "-I", "OUTPUT", "1", "-j", peerChain).Run()
		exec.Command(ipt, "-I", "FORWARD", "1", "-j", peerChain).Run()
	}
}

func blockPeer(ip string) {
	if bypassIPs[ip] {
		return
	}
	peerMu.Lock()
	if peerIPs[ip] {
		peerMu.Unlock()
		return
	}
	peerIPs[ip] = true
	peerMu.Unlock()

	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-A", peerChain, "-d", ip, "-j", "DROP").Run()
	}
	exec.Command("conntrack", "-D", "-d", ip).Run()
	exec.Command("conntrack", "-D", "-s", ip).Run()
}

func banIP(ip string) {
	if bypassIPs[ip] {
		return
	}
	blockedMu.Lock()
	if _, exists := blockedIPs[ip]; exists {
		blockedMu.Unlock()
		return
	}
	info := &blockInfo{IP: ip, Blocked: time.Now(), Until: time.Now().Add(banDuration)}
	blockedIPs[ip] = info
	blockedMu.Unlock()

	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-t", banTable, "-A", banChain, "-s", ip, "-j", "DROP").Run()
	}
	conntrackDrop(ip)
	saveStorage()
	log.Printf("BANNED %s for %v", ip, banDuration)

	go func() {
		time.Sleep(banDuration)
		unbanIP(ip)
	}()
}

func unbanIP(ip string) {
	blockedMu.Lock()
	if _, exists := blockedIPs[ip]; !exists {
		blockedMu.Unlock()
		return
	}
	delete(blockedIPs, ip)
	blockedMu.Unlock()

	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-t", banTable, "-D", banChain, "-s", ip, "-j", "DROP").Run()
	}
	saveStorage()
	log.Printf("UNBANNED %s", ip)
}

func conntrackDrop(ip string) {
	exec.Command("conntrack", "-D", "-s", ip).Run()
	exec.Command("conntrack", "-D", "-d", ip).Run()
}

func saveStorage() {
	blockedMu.Lock()
	data, _ := json.Marshal(blockedIPs)
	blockedMu.Unlock()
	os.MkdirAll("/var/lib/torrent-blocker", 0750)
	os.WriteFile(storageFile, data, 0640)
}

func loadStorage() {
	data, err := os.ReadFile(storageFile)
	if err != nil {
		return
	}
	var loaded map[string]*blockInfo
	if json.Unmarshal(data, &loaded) != nil {
		return
	}
	now := time.Now()
	for ip, info := range loaded {
		if now.Before(info.Until) {
			blockedIPs[ip] = info
			for _, ipt := range []string{"iptables", "ip6tables"} {
				exec.Command(ipt, "-t", banTable, "-A", banChain, "-s", ip, "-j", "DROP").Run()
			}
			remaining := info.Until.Sub(now)
			log.Printf("restored ban: %s (%v remaining)", ip, remaining.Truncate(time.Second))
			go func(ip string, d time.Duration) {
				time.Sleep(d)
				unbanIP(ip)
			}(ip, remaining)
		}
	}
}

func startLogMonitor() {
	if logFile == "" {
		return
	}
	go func() {
		for {
			monitorLog(logFile)
			time.Sleep(2 * time.Second)
		}
	}()
	log.Printf("log monitor started: %s (tag=%s)", logFile, torrentTag)
}

func monitorLog(path string) {
	f, err := os.Open(path)
	if err != nil {
		log.Printf("log open error: %v", err)
		return
	}
	defer f.Close()

	// read from BEGINNING to catch existing TORRENT entries
	reader := bufio.NewReader(f)

	// match pattern: "-> TORRENT]"
	tagPattern := "-> " + torrentTag + "]"

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				time.Sleep(500 * time.Millisecond)
				// handle log rotation (file truncated/recreated)
				info, serr := os.Stat(path)
				if serr != nil {
					return
				}
				pos, _ := f.Seek(0, io.SeekCurrent)
				if info.Size() < pos {
					f.Seek(0, io.SeekStart)
					reader.Reset(f)
				}
				continue
			}
			return
		}

		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, tagPattern) {
			continue
		}

		clientIP, peerIP := extractIPs(line)
		if clientIP != "" && !bypassIPs[clientIP] {
			log.Printf("TORRENT: banning client %s", clientIP)
			banIP(clientIP)
		}
		if peerIP != "" && !bypassIPs[peerIP] {
			blockPeer(peerIP)
		}
	}
}

// extractIPs parses Xray log line:
// from 85.117.116.12:33711 accepted tcp:109.95.54.201:6881 [... -> TORRENT]
// Returns (clientIP, peerIP)
func extractIPs(line string) (string, string) {
	var clientIP, peerIP string

	// client IP: after "from " (or "from tcp:"/"from udp:")
	idx := strings.Index(line, "from ")
	if idx != -1 {
		sub := line[idx+5:]
		if strings.HasPrefix(sub, "tcp:") || strings.HasPrefix(sub, "udp:") {
			sub = sub[4:]
		}
		if end := strings.IndexByte(sub, ':'); end > 0 {
			ip := sub[:end]
			if ipRegex.MatchString(ip) {
				clientIP = ip
			}
		}
	}

	// peer IP: after "accepted tcp:" or "accepted udp:"
	idx = strings.Index(line, "accepted ")
	if idx != -1 {
		sub := line[idx+9:]
		if strings.HasPrefix(sub, "tcp:") || strings.HasPrefix(sub, "udp:") {
			sub = sub[4:]
		}
		if end := strings.IndexByte(sub, ':'); end > 0 {
			ip := sub[:end]
			if ipRegex.MatchString(ip) {
				peerIP = ip
			}
		}
	}

	return clientIP, peerIP
}

func applyPortBlock() int {
	count := 0
	for _, ipt := range []string{"iptables", "ip6tables"} {
		for _, proto := range []string{"tcp", "udp"} {
			for _, port := range torrentPorts {
				for _, chain := range []string{"OUTPUT", "FORWARD"} {
					if exec.Command(ipt, "-A", chain, "-p", proto, "--dport", port, "-j", "DROP").Run() == nil {
						count++
					}
				}
			}
		}
	}
	return count
}

func applyDPI() int {
	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-N", dpiChain).Run()
	}
	count := 0
	for _, sig := range signatures {
		protos := []string{"tcp", "udp"}
		if sig.proto != "" {
			protos = []string{sig.proto}
		}
		for _, proto := range protos {
			args := []string{"-A", dpiChain, "-p", proto}
			if sig.dport > 0 {
				args = append(args, "--dport", strconv.Itoa(sig.dport))
			}
			args = append(args, "-m", "string", "--algo", "bm")
			if sig.hex != "" {
				args = append(args, "--hex-string", sig.hex)
			} else {
				args = append(args, "--string", sig.pattern)
			}
			args = append(args, "-j", "DROP")
			for _, ipt := range []string{"iptables", "ip6tables"} {
				if exec.Command(ipt, args...).Run() == nil {
					count++
				}
			}
		}
	}
	for _, chain := range []string{"OUTPUT", "FORWARD"} {
		for _, ipt := range []string{"iptables", "ip6tables"} {
			exec.Command(ipt, "-A", chain, "-j", dpiChain).Run()
		}
	}
	return count
}

func getDPIDropCount() int64 {
	var total int64
	for _, ipt := range []string{"iptables", "ip6tables"} {
		out, _ := exec.Command(ipt, "-L", dpiChain, "-v", "-n", "-x").Output()
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "Chain") || strings.HasPrefix(line, "pkts") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				n, _ := strconv.ParseInt(fields[0], 10, 64)
				total += n
			}
		}
	}
	return total
}

func getBanCount() int {
	blockedMu.Lock()
	defer blockedMu.Unlock()
	return len(blockedIPs)
}

func main() {
	if os.Getuid() != 0 {
		log.Fatal("run as root")
	}

	action := "start"
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--log":
			if i+1 < len(os.Args) {
				logFile = os.Args[i+1]
				i++
			}
		case "--tag":
			if i+1 < len(os.Args) {
				torrentTag = os.Args[i+1]
				i++
			}
		case "--ban-duration":
			if i+1 < len(os.Args) {
				if m, err := strconv.Atoi(os.Args[i+1]); err == nil {
					banDuration = time.Duration(m) * time.Minute
				}
				i++
			}
		case "--bypass":
			if i+1 < len(os.Args) {
				for _, ip := range strings.Split(os.Args[i+1], ",") {
					bypassIPs[strings.TrimSpace(ip)] = true
				}
				i++
			}
		case "stop", "off", "disable", "start", "status", "stats":
			action = os.Args[i]
		}
	}

	switch action {
	case "stop", "off", "disable":
		cleanup()
		fmt.Println("torrent blocker disabled")
		return
	case "status", "stats":
		fmt.Printf("DPI dropped: %d\n", getDPIDropCount())
		fmt.Printf("banned IPs: %d\n", getBanCount())
		out, _ := exec.Command("iptables", "-L", dpiChain, "-v", "-n", "-x").Output()
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "Chain") || strings.HasPrefix(line, "pkts") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				n, _ := strconv.ParseInt(fields[0], 10, 64)
				if n > 0 {
					fmt.Println(line)
				}
			}
		}
		out2, _ := exec.Command("iptables", "-t", banTable, "-L", banChain, "-v", "-n", "-x").Output()
		if len(out2) > 0 {
			fmt.Println("\n--- Banned clients (raw/PREROUTING) ---")
			fmt.Println(strings.TrimSpace(string(out2)))
		}
		out3, _ := exec.Command("iptables", "-L", peerChain, "-v", "-n", "-x").Output()
		if len(out3) > 0 {
			peerMu.Lock()
			pc := len(peerIPs)
			peerMu.Unlock()
			fmt.Printf("\n--- Blocked peers (OUTPUT+FORWARD): %d ---\n", pc)
		}
		return
	}

	cleanup()
	initBanChain()
	initPeerChain()
	loadStorage()
	portRules := applyPortBlock()
	dpiRules := applyDPI()
	startLogMonitor()

	fmt.Printf("torrent blocker started: %d port + %d DPI rules, ban=%v\n", portRules, dpiRules, banDuration)
	if logFile != "" {
		fmt.Printf("monitoring log: %s (tag=%s)\n", logFile, torrentTag)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sig:
			cleanup()
			fmt.Println("\ntorrent blocker stopped")
			return
		case <-ticker.C:
			peerMu.Lock()
			pc := len(peerIPs)
			peerMu.Unlock()
			fmt.Printf("[%s] DPI dropped: %d | banned clients: %d | blocked peers: %d\n",
				time.Now().Format("15:04:05"), getDPIDropCount(), getBanCount(), pc)
		}
	}
}
