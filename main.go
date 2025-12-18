package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// --- Configuration ---
const WorkerCount = 8
const ViewerTemplate = "viewer.html"

// --- Data Models ---
type PacketEvent struct {
	Timestamp   string `json:"timestamp"`
	SourceFile  string `json:"source_file"`
	SrcIP       string `json:"src_ip"`
	DstIP       string `json:"dst_ip"`
	SrcPort     string `json:"src_port"`
	DstPort     string `json:"dst_port"`
	Protocol    string `json:"protocol"`
	EventType   string `json:"event_type"`
	Description string `json:"description"`
}

type DashboardStats struct {
	GeneratedAt     string         `json:"generated_at"`
	TotalEvents     int            `json:"total_events"`
	SuspiciousCount int            `json:"suspicious_count"`
	UniqueIPs       int            `json:"unique_ips"`
	TimeSeries      map[string]int `json:"time_series"`
	TypeCounts      map[string]int `json:"type_counts"`
	TopSrc          map[string]int `json:"top_src"`
	TopDst          map[string]int `json:"top_dst"`
}

// --- Main ---

func main() {
	pcapDir := flag.String("d", "./pcap", "Directory containing pcap files")
	verbose := flag.Bool("v", false, "Verbose mode")
	noBrowser := flag.Bool("no-browser", false, "Do not auto-open report")
	flag.Parse()

	if _, err := os.Stat(*pcapDir); os.IsNotExist(err) {
		log.Fatalf("[FATAL] Directory does not exist: %s", *pcapDir)
	}

	// Verify template exists before starting
	if _, err := os.Stat(ViewerTemplate); os.IsNotExist(err) {
		log.Fatalf("[FATAL] %s not found. Please place viewer.html in the same directory.", ViewerTemplate)
	}

	runID := time.Now().Format("2006-01-02_15-04-05")
	fmt.Printf("[*] Run ID: %s\n", runID)

	// 1. Ingest Data
	start := time.Now()
	files, err := getPcapFilesRecursive(*pcapDir)
	if err != nil {
		log.Fatalf("Error finding files: %v", err)
	}
	if len(files) == 0 {
		log.Fatal("No PCAP files found.")
	}
	fmt.Printf("[*] Found %d files. Analyzing...\n", len(files))

	allEvents := ingestData(files, *verbose)
	fmt.Printf("[*] Analysis Complete. Processing %d events...\n", len(allEvents))

	// 2. Calculate Stats
	var suspiciousEvents []PacketEvent
	stats := DashboardStats{
		GeneratedAt: runID,
		TimeSeries:  make(map[string]int),
		TypeCounts:  make(map[string]int),
		TopSrc:      make(map[string]int),
		TopDst:      make(map[string]int),
	}
	uniqueIPs := make(map[string]bool)

	for _, e := range allEvents {
		uniqueIPs[e.SrcIP] = true
		uniqueIPs[e.DstIP] = true
		stats.TypeCounts[e.EventType]++
		stats.TopSrc[e.SrcIP]++
		stats.TopDst[e.DstIP]++
		if len(e.Timestamp) > 16 {
			stats.TimeSeries[e.Timestamp[11:16]]++
		}
		if e.DstPort != "80" && e.DstPort != "443" && e.DstPort != "53" {
			suspiciousEvents = append(suspiciousEvents, e)
		}
	}
	stats.TotalEvents = len(allEvents)
	stats.SuspiciousCount = len(suspiciousEvents)
	stats.UniqueIPs = len(uniqueIPs)

	// 3. Export Artifacts
	fmt.Println("\n--- Exporting Forensic Artifacts ---")
	saveJSON(fmt.Sprintf("dashboard_metrics_%s.json", runID), stats)
	saveJSON(fmt.Sprintf("suspicious_activity_%s.json", runID), suspiciousEvents)
	// saveJSON(fmt.Sprintf("full_capture_%s.json", runID), allEvents) // Uncomment if needed

	// 4. Create Auto-Opening Report
	reportPath := fmt.Sprintf("report_%s.html", runID)
	if err := createInteractiveReport(reportPath, stats); err != nil {
		log.Printf("Failed to create interactive report: %v", err)
	} else {
		fmt.Printf("[SUCCESS] Interactive Report: %s\n", reportPath)
		if !*noBrowser {
			openBrowser(reportPath)
		}
	}

	fmt.Printf("\n[DONE] Execution time: %v\n", time.Since(start))
}

// --- HTML Injection Logic ---

func createInteractiveReport(filename string, stats DashboardStats) error {
	// Read viewer.html
	templateBytes, err := os.ReadFile(ViewerTemplate)
	if err != nil {
		return err
	}

	// Convert Stats to JSON string
	statsJSON, err := json.Marshal(stats)
	if err != nil {
		return err
	}

	// Inject the data into a hidden script tag or replacing a placeholder
	// We will append a script at the end that triggers the auto-load

	injection := fmt.Sprintf(`
	<script>
		// AUTO-INJECTED DATA FROM GO ANALYZER
		const AUTO_LOAD_DATA = %s;
		
		window.addEventListener('DOMContentLoaded', () => {
			if(typeof routeData === 'function' && AUTO_LOAD_DATA) {
				console.log("Auto-loading injected data...");
				routeData(AUTO_LOAD_DATA, "Auto-Generated Report");
			}
		});
	</script>
	</body>`, string(statsJSON))

	// Replace the closing body tag with our injection
	finalHTML := strings.Replace(string(templateBytes), "</body>", injection, 1)

	return os.WriteFile(filename, []byte(finalHTML), 0644)
}

func openBrowser(filePath string) {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		absPath = filePath
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", absPath)
	case "darwin":
		cmd = exec.Command("open", absPath)
	case "linux":
		cmd = exec.Command("xdg-open", absPath)
	default:
		return
	}
	_ = cmd.Start()
}

// --- Helpers (Same as before) ---

func saveJSON(filename string, data interface{}) {
	f, err := os.Create(filename)
	if err != nil {
		log.Printf("Error creating %s: %v", filename, err)
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.Encode(data)
	fmt.Printf("-> Created: %s\n", filename)
}

func ingestData(files []string, verbose bool) []PacketEvent {
	jobs := make(chan string, len(files))
	results := make(chan []PacketEvent, len(files))
	var wg sync.WaitGroup

	for i := 0; i < WorkerCount; i++ {
		wg.Add(1)
		go worker(i, jobs, results, &wg, verbose)
	}
	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	var all []PacketEvent
	for res := range results {
		all = append(all, res...)
	}
	return all
}

func worker(id int, jobs <-chan string, results chan<- []PacketEvent, wg *sync.WaitGroup, verbose bool) {
	defer wg.Done()
	for filePath := range jobs {
		events, err := analyzeFile(filePath)
		if err != nil {
			continue
		}
		if verbose {
			fmt.Printf("[Worker %d] Parsed %s (%d events)\n", id, filepath.Base(filePath), len(events))
		}
		results <- events
	}
}

func analyzeFile(filePath string) ([]PacketEvent, error) {
	defer func() {
		if r := recover(); r != nil {
		}
	}()

	handle, err := pcap.OpenOffline(filePath)
	if err != nil {
		return nil, err
	}
	defer handle.Close()

	var parser *gopacket.DecodingLayerParser
	var eth layers.Ethernet
	var loop layers.Loopback
	var sll layers.LinuxSLL
	var ip4 layers.IPv4
	var ip6 layers.IPv6
	var tcp layers.TCP
	var udp layers.UDP
	var dns layers.DNS
	decoded := []gopacket.LayerType{}

	switch handle.LinkType() {
	case layers.LinkTypeEthernet:
		parser = gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &ip4, &ip6, &tcp, &udp, &dns)
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		parser = gopacket.NewDecodingLayerParser(layers.LayerTypeLoopback, &loop, &ip4, &ip6, &tcp, &udp, &dns)
	case layers.LinkTypeLinuxSLL:
		parser = gopacket.NewDecodingLayerParser(layers.LayerTypeLinuxSLL, &sll, &ip4, &ip6, &tcp, &udp, &dns)
	default:
		parser = gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &ip4, &ip6, &tcp, &udp, &dns)
	}

	fileName := filepath.Base(filePath)
	var events []PacketEvent

	for {
		data, _, err := handle.ReadPacketData()
		if err != nil {
			break
		}
		_ = parser.DecodeLayers(data, &decoded)

		hasIP := false
		var srcIP, dstIP, proto string
		for _, typ := range decoded {
			if typ == layers.LayerTypeIPv4 {
				srcIP, dstIP, proto, hasIP = ip4.SrcIP.String(), ip4.DstIP.String(), ip4.Protocol.String(), true
			}
			if typ == layers.LayerTypeIPv6 {
				srcIP, dstIP, proto, hasIP = ip6.SrcIP.String(), ip6.DstIP.String(), ip6.NextHeader.String(), true
			}
		}
		if !hasIP {
			continue
		}

		evt := PacketEvent{
			Timestamp:  time.Now().Format(time.RFC3339),
			SourceFile: fileName,
			SrcIP:      srcIP, DstIP: dstIP, Protocol: proto,
		}

		foundTransport := false
		var payload []byte

		for _, typ := range decoded {
			if typ == layers.LayerTypeTCP {
				evt.SrcPort = fmt.Sprintf("%d", tcp.SrcPort)
				evt.DstPort = fmt.Sprintf("%d", tcp.DstPort)
				payload = tcp.Payload
				foundTransport = true
			} else if typ == layers.LayerTypeUDP {
				evt.SrcPort = fmt.Sprintf("%d", udp.SrcPort)
				evt.DstPort = fmt.Sprintf("%d", udp.DstPort)
				foundTransport = true
			}
		}

		captured := false
		for _, typ := range decoded {
			if typ == layers.LayerTypeDNS && !dns.QR {
				for _, q := range dns.Questions {
					e := evt
					e.EventType = "DNS_QUERY"
					e.Description = fmt.Sprintf("%s (%s)", string(q.Name), q.Type)
					events = append(events, e)
					captured = true
				}
			}
		}
		if foundTransport && len(payload) > 0 {
			if httpInfo, isHTTP := parseHTTP(payload); isHTTP {
				e := evt
				e.EventType = "HTTP_REQUEST"
				e.Description = httpInfo
				events = append(events, e)
				captured = true
			}
		}
		if !captured && foundTransport {
			e := evt
			e.EventType = "NETWORK_FLOW"
			if evt.DstPort == "443" {
				e.Description = "HTTPS (Encrypted)"
			} else if evt.DstPort == "80" {
				e.Description = "HTTP (No Payload)"
			} else {
				e.Description = fmt.Sprintf("Port %s Connection", evt.DstPort)
			}
			events = append(events, e)
		}
	}
	return events, nil
}

func parseHTTP(payload []byte) (string, bool) {
	methods := []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS "}
	limit := 10
	if len(payload) < limit {
		limit = len(payload)
	}
	start := string(payload[:limit])
	for _, m := range methods {
		if strings.HasPrefix(start, m) {
			idx := bytes.Index(payload, []byte("\r\n"))
			if idx == -1 {
				return string(payload), true
			}
			return string(payload[:idx]), true
		}
	}
	return "", false
}

func getPcapFilesRecursive(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if isPcapByMagic(path) {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

func isPcapByMagic(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".pcap" || ext == ".pcapng" || ext == ".cap" {
		return true
	}
	if strings.HasPrefix(filepath.Base(path), "snort.log") {
		return true
	}

	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(f, buf); err != nil {
		return false
	}
	magic := fmt.Sprintf("%x", buf)
	validMagics := []string{"a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a"}
	for _, m := range validMagics {
		if magic == m {
			return true
		}
	}
	return false
}
