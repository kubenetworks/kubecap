package protocol

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type dnsRequestContext struct {
	id           uint16
	messageID    uint64
	question     string
	direction    Direction
	charged      bool
	chargedBytes int
	timestamp    time.Time
}

type dnsEvent struct {
	id       uint16
	response bool
	question string
}

// ParseDNS parses one UDP DNS payload or one two-byte-length-prefixed TCP DNS
// message. Answers include decoded names, types, TTLs, and record data.
func ParseDNS(data []byte, tcp bool) (ApplicationMessage, error) {
	message, _, err := parseDNSMessage(data, tcp)
	return message, err
}

func parseDNSMessage(data []byte, tcp bool) (message ApplicationMessage, event dnsEvent, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			message = ApplicationMessage{}
			event = dnsEvent{}
			err = fmt.Errorf("decode DNS: malformed message: %v", recovered)
		}
	}()
	if tcp {
		if len(data) < 2 {
			return ApplicationMessage{}, dnsEvent{}, fmt.Errorf("TCP DNS message missing length prefix")
		}
		length := int(binary.BigEndian.Uint16(data[:2]))
		if len(data) != length+2 {
			return ApplicationMessage{}, dnsEvent{}, fmt.Errorf("TCP DNS length prefix %d does not match payload %d", length, len(data)-2)
		}
		data = data[2:]
	}
	if len(data) < 12 {
		return ApplicationMessage{}, dnsEvent{}, fmt.Errorf("DNS message too short: %d", len(data))
	}
	var dns layers.DNS
	if err := dns.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err != nil {
		return ApplicationMessage{}, dnsEvent{}, fmt.Errorf("decode DNS: %w", err)
	}

	questions := make([]map[string]any, 0, len(dns.Questions))
	for _, question := range dns.Questions {
		questions = append(questions, map[string]any{
			"name":  dnsName(question.Name),
			"type":  question.Type.String(),
			"class": question.Class.String(),
		})
	}
	details := map[string]any{
		"id":                  dns.ID,
		"response":            dns.QR,
		"opcode":              uint8(dns.OpCode),
		"authoritative":       dns.AA,
		"truncated":           dns.TC,
		"recursion_desired":   dns.RD,
		"recursion_available": dns.RA,
		"response_code":       dnsResponseCode(dns.ResponseCode),
		"questions":           questions,
		"answers":             dnsRecords(dns.Answers),
		"authorities":         dnsRecords(dns.Authorities),
		"additionals":         dnsRecords(dns.Additionals),
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return ApplicationMessage{}, dnsEvent{}, fmt.Errorf("marshal DNS details: %w", err)
	}
	question := ""
	if len(questions) > 0 {
		question = questions[0]["name"].(string) + " " + questions[0]["type"].(string)
	}
	kind := "query"
	if dns.QR {
		kind = "response"
	}
	summary := "DNS " + kind
	if question != "" {
		summary += " " + question
	}
	if dns.QR {
		summary += " " + dnsResponseCode(dns.ResponseCode)
	}
	message = ApplicationMessage{Protocol: "DNS", Summary: summary, RedactedDetailsJSON: encoded, FullDetailsJSON: append([]byte(nil), encoded...)}
	return message, dnsEvent{id: dns.ID, response: dns.QR, question: question}, nil
}

func dnsName(name []byte) string {
	if len(name) == 0 {
		return "."
	}
	return strings.TrimSuffix(string(name), ".")
}

func dnsRecords(records []layers.DNSResourceRecord) []map[string]any {
	result := make([]map[string]any, 0, len(records))
	for _, record := range records {
		item := map[string]any{
			"name":        dnsName(record.Name),
			"type":        record.Type.String(),
			"class":       record.Class.String(),
			"ttl":         record.TTL,
			"data_base64": base64.StdEncoding.EncodeToString(record.Data),
		}
		switch record.Type {
		case layers.DNSTypeA, layers.DNSTypeAAAA:
			if record.IP != nil {
				item["data"] = record.IP.String()
			}
		case layers.DNSTypeNS:
			item["data"] = dnsName(record.NS)
		case layers.DNSTypeCNAME:
			item["data"] = dnsName(record.CNAME)
		case layers.DNSTypePTR:
			item["data"] = dnsName(record.PTR)
		case layers.DNSTypeTXT:
			texts := make([]string, 0, len(record.TXTs))
			for _, text := range record.TXTs {
				texts = append(texts, string(text))
			}
			item["data"] = texts
		case layers.DNSTypeMX:
			item["data"] = fmt.Sprintf("%d %s", record.MX.Preference, dnsName(record.MX.Name))
		case layers.DNSTypeSRV:
			item["data"] = fmt.Sprintf("%d %d %d %s", record.SRV.Priority, record.SRV.Weight, record.SRV.Port, dnsName(record.SRV.Name))
		default:
			item["data"] = base64.StdEncoding.EncodeToString(record.Data)
		}
		result = append(result, item)
	}
	return result
}

func dnsResponseCode(code layers.DNSResponseCode) string {
	names := map[layers.DNSResponseCode]string{
		layers.DNSResponseCodeNoErr:     "NOERROR",
		layers.DNSResponseCodeFormErr:   "FORMERR",
		layers.DNSResponseCodeServFail:  "SERVFAIL",
		layers.DNSResponseCodeNXDomain:  "NXDOMAIN",
		layers.DNSResponseCodeNotImp:    "NOTIMP",
		layers.DNSResponseCodeRefused:   "REFUSED",
		layers.DNSResponseCodeYXDomain:  "YXDOMAIN",
		layers.DNSResponseCodeYXRRSet:   "YXRRSET",
		layers.DNSResponseCodeNotAuth:   "NOTAUTH",
		layers.DNSResponseCodeNotZone:   "NOTZONE",
		layers.DNSResponseCodeBadVers:   "BADVERS",
		layers.DNSResponseCodeBadKey:    "BADKEY",
		layers.DNSResponseCodeBadTime:   "BADTIME",
		layers.DNSResponseCodeBadMode:   "BADMODE",
		layers.DNSResponseCodeBadName:   "BADNAME",
		layers.DNSResponseCodeBadAlg:    "BADALG",
		layers.DNSResponseCodeBadTruc:   "BADTRUNC",
		layers.DNSResponseCodeBadCookie: "BADCOOKIE",
	}
	if name, exists := names[code]; exists {
		return name
	}
	return fmt.Sprintf("RCODE%d", code)
}
