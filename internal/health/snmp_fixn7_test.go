package health

import "testing"

// F-N-10-21 regression: /proc/net/snmp header and value rows both carry
// the section name as first field, so columns align 1:1. The old j+1
// indexing read RetransSegs from InErrs and Udp InErrors from
// OutDatagrams.
func TestParseSNMPColumnAlignment(t *testing.T) {
	content := "Tcp: ActiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\n" +
		"Tcp: 11 22 33 44 55 66 777 88 99\n" +
		"Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n" +
		"Udp: 111 222 3333 444 0 0\n"
	retrans, _, udpErr := parseSNMP(content)
	if retrans == nil || *retrans != 777 {
		t.Fatalf("RetransSegs = %v, want 777", retrans)
	}
	if udpErr == nil || *udpErr != 3333 {
		t.Fatalf("Udp InErrors = %v, want 3333", udpErr)
	}
}
