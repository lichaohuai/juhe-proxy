package proxycode

import "testing"

func TestEncodeMatchesOriginalFormat(t *testing.T) {
	// 与原版 Juhebot 完全一致：base64(socks5://user:pass@host:port)
	code := Encode(Payload{Host: "8.138.252.67", Port: 6416, User: "F1Wm", Pass: "Tzj008y9"})
	want := "c29ja3M1Oi8vRjFXbTpUemowMDh5OUA4LjEzOC4yNTIuNjc6NjQxNg=="
	if code != want {
		t.Fatalf("编码不匹配原版\n got: %s\nwant: %s", code, want)
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	in := Payload{Host: "1.2.3.4", Port: 16080, User: "u_ab", Pass: "pw"}
	out, err := Decode(Encode(in))
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if out != in {
		t.Fatalf("round-trip mismatch: %+v != %+v", out, in)
	}
}
