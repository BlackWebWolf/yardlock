package audit

import (
	"testing"
	"time"
)

func TestCanonicalizeJSON(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{
			"rfc8785 3.2.2 sample",
			`{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`,
			`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		},
		{
			"rfc8785 3.2.3 utf-16 key order",
			`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`,
			"{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		},
		{"whitespace and nesting", " { \"b\" : [ 1 , { \"z\":1,\"a\":2 } ] , \"a\" : \"x\" } ", `{"a":"x","b":[1,{"a":2,"z":1}]}`},
		{"minus zero", `[-0, 0.0]`, `[0,0]`},
		{"max double", `[1.7976931348623157e308]`, `[1.7976931348623157e+308]`},
		{"min double", `[4.9406564584124654e-324]`, `[5e-324]`},
		{"2^53", `[9007199254740992]`, `[9007199254740992]`},
		{"large int", `[295147905179352830000]`, `[295147905179352830000]`},
		{"1e21", `[1e21]`, `[1e+21]`},
		{"below 1e21", `[999999999999999900000]`, `[999999999999999900000]`},
		{"1e23", `[1e23]`, `[1e+23]`},
		{"small", `[0.000001, 0.0000001]`, `[0.000001,1e-7]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalizeJSON([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestCanonicalizeRejectsInvalid(t *testing.T) {
	for _, in := range []string{`{"a":1,"a":2}`, `[1,]`, `{`, `[1e999]`} {
		if _, err := CanonicalizeJSON([]byte(in)); err == nil {
			t.Errorf("%s: want error", in)
		}
	}
}

func TestComputeHashDeterministic(t *testing.T) {
	f := hashedFields{
		Seq: 1, At: formatAt(time.Date(2026, 1, 2, 3, 4, 5, 600_000_000, time.FixedZone("x", 3600))),
		Actor: "a", Action: "b", Subject: "", Data: []byte(`{"z":1,"a":[true]}`),
	}
	if f.At != "2026-01-02T02:04:05.6Z" {
		t.Fatalf("at = %s", f.At)
	}
	h1, err := computeHash(genesis, f)
	if err != nil {
		t.Fatal(err)
	}
	f.Data = []byte(`{ "a":[true], "z":1 }`)
	h2, err := computeHash(genesis, f)
	if err != nil {
		t.Fatal(err)
	}
	if string(h1) != string(h2) || len(h1) != 32 {
		t.Fatal("hash must be independent of key order and whitespace")
	}
}
