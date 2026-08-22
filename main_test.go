package main

import "testing"

func TestSetecServerURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "https", raw: "https://setec.example.ts.net", want: "https://setec.example.ts.net"},
		{name: "http", raw: "http://setec.example.ts.net", want: "http://setec.example.ts.net"},
		{name: "with port", raw: "https://setec.example.ts.net:8443", want: "https://setec.example.ts.net:8443"},

		// setec's client already trims this before joining paths onto Server,
		// so normalising here only guards against that changing.
		{name: "trailing slash trimmed", raw: "https://setec.example.ts.net/", want: "https://setec.example.ts.net"},

		{name: "empty", raw: "", wantErr: true},
		{name: "no scheme", raw: "setec.example.ts.net", wantErr: true},
		{name: "wrong scheme", raw: "ftp://setec.example.ts.net", wantErr: true},
		{name: "scheme but no host", raw: "https://", wantErr: true},
		{name: "unparseable", raw: "https://setec.example.ts.net/%zz", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := setecServerURL(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("setecServerURL(%q) = %q, want an error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("setecServerURL(%q): %v", tt.raw, err)
			}
			if got != tt.want {
				t.Errorf("setecServerURL(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}
