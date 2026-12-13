package terraform

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestHashZipH1(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, n := range []string{"b", "a", "dir/"} {
		w, _ := zw.Create(n)
		if n != "dir/" {
			_, _ = w.Write([]byte("x"))
		}
	}
	_ = zw.Close()
	_ = f.Close()
	got, err := hashZipH1(p)
	if err != nil {
		t.Fatal(err)
	}
	x := sha256.Sum256([]byte("x"))
	outer := sha256.Sum256(fmt.Appendf(nil, "%x  a\n%x  b\n", x, x))
	if want := "h1:" + base64.StdEncoding.EncodeToString(outer[:]); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestPlatformOf(t *testing.T) {
	p, ok := platformOf("terraform-provider-google-beta_6.1.0_linux_arm64.zip", "6.1.0")
	if !ok || p != "linux_arm64" {
		t.Fatalf("%q %v", p, ok)
	}
	if _, ok := platformOf("terraform-provider-x_6.1.0_linux_arm64.zip", "6.2.0"); ok {
		t.Fatal("version mismatch accepted")
	}
}
