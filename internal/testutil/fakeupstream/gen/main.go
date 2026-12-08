// Command gen writes the synthetic fixtures under testdata/upstream.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

var epoch = time.Unix(1700000000, 0).UTC()

func main() {
	root := "../../../testdata/upstream"
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	genTerraform(filepath.Join(root, "terraform"))
	genNPM(filepath.Join(root, "npm"))
	genFiles(filepath.Join(root, "files"))
}

func write(path string, data []byte) {
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	must(os.WriteFile(path, data, 0o644))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func newKey(name string) *openpgp.Entity {
	e, err := openpgp.NewEntity(name, "throwaway test key", name+"@example.invalid", nil)
	must(err)
	return e
}

func armoredPub(e *openpgp.Entity) []byte {
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	must(err)
	must(e.Serialize(w))
	must(w.Close())
	return b.Bytes()
}

func providerZip(content string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	f, err := zw.CreateHeader(&zip.FileHeader{Name: "terraform-provider-fake", Method: zip.Deflate, Modified: epoch})
	must(err)
	_, _ = fmt.Fprintf(f, "#!/bin/sh\necho fake provider %s\n", content)
	must(zw.Close())
	return b.Bytes()
}

func genTerraform(dir string) {
	keyA, keyB := newKey("yardlock-test-a"), newKey("yardlock-test-b")
	write(filepath.Join(dir, "signing-key-a.pub.asc"), armoredPub(keyA))
	write(filepath.Join(dir, "signing-key-b.pub.asc"), armoredPub(keyB))
	for _, v := range []struct {
		ver string
		key *openpgp.Entity
	}{{"1.0.0", keyA}, {"1.1.0", keyA}, {"2.0.0", keyB}} {
		var sums bytes.Buffer
		for _, p := range [][2]string{{"linux", "amd64"}, {"darwin", "arm64"}} {
			zb := providerZip(v.ver + p[0] + p[1])
			name := fmt.Sprintf("terraform-provider-fake_%s_%s_%s.zip", v.ver, p[0], p[1])
			write(filepath.Join(dir, v.ver, name), zb)
			fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(zb), name)
		}
		sumsName := fmt.Sprintf("terraform-provider-fake_%s_SHA256SUMS", v.ver)
		write(filepath.Join(dir, v.ver, sumsName), sums.Bytes())
		var sig bytes.Buffer
		must(openpgp.DetachSign(&sig, v.key, bytes.NewReader(sums.Bytes()), nil))
		write(filepath.Join(dir, v.ver, sumsName+".sig"), sig.Bytes())
	}
}

func tarball(name, version string) []byte {
	pj := fmt.Sprintf("{\"name\":%q,\"version\":%q}\n", name, version)
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, f := range []struct{ n, c string }{
		{"package/package.json", pj},
		{"package/index.js", fmt.Sprintf("module.exports = %q;\n", version)},
	} {
		must(tw.WriteHeader(&tar.Header{Name: f.n, Mode: 0o644, Size: int64(len(f.c)), ModTime: epoch}))
		_, err := tw.Write([]byte(f.c))
		must(err)
	}
	must(tw.Close())
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, err := zw.Write(raw.Bytes())
	must(err)
	must(zw.Close())
	return gz.Bytes()
}

func genNPM(dir string) {
	for name, vers := range map[string][]string{
		"tiny-a":           {"1.0.0", "1.1.0", "2.0.0"},
		"tiny-b":           {"0.1.0", "0.2.0"},
		"@yardlock/tiny-c": {"1.0.0"},
	} {
		for _, v := range vers {
			write(filepath.Join(dir, name, v+".tgz"), tarball(name, v))
		}
	}
}

func genFiles(dir string) {
	bin := make([]byte, 2048)
	for i := range bin {
		bin[i] = byte(i*7 + i>>3)
	}
	write(filepath.Join(dir, "tool-1.0.0-linux-amd64"), bin)
	write(filepath.Join(dir, "tool-1.0.0-linux-amd64.sha256"), []byte(fmt.Sprintf("%x  tool-1.0.0-linux-amd64\n", sha256.Sum256(bin))))
}
