package blocked_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

func TestParseMode(t *testing.T) {
	for in, want := range map[string]blocked.Mode{"": blocked.Enforce, "enforce": blocked.Enforce, "shadow": blocked.Shadow} {
		if got, err := blocked.ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := blocked.ParseMode("audit"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if blocked.Mode("").IsShadow() || !blocked.Shadow.IsShadow() {
		t.Fatal("IsShadow")
	}
}

func TestRequestURL(t *testing.T) {
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: "@a/b"}, Version: "1.0.0"}
	want := "https://y.example/requests/new?feed=prod&format=npm&package=%40a%2Fb&version=1.0.0"
	if got := blocked.RequestURL("https://y.example/", "prod", k); got != want {
		t.Fatalf("got %s", got)
	}
}

type recorder struct {
	core.Catalog
	got []core.BlockedRecord
	err error
}

func (r *recorder) LogBlocked(_ context.Context, b core.BlockedRecord) error {
	r.got = append(r.got, b)
	return r.err
}

func TestLog(t *testing.T) {
	k := core.VersionKey{Ref: core.PackageRef{Format: core.FormatRaw, Name: "tool"}, Version: "1"}
	now := time.Unix(100, 0)
	rec := &recorder{}
	blocked.Log(context.Background(), rec, nil, now, "prod", k, true)
	blocked.Log(context.Background(), rec, nil, now, "prod", core.VersionKey{}, true)
	if len(rec.got) != 1 || rec.got[0].Feed != "prod" || !rec.got[0].WouldBlock || rec.got[0].Version != "1" || !rec.got[0].At.Equal(now) {
		t.Fatalf("got %+v", rec.got)
	}
	rec.err = errors.New("db down")
	blocked.Log(context.Background(), rec, nil, now, "prod", k, false)
	blocked.Log(context.Background(), nil, nil, now, "prod", k, false)
}
