package seed

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

var imageIDDigest = regexp.MustCompile(`@(sha256:[0-9a-f]{64})$`)

type pod struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Containers     []container `json:"containers"`
		InitContainers []container `json:"initContainers"`
	} `json:"spec"`
	Status struct {
		ContainerStatuses     []podStatus `json:"containerStatuses"`
		InitContainerStatuses []podStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type podStatus struct {
	Name    string `json:"name"`
	ImageID string `json:"imageID"`
}

func (b *builder) readCluster(c Cluster) error {
	f, err := os.Open(c.File)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	prefix := ""
	if c.Name != "" {
		prefix = c.Name + "/"
	}
	def := orDefault(c.Feeds, DefaultClusterFeeds)
	err = streamPods(f, func(p pod) {
		feeds := def
		if nf := c.NamespaceFeeds[p.Metadata.Namespace]; len(nf) > 0 {
			feeds = nf
		}
		loc := prefix + p.Metadata.Namespace + "/" + p.Metadata.Name
		b.podImages(p.Spec.Containers, p.Status.ContainerStatuses, loc, feeds)
		b.podImages(p.Spec.InitContainers, p.Status.InitContainerStatuses, loc, feeds)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", c.File, err)
	}
	return nil
}

func (b *builder) podImages(cs []container, sts []podStatus, loc string, feeds []string) {
	ids := map[string]string{}
	for _, s := range sts {
		if m := imageIDDigest.FindStringSubmatch(s.ImageID); m != nil {
			ids[s.Name] = m[1]
		}
	}
	for _, c := range cs {
		ref := c.Image
		if !strings.Contains(ref, "@") {
			if d, ok := ids[c.Name]; ok {
				ref += "@" + d
			}
		}
		quoted, _ := json.Marshal(ref)
		items, warns, err := lockfile.Parse("image.yaml", strings.NewReader("image: "+string(quoted)))
		if err != nil {
			b.warn(loc, fmt.Sprintf("container %s: %v", c.Name, err))
			continue
		}
		b.add(items, warns, Source{Kind: "cluster", Location: loc}, feeds)
	}
}

// streamPods decodes the items of a kubectl List one at a time.
func streamPods(r io.Reader, fn func(pod)) error {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("expected a JSON object from kubectl get pods -o json")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		if key != "items" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return errors.New("items is not an array")
		}
		for dec.More() {
			var p pod
			if err := dec.Decode(&p); err != nil {
				return err
			}
			fn(p)
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}
