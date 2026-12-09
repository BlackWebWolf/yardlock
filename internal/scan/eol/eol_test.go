package eol

import (
	"strings"
	"testing"
	"time"
)

var at = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

func TestForTag(t *testing.T) {
	cases := []struct {
		ref   string
		eol   bool
		title string
	}{
		{"node:14", true, "node 14 is end of life (end of life 2023-04-30)"},
		{"docker.io/library/node:14-alpine", true, "node 14"},
		{"docker.io/library/node:22", false, ""},
		{"python:3.8-slim", true, "python 3.8"},
		{"python:3.13", false, ""},
		{"ruby:2.7", true, "ruby 2.7"},
		{"golang:1.21", true, "go 1.21"},
		{"eclipse-temurin:16-jdk", true, "eclipse-temurin 16"},
		{"eclipse-temurin:21-jre", false, ""},
		{"node:latest", false, ""},
		{"alpine:3.12", false, ""},
		{"ghcr.io/acme/node:14", false, ""},
		{"node", false, ""},
	}
	for _, c := range cases {
		f, ok := ForTag(c.ref, at)
		if ok != c.eol || !strings.Contains(f.Title, c.title) {
			t.Errorf("%s: got %v %q", c.ref, ok, f.Title)
		}
		if ok && (f.ID != FindingRuntime || !strings.Contains(f.Description, "retrieved 2026-12-09")) {
			t.Errorf("%s: finding %+v", c.ref, f)
		}
	}
}

func TestRuntimeFromEnv(t *testing.T) {
	env := []string{"PATH=/usr/bin", "NODE_VERSION=14.21.3", "YARN_VERSION=1.22.19"}
	if _, ok := Runtime("docker.io/library/node", env, "", at); !ok {
		t.Fatal("node 14 from env not flagged")
	}
	if _, ok := Runtime("docker.io/library/node", []string{"NODE_VERSION=22.11.0"}, "14", at); ok {
		t.Fatal("env must win over the tag")
	}
	if _, ok := Runtime("docker.io/library/eclipse-temurin", []string{"JAVA_VERSION=jdk8u392-b08"}, "", at); ok {
		t.Fatal("temurin 8 is supported until 2032")
	}
	if _, ok := Runtime("docker.io/library/node", env, "", time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)); ok {
		t.Fatal("flagged before its end of life")
	}
}
