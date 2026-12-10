package runbook

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func TestParseActionValid(t *testing.T) {
	a, err := ParseAction("restart-nginx.yml", []byte(`
name: restart-nginx
title: Restart nginx
description: Reload the config and restart nginx.
mode: write
command: /usr/local/sbin/restart-nginx.sh
timeout: 90
args:
  - name: service
    values: [nginx, php8.3-fpm]
  - name: when
    values: ["1.5", "now"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "restart-nginx" || a.Mode != "write" || a.Timeout != 90 || len(a.Args) != 2 || a.Args[1].Values[0] != "1.5" {
		t.Fatalf("%+v", a)
	}
	info := a.Info()
	if info.Name != "restart-nginx" || info.Timeout != 90 || len(info.Args) != 2 {
		t.Fatalf("%+v", info)
	}
}

func TestParseActionDefaultsTimeout(t *testing.T) {
	a, err := ParseAction("x.yml", []byte("name: x\ntitle: X\nmode: read\ncommand: /bin/true\n"))
	if err != nil || a.Timeout != 60 {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestParseActionRejects(t *testing.T) {
	base := func(over map[string]string) string {
		f := map[string]string{"name": "x", "title": "X", "mode": "read", "command": "/bin/true", "extra": ""}
		for k, v := range over {
			f[k] = v
		}
		return "name: " + f["name"] + "\ntitle: " + f["title"] + "\nmode: " + f["mode"] + "\ncommand: " + f["command"] + "\n" + f["extra"]
	}
	longVals := "args:\n  - name: a\n    values: [" + strings.TrimSuffix(strings.Repeat("v, ", 21), ", ") + "]\n"
	cases := []struct {
		name, file, yaml, want string
	}{
		{"name has capital", "X.yml", base(map[string]string{"name": "X"}), "name must match"},
		{"name has underscore", "a_b.yml", base(map[string]string{"name": "a_b"}), "name must match"},
		{"name starts with dash", "-a.yml", base(map[string]string{"name": "-a"}), "name must match"},
		{"name too long", strings.Repeat("a", 41) + ".yml", base(map[string]string{"name": strings.Repeat("a", 41)}), "name must match"},
		{"name differs from file", "y.yml", base(nil), "must equal the file name"},
		{"empty title", "x.yml", base(map[string]string{"title": `""`}), "title"},
		{"long title", "x.yml", base(map[string]string{"title": strings.Repeat("a", 61)}), "title"},
		{"bad mode", "x.yml", base(map[string]string{"mode": "admin"}), "mode must be"},
		{"relative command", "x.yml", base(map[string]string{"command": "bin/true"}), "absolute"},
		{"empty command", "x.yml", base(map[string]string{"command": `""`}), "command is missing"},
		{"dotdot command", "x.yml", base(map[string]string{"command": "/usr/../bin/true"}), "clean absolute"},
		{"timeout zero", "x.yml", base(map[string]string{"extra": "timeout: 0\n"}), "timeout"},
		{"timeout too long", "x.yml", base(map[string]string{"extra": "timeout: 601\n"}), "timeout"},
		{"long description", "x.yml", base(map[string]string{"extra": "description: " + strings.Repeat("d", 301) + "\n"}), "description"},
		{"unknown key", "x.yml", base(map[string]string{"extra": "shell: true\n"}), "not valid YAML"},
		{"not yaml", "x.yml", "::: [", "not valid YAML"},
		{"five args", "x.yml", base(map[string]string{"extra": "args:\n" + strings.Repeat("  - name: a\n    values: [v]\n", 5)}), "at most 4"},
		{"arg name capital", "x.yml", base(map[string]string{"extra": "args:\n  - name: A\n    values: [v]\n"}), "arg name"},
		{"duplicate arg", "x.yml", base(map[string]string{"extra": "args:\n  - name: a\n    values: [v]\n  - name: a\n    values: [w]\n"}), "twice"},
		{"no values", "x.yml", base(map[string]string{"extra": "args:\n  - name: a\n    values: []\n"}), "1-20 values"},
		{"21 values", "x.yml", base(map[string]string{"extra": longVals}), "1-20 values"},
		{"value with space", "x.yml", base(map[string]string{"extra": "args:\n  - name: a\n    values: [\"a b\"]\n"}), "value"},
		{"value with semicolon", "x.yml", base(map[string]string{"extra": "args:\n  - name: a\n    values: [\"a;b\"]\n"}), "value"},
		{"value too long", "x.yml", base(map[string]string{"extra": "args:\n  - name: a\n    values: [" + strings.Repeat("v", 65) + "]\n"}), "value"},
		{"duplicate value", "x.yml", base(map[string]string{"extra": "args:\n  - name: a\n    values: [v, v]\n"}), "twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseAction(c.file, []byte(c.yaml))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestLoadActionsOwnershipAndPermissions(t *testing.T) {
	f := newFixture(t)
	good := f.script("good.sh", "echo ok\n")
	f.action("good", "read", good, "")

	groupCmd := f.script("g.sh", "echo ok\n")
	os.Chmod(groupCmd, 0o775)
	f.action("groupcmd", "write", groupCmd, "")

	worldCmd := f.script("w.sh", "echo ok\n")
	os.Chmod(worldCmd, 0o757)
	f.action("worldcmd", "write", worldCmd, "")

	f.action("missing", "read", "/nonexistent/path/x", "")

	noexec := filepath.Join(t.TempDir(), "n.sh")
	os.WriteFile(noexec, []byte("x"), 0o644)
	f.action("noexec", "read", noexec, "")

	f.action("filegroup", "read", good, "")
	os.Chmod(filepath.Join(f.dir, ActionsDir, "filegroup.yml"), 0o664)

	os.WriteFile(filepath.Join(f.dir, ActionsDir, "wrongname.yml"), []byte("name: other\ntitle: T\nmode: read\ncommand: "+good+"\n"), 0o644)
	os.WriteFile(filepath.Join(f.dir, ActionsDir, "ignored.txt"), []byte("x"), 0o644)

	res := LoadActions(filepath.Join(f.dir, ActionsDir), f.trust)
	if len(res.Actions) != 1 || res.Actions[0].Name != "good" {
		t.Fatalf("actions: %+v", res.Actions)
	}
	joined := strings.Join(res.Errors, "\n")
	for _, want := range []string{
		"groupcmd.yml: command is group-writable",
		"worldcmd.yml: command is world-writable",
		"missing.yml: command:",
		"noexec.yml: command is not executable",
		"filegroup.yml: file is group-writable",
		"wrongname.yml: name \"other\" must equal",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing error %q in:\n%s", want, joined)
		}
	}
}

func TestLoadActionsFolderPermissions(t *testing.T) {
	f := newFixture(t)
	good := f.script("good.sh", "echo ok\n")
	f.action("good", "read", good, "")
	dir := filepath.Join(f.dir, ActionsDir)

	os.Chmod(dir, 0o775)
	res := LoadActions(dir, f.trust)
	if len(res.Actions) != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "group-writable") {
		t.Fatalf("%+v", res)
	}
	os.Chmod(dir, 0o777)
	res = LoadActions(dir, f.trust)
	if len(res.Actions) != 0 || !strings.Contains(res.Errors[0], "group-writable") {
		t.Fatalf("%+v", res)
	}
	os.Chmod(dir, 0o755)
	if res := LoadActions(dir, f.trust); len(res.Actions) != 1 {
		t.Fatalf("%+v", res)
	}
	// a different owner than the trusted one
	other := TrustUID(uint32(os.Getuid()) + 1)
	res = LoadActions(dir, other)
	if len(res.Actions) != 0 || !strings.Contains(res.Errors[0], "not owned by root") {
		t.Fatalf("%+v", res)
	}
	// a missing folder is simply empty
	if res := LoadActions(filepath.Join(f.dir, "nope"), f.trust); len(res.Actions)+len(res.Errors) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestLoadActionsMaxFifty(t *testing.T) {
	f := newFixture(t)
	good := f.script("good.sh", "echo ok\n")
	for i := 0; i < 52; i++ {
		f.action(fmt.Sprintf("a%02d", i), "read", good, "")
	}
	res := LoadActions(filepath.Join(f.dir, ActionsDir), f.trust)
	if len(res.Actions) != 50 || len(res.Errors) != 2 {
		t.Fatalf("%d actions, errors %v", len(res.Actions), res.Errors)
	}
}

func TestCatalogHashAndEnabled(t *testing.T) {
	dir := t.TempDir()
	trust := TrustUID(uint32(os.Getuid()))
	cat := BuildCatalog(dir, trust)
	if cat.Enabled || len(cat.Actions) != 0 || cat.Hash == "" {
		t.Fatalf("%+v", cat)
	}
	f := newFixture(t)
	f.action("one", "read", f.script("a.sh", "true\n"), "")
	c1 := BuildCatalog(f.dir, f.trust)
	if !c1.Enabled || len(c1.Actions) != 1 || len(c1.Devices) != 1 || c1.Devices[0].Name != "Test iPhone" {
		t.Fatalf("%+v", c1)
	}
	if c1.Hash != CatalogHash(c1) || c1.Hash != BuildCatalog(f.dir, f.trust).Hash {
		t.Fatal("hash must be stable")
	}
	f.action("two", "read", f.script("b.sh", "true\n"), "")
	if c2 := BuildCatalog(f.dir, f.trust); c2.Hash == c1.Hash || len(c2.Actions) != 2 {
		t.Fatalf("hash must change: %+v", c2)
	}
	// the command path is never part of the catalog
	for _, a := range c1.Actions {
		if strings.Contains(a.Description+a.Title+a.Name, "/") {
			t.Fatal("path leaked")
		}
	}
	var _ = payload.ActionInfo{}
}
