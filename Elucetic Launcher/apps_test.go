package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkApp(t *testing.T, root, folder, manifest, version string, compose bool) {
	t.Helper()
	dir := filepath.Join(root, folder)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if manifest != "" {
		os.WriteFile(filepath.Join(dir, manifestName), []byte(manifest), 0o644)
	}
	if version != "" {
		os.WriteFile(filepath.Join(dir, "VERSION"), []byte(version+"\n"), 0o644)
	}
	if compose {
		os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte("services: {}\n"), 0o644)
	}
	if strings.Contains(manifest, `"role":"home"`) {
		os.MkdirAll(filepath.Join(dir, "site"), 0o755)
		os.WriteFile(filepath.Join(dir, "site", "index.html"), []byte("<p>home {{TOKEN}}</p>"), 0o644)
	}
}

func TestDiscoverFindsHomeAndOrdersModules(t *testing.T) {
	root := t.TempDir()
	mkApp(t, root, "Elucetic Home", `{"id":"home","role":"home","name":"Elucetic Home","url":"http://127.0.0.1:8760/","health":"http://127.0.0.1:8760/healthz.json","project":"elucetic-home"}`, "1.0.0", true)
	mkApp(t, root, "Elucetic Offense", `{"id":"offense","name":"Offense","order":2,"url":"u","health":"h","project":"elucetic"}`, "2.13.1", true)
	mkApp(t, root, "Elucetic Forensics", `{"id":"forensics","name":"Forensics","order":1,"url":"u","health":"h","project":"elucetic-forensics"}`, "3.0.0.dev1", true)
	mkApp(t, root, "New folder", "", "", false)                                                          // ignored: not an app
	mkApp(t, root, "Broken", `{"id":"x"`, "", true)                                                      // bad JSON
	mkApp(t, root, "NoCompose", `{"id":"y","name":"Y","url":"u","health":"h","project":"p"}`, "", false) // missing compose
	os.WriteFile(filepath.Join(root, "Elucetic.exe"), []byte("x"), 0o644)

	home, mods, problems, err := discover(root)
	if err != nil {
		t.Fatal(err)
	}
	if home == nil || home.ID != "home" || home.Version != "1.0.0" {
		t.Fatalf("home = %+v", home)
	}
	if len(mods) != 2 || mods[0].ID != "forensics" || mods[1].ID != "offense" {
		t.Fatalf("modules = %+v", mods)
	}
	if mods[1].Version != "2.13.1" || mods[0].dir != filepath.Join(root, "Elucetic Forensics") {
		t.Fatalf("version/dir not read: %+v", mods[1])
	}
	if len(problems) != 2 {
		t.Fatalf("problems = %v", problems)
	}
}

func TestCurrentNeedsMatchingVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true,"version":"2.13.0"}`))
	}))
	defer srv.Close()
	if current(App{Health: srv.URL, Version: "2.13.1"}) {
		t.Fatal("an older running version must count as needing a rebuild")
	}
	if !current(App{Health: srv.URL, Version: "2.13.0"}) {
		t.Fatal("matching version should be current")
	}
	if current(App{Health: "http://127.0.0.1:1/healthz", Version: "1"}) {
		t.Fatal("unreachable app is not current")
	}
}

func TestPortAndHolder(t *testing.T) {
	a := App{URL: "http://127.0.0.1:8770/", Project: "elucetic-forensics"}
	if a.port() != "8770" {
		t.Fatalf("port %q", a.port())
	}
	if h := otherHolder("elucetic-forensics\n", a.Project); h != "" {
		t.Fatalf("own project is not a holder: %q", h)
	}
	if h := otherHolder("\nelucetic-platform\r\n", a.Project); h != "elucetic-platform" {
		t.Fatalf("holder %q", h)
	}
}

func TestPathFallbacks(t *testing.T) {
	dir := t.TempDir()
	ext := filepath.Join(dir, "drive")
	if err := os.Mkdir(ext, 0o755); err != nil {
		t.Fatal(err)
	}
	a := App{Name: "Forensics", dir: dir, OptionalPaths: map[string]string{"ELUCETIC_EXTERNAL_EVIDENCE": "./evidence-external"}}
	if env, notes := a.pathFallbacks(); len(env) != 0 || len(notes) != 0 {
		t.Fatalf("no .env: %v %v", env, notes)
	}
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("# external drive\r\nELUCETIC_EXTERNAL_EVIDENCE=\"" + ext + "\"\r\n")
	if env, _ := a.pathFallbacks(); len(env) != 0 {
		t.Fatalf("present folder replaced: %v", env)
	}
	write("ELUCETIC_EXTERNAL_EVIDENCE=" + filepath.Join(dir, "unplugged") + "\n")
	env, notes := a.pathFallbacks()
	if env["ELUCETIC_EXTERNAL_EVIDENCE"] != "./evidence-external" || len(notes) != 1 {
		t.Fatalf("missing folder: %v %v", env, notes)
	}
	write("ELUCETIC_EXTERNAL_EVIDENCE=drive\n") // relative to the app folder
	if env, _ := a.pathFallbacks(); len(env) != 0 {
		t.Fatalf("relative folder: %v", env)
	}
}

func TestDiscoverNativeAppsAndTools(t *testing.T) {
	root := t.TempDir()
	mkApp(t, root, "Elucetic Home", `{"id":"home","role":"home","name":"Elucetic Home","url":"u","health":"h","project":"elucetic-home"}`, "1.1.0", true)
	mkApp(t, root, "Elucetic Console", `{"id":"console","name":"Console","order":3,"kind":"native","exe":"EluceticConsole.exe","args":["-background"],"url":"http://127.0.0.1:8790/","health":"http://127.0.0.1:8790/healthz"}`, "1.1.0", false)
	os.WriteFile(filepath.Join(root, "Elucetic Console", "EluceticConsole.exe"), []byte("x"), 0o644)
	mkApp(t, root, "Elucetic Collect", `{"id":"collect","name":"Collect","order":4,"kind":"tool","exe":"EluceticCollect.exe"}`, "1.0.2", false)
	os.WriteFile(filepath.Join(root, "Elucetic Collect", "EluceticCollect.exe"), []byte("x"), 0o644)
	// Problems: program missing, program outside its folder, unknown kind, native without health.
	mkApp(t, root, "NoExe", `{"id":"a","name":"A","kind":"native","exe":"A.exe","url":"u","health":"h"}`, "", false)
	mkApp(t, root, "Escape", `{"id":"b","name":"B","kind":"tool","exe":"..\\..\\Windows\\calc.exe"}`, "", false)
	mkApp(t, root, "Weird", `{"id":"c","name":"C","kind":"service","exe":"C.exe"}`, "", false)
	mkApp(t, root, "NoHealth", `{"id":"d","name":"D","kind":"native","exe":"D.exe","url":"u"}`, "", false)
	os.WriteFile(filepath.Join(root, "NoHealth", "D.exe"), []byte("x"), 0o644)

	home, mods, problems, err := discover(root)
	if err != nil || home == nil {
		t.Fatal(err, home)
	}
	if len(mods) != 2 || mods[0].ID != "console" || mods[1].ID != "collect" {
		t.Fatalf("modules = %+v", mods)
	}
	c, k := mods[0], mods[1]
	if !c.native() || c.dockerd() || c.tool() || c.Folder != "Elucetic Console" || len(c.Args) != 1 || c.Version != "1.1.0" {
		t.Fatalf("console = %+v", c)
	}
	if !k.tool() || k.dockerd() || k.Folder != "Elucetic Collect" || k.Version != "1.0.2" {
		t.Fatalf("collect = %+v", k)
	}
	if !current(k) {
		t.Fatal("a tool has nothing to run, so it is always current")
	}
	if len(problems) != 4 {
		t.Fatalf("problems = %v", problems)
	}
}

func TestDockerIsTheDefaultKind(t *testing.T) {
	if a := (App{}); !a.dockerd() || a.native() || a.tool() {
		t.Fatal("an app without a kind is a docker app")
	}
	if (App{Kind: "docker"}).dockerd() != true {
		t.Fatal("kind docker")
	}
}

func TestVirtualizationProblem(t *testing.T) {
	for _, c := range []struct{ report, short string }{
		{"hypervisor=True\r\nfirmware=False\r\n", ""}, // with the hypervisor on, Windows reports firmware as off
		{"", ""},
		{"Get-CimInstance : Access denied", ""},
		{"hypervisor=False\r\nfirmware=False\r\n", "virtualization is off in this PC's BIOS"},
		{"hypervisor=False\r\nfirmware=True\r\n", "Windows' virtualization feature is off"},
	} {
		err := virtualizationProblem(c.report)
		if (err == nil) != (c.short == "") || (err != nil && shortReason(err) != c.short) {
			t.Errorf("%q: %v", c.report, err)
		}
	}
}
