package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionComparison(t *testing.T) {
	for _, tc := range []struct{ a,b string; want int }{
		{"0.3.4","0.3.3",1},{"0.3.3","0.3.3",0},{"0.3.2","0.3.3",-1},{"v1.0.0","0.9.9",1},
	} {
		if got:=compareVersions(tc.a,tc.b);got!=tc.want { t.Fatalf("compareVersions(%q,%q)=%d want %d",tc.a,tc.b,got,tc.want) }
	}
	if validVersion("1.2") || validVersion("1.2.3-beta") || validVersion("x.2.3") { t.Fatal("invalid semantic version accepted") }
}

func TestParseChecksumRequiresExactFilename(t *testing.T) {
	hash:=strings.Repeat("a",64)
	got,err:=parseChecksum(hash+"  other.exe\n"+hash+"  "+installerName,installerName)
	if err!=nil||got!=hash { t.Fatalf("got %q, %v",got,err) }
	if _,err:=parseChecksum(hash+"  installer.exe",installerName);err==nil { t.Fatal("missing checksum accepted") }
}

func TestCheckAndDownloadVerifiesReleaseAsset(t *testing.T) {
	binary:=[]byte("fake installer bytes for checksum test")
	sum:=sha256.Sum256(binary)
	checksum:=hex.EncodeToString(sum[:])
	mux:=http.NewServeMux()
	server:=httptest.NewTLSServer(mux)
	defer server.Close()
	mux.HandleFunc("/release",func(w http.ResponseWriter,r *http.Request){
		rel:=map[string]any{"name":"Nightly v0.3.4","body":"Version: 0.3.4\n\n- Update","html_url":"https://github.com/xBonkx/claude-environment-check/releases/tag/nightly","published_at":"2026-12-02T00:00:00Z","assets":[]any{
			map[string]any{"name":installerName,"size":len(binary),"browser_download_url":server.URL+"/installer"},
			map[string]any{"name":checksumsName,"size":len(checksum)+len(installerName)+3,"browser_download_url":server.URL+"/checksums"},
		}}
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/checksums",func(w http.ResponseWriter,r *http.Request){fmt.Fprintf(w,"%s  %s\n",checksum,installerName)})
	mux.HandleFunc("/installer",func(w http.ResponseWriter,r *http.Request){_,_=w.Write(binary)})
	transport:=server.Client().Transport.(*http.Transport)
	host:=strings.Split(strings.TrimPrefix(server.URL,"https://"),":")[0]
	client:=&Client{HTTP:&http.Client{Transport:transport},ReleaseAPI:server.URL+"/release",APIHost:host,AssetHost:host,AllowedHost:map[string]bool{host:true},CacheDir:t.TempDir()}
	info,err:=client.Check(context.Background(),"0.3.3")
	if err!=nil { t.Fatal(err) }
	if !info.Available || info.Version!="0.3.4" || info.DownloadSize!=int64(len(binary)) { t.Fatalf("unexpected update info: %+v",info) }
	path,err:=client.Download(context.Background(),"0.3.3")
	if err!=nil { t.Fatal(err) }
	if filepath.Base(path)!=installerName { t.Fatalf("unexpected installer path %q",path) }
	got,err:=os.ReadFile(path)
	if err!=nil || string(got)!=string(binary) { t.Fatalf("downloaded file mismatch: %v",err) }
}

func TestDownloadRejectsTamperedInstaller(t *testing.T) {
	binary:=[]byte("tampered installer")
	mux:=http.NewServeMux()
	server:=httptest.NewTLSServer(mux)
	defer server.Close()
	hash:=sha256.Sum256([]byte("original installer"))
	checksum:=hex.EncodeToString(hash[:])
	mux.HandleFunc("/release",func(w http.ResponseWriter,r *http.Request){
		rel:=map[string]any{"body":"Version: 0.3.4","assets":[]any{
			map[string]any{"name":installerName,"size":len(binary),"browser_download_url":server.URL+"/installer"},
			map[string]any{"name":checksumsName,"size":len(checksum)+len(installerName)+3,"browser_download_url":server.URL+"/checksums"},
		}}
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/checksums",func(w http.ResponseWriter,r *http.Request){fmt.Fprintf(w,"%s  %s\n",checksum,installerName)})
	mux.HandleFunc("/installer",func(w http.ResponseWriter,r *http.Request){_,_=w.Write(binary)})
	transport:=server.Client().Transport.(*http.Transport)
	host:=strings.Split(strings.TrimPrefix(server.URL,"https://"),":")[0]
	client:=&Client{HTTP:&http.Client{Transport:transport},ReleaseAPI:server.URL+"/release",APIHost:host,AssetHost:host,AllowedHost:map[string]bool{host:true},CacheDir:t.TempDir()}
	if _,err:=client.Download(context.Background(),"0.3.3");err==nil { t.Fatal("tampered installer was accepted") }
}

func TestReleaseURLRejectsNonGitHubHost(t *testing.T) {
	client:=NewClient()
	if _,err:=client.allowedURL("https://example.com/payload.exe","github.com");err==nil { t.Fatal("untrusted release host accepted") }
	if _,err:=client.allowedURL("http://github.com/payload.exe","github.com");err==nil { t.Fatal("plain HTTP release accepted") }
}
