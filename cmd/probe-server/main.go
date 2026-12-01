package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"claude-environment-check/internal/probe"
)

func main() {
	listen := flag.String("listen", ":8443", "Адрес прослушивания HTTPS/HTTP")
	cert := flag.String("cert", "", "PEM-файл TLS-сертификата")
	key := flag.String("key", "", "PEM-файл закрытого TLS-ключа")
	dnsListen := flag.String("dns-listen", ":53", "Адрес авторитетного DNS по UDP/TCP; пустое значение отключает DNS")
	zone := flag.String("dns-zone", "", "Делегированная авторитетная DNS-зона")
	answer := flag.String("dns-answer-ip", "192.0.2.1", "Ответ для записи A")
	geoCity := flag.String("geoip-city", "", "Путь к базе GeoLite2 City")
	geoASN := flag.String("geoip-asn", "", "Путь к базе GeoLite2 ASN")
	secret := flag.String("secret", os.Getenv("PROBE_SECRET"), "Секрет HMAC (или PROBE_SECRET)")
	flag.Parse()
	secretBytes := []byte(*secret)
	if len(secretBytes) < 32 {
		secretBytes = make([]byte, 32)
		_, _ = rand.Read(secretBytes)
		fmt.Fprintln(os.Stderr, "предупреждение: создан временный секрет Probe:", base64.RawURLEncoding.EncodeToString(secretBytes))
	}
	s, err := probe.New(probe.Config{Zone: *zone, AnswerIPv4: net.ParseIP(*answer), TTL: 10 * time.Minute, Secret: secretBytes, GeoIPCityPath: *geoCity, GeoIPASNPath: *geoASN})
	if err != nil {
		fatal(err)
	}
	defer s.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *dnsListen != "" && *zone != "" {
		go func() {
			if err := s.RunDNS(ctx, *dnsListen); err != nil {
				fmt.Fprintln(os.Stderr, "Ошибка DNS:", err)
				stop()
			}
		}()
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, ConnContext: s.ConnContext}
	go func() {
		var e error
		if *cert != "" && *key != "" {
			e = srv.ServeTLS(probe.SniffListener(ln), *cert, *key)
		} else {
			fmt.Fprintln(os.Stderr, "предупреждение: используется обычный HTTP; для рабочей среды укажите --cert и --key")
			e = srv.Serve(ln)
		}
		if e != nil && e != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, e)
			stop()
		}
	}()
	fmt.Printf("Probe прослушивает %s (DNS-зона %q)\n", *listen, strings.TrimSpace(*zone))
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
}
func fatal(err error) { fmt.Fprintln(os.Stderr, "ошибка:", err); os.Exit(1) }
