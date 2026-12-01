package scanner

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"claude-environment-check/internal/model"
)

const maxCertificateBytes = 1 << 20

type certificateObservation struct {
	state                  string
	count, expired, future int
}

func enterpriseCertificateCheck(now time.Time) model.Check {
	caPath := os.Getenv("NODE_EXTRA_CA_CERTS")
	clientPath := os.Getenv("CLAUDE_CODE_CLIENT_CERT")
	keyPath := os.Getenv("CLAUDE_CODE_CLIENT_KEY")
	keyInfo, keyState := certificateFileInfo(keyPath)
	if keyState == "present" && keyInfo.Size() == 0 {
		keyState = "empty"
	}
	ca := inspectCertificateFile(caPath, keyPath, keyInfo, now)
	client := inspectCertificateFile(clientPath, keyPath, keyInfo, now)

	pair := "incomplete"
	switch {
	case clientPath == "" && keyPath == "":
		pair = "not_configured"
	case clientPath != "" && keyPath != "":
		pair = "both_configured"
	}
	c := model.Check{
		ID: "network.certificates", Category: "tls", Title: "Корпоративные CA и настройка взаимной TLS-аутентификации",
		Source: "Переменные окружения процесса и локальные метаданные сертификатов", Status: model.Pass, Observed: true,
		Evidence: map[string]any{
			"ca_state": ca.state, "ca_count": ca.count, "ca_expired": ca.expired, "ca_future": ca.future,
			"client_cert_state": client.state, "client_cert_count": client.count,
			"client_cert_expired": client.expired, "client_cert_future": client.future,
			"key_state": keyState, "pair_state": pair,
		},
	}
	switch {
	case pair == "incomplete":
		c.Status = model.Warn
		c.Summary = "В текущем процессе настроен только один из двух параметров взаимной TLS-аутентификации: клиентский сертификат или закрытый ключ. Проверьте обе переменные окружения."
	case ca.state == "unset" && pair == "not_configured":
		c.Summary = "Для текущего процесса не настроены дополнительные CA или клиентский сертификат mTLS. Оба параметра являются необязательными."
	case certificateIssue(ca.state) || certificateIssue(client.state) || keyState == "empty" || keyState == "missing":
		c.Status = model.Warn
		c.Summary = "В локальной конфигурации сертификатов обнаружена проблема. Проверьте файлы, формат PEM и сроки действия в подробностях."
	case (ca.state != "unset" && ca.state != "valid") || (client.state != "unset" && client.state != "valid") || (keyState != "unset" && keyState != "present"):
		c.Status = model.Unknown
		c.Summary = "Некоторые настроенные файлы выходят за пределы безопасного локального чтения или недоступны; состояние сертификатов не подтверждено."
	default:
		c.Summary = "PEM-сертификаты, настроенные для текущего процесса, действительны. Для закрытого ключа проверяются только метаданные файла. Совпадение сертификата и ключа, загрузка сертификата Claude Code и результат рукопожатия не подтверждены."
	}
	return c
}

func certificateIssue(state string) bool {
	switch state {
	case "expired", "not_yet_valid", "mixed_validity", "partial_pem", "invalid_pem", "missing", "key_path":
		return true
	}
	return false
}

func certificateFileError(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "missing"
	}
	return "unreadable"
}

// 逐级核对，避免通过父目录的符号链接或 Windows 重解析点访问远端资源。
func certificateFileInfo(path string) (fs.FileInfo, string) {
	if path == "" {
		return nil, "unset"
	}
	if !filepath.IsAbs(path) || !certificateLocalPath(path) {
		return nil, "unsafe_path"
	}
	clean := filepath.Clean(path)
	root := filepath.VolumeName(clean) + string(os.PathSeparator)
	relative, err := filepath.Rel(root, clean)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return nil, "unsafe_path"
	}
	parts := strings.Split(relative, string(os.PathSeparator))
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return nil, certificateFileError(err)
		}
		if info.Mode()&os.ModeSymlink != 0 || certificateReparsePoint(info) {
			return nil, "unsafe_path"
		}
		if i == len(parts)-1 {
			if !info.Mode().IsRegular() {
				return nil, "unsafe_path"
			}
			return info, "present"
		}
		if !info.IsDir() {
			return nil, "unsafe_path"
		}
	}
	return nil, "unsafe_path"
}

func inspectCertificateFile(path, keyPath string, keyInfo fs.FileInfo, now time.Time) certificateObservation {
	info, state := certificateFileInfo(path)
	if state != "present" {
		return certificateObservation{state: state}
	}
	if keyPath != "" && (filepath.Clean(path) == filepath.Clean(keyPath) || (keyInfo != nil && os.SameFile(info, keyInfo))) {
		return certificateObservation{state: "key_path"}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pem", ".crt", ".cer":
	default:
		return certificateObservation{state: "unsafe_path"}
	}
	if info.Size() > maxCertificateBytes {
		return certificateObservation{state: "size_limit"}
	}
	file, err := os.Open(path)
	if err != nil {
		return certificateObservation{state: certificateFileError(err)}
	}
	defer file.Close()
	openInfo, err := file.Stat()
	if err != nil || !openInfo.Mode().IsRegular() || !os.SameFile(info, openInfo) {
		return certificateObservation{state: "unsafe_path"}
	}
	if openInfo.Size() > maxCertificateBytes {
		return certificateObservation{state: "size_limit"}
	}
	return inspectCertificatePEM(file, now)
}

// 只解码 CERTIFICATE 段。报告只保留数量、格式和有效期状态。
func inspectCertificatePEM(reader io.Reader, now time.Time) certificateObservation {
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	limited := &io.LimitedReader{R: reader, N: maxCertificateBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), maxCertificateBytes+2)
	result := certificateObservation{}
	var block bytes.Buffer
	bad := false
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		switch {
		case bytes.Equal(line, []byte(begin)):
			if block.Len() != 0 {
				bad = true
			}
			block.Reset()
			block.WriteString(begin + "\n")
		case bytes.Equal(line, []byte(end)) && block.Len() != 0:
			block.WriteString(end + "\n")
			item, _ := pem.Decode(block.Bytes())
			block.Reset()
			if item == nil {
				bad = true
				continue
			}
			cert, err := x509.ParseCertificate(item.Bytes)
			if err != nil {
				bad = true
				continue
			}
			result.count++
			if now.After(cert.NotAfter) {
				result.expired++
			} else if now.Before(cert.NotBefore) {
				result.future++
			}
		case bytes.HasPrefix(line, []byte("-----BEGIN ")):
			bad = true
			block.Reset()
			// 遇到私钥段立即结束，避免继续读取其内容。
			if bytes.Contains(line, []byte("PRIVATE KEY-----")) {
				return certificatePEMState(result, true)
			}
		case block.Len() > 0:
			block.Write(line)
			block.WriteByte('\n')
		case len(line) == 0 || line[0] == '#':
		default:
			bad = true
		}
	}
	if limited.N == 0 {
		return certificateObservation{state: "size_limit"}
	}
	if scanner.Err() != nil {
		return certificateObservation{state: "unreadable"}
	}
	return certificatePEMState(result, bad || block.Len() != 0)
}

func certificatePEMState(result certificateObservation, malformed bool) certificateObservation {
	switch {
	case result.count == 0:
		result.state = "invalid_pem"
	case malformed:
		result.state = "partial_pem"
	case result.expired == result.count:
		result.state = "expired"
	case result.future == result.count:
		result.state = "not_yet_valid"
	case result.expired+result.future > 0:
		result.state = "mixed_validity"
	default:
		result.state = "valid"
	}
	return result
}
