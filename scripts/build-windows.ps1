$ErrorActionPreference = 'Stop'
# Windows PowerShell 5 не преобразует сбой внешней команды в исключение автоматически.
function Assert-Exit([string] $Step) { if ($LASTEXITCODE -ne 0) { throw "$Step завершился с ошибкой. Код выхода: $LASTEXITCODE" } }
$Root = Split-Path -Parent $PSScriptRoot
Push-Location (Join-Path $Root 'frontend')
npm ci
Assert-Exit 'npm ci'
npm run build
Assert-Exit 'npm run build'
Pop-Location
Push-Location (Join-Path $Root 'web')
npm ci
Assert-Exit 'npm ci'
npm run build
Assert-Exit 'npm run build'
Pop-Location
Push-Location $Root
go test ./...
Assert-Exit 'go test ./...'
New-Item -ItemType Directory -Force 'build/bin' | Out-Null
go build -trimpath -tags 'desktop,production' -ldflags '-s -w -H windowsgui' -o 'build/bin/ClaudeEnvironmentCheck.exe' .
Assert-Exit 'go build -trimpath -tags ''desktop,production'' -ldflags ''-s -w -H windowsgui'' -o ''build/bin/ClaudeEnvironmentCheck.exe'' .'
go build -trimpath -ldflags '-s -w' -o 'build/bin/claude-env-check.exe' ./cmd/claude-env-check
Assert-Exit 'go build -trimpath -ldflags ''-s -w'' -o ''build/bin/claude-env-check.exe'' ./cmd/claude-env-check'
go build -trimpath -ldflags '-s -w' -o 'build/bin/probe-server.exe' ./cmd/probe-server
Assert-Exit 'go build -trimpath -ldflags ''-s -w'' -o ''build/bin/probe-server.exe'' ./cmd/probe-server'
Pop-Location

