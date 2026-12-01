# Запуск Codex CLI через предоставленный пользователем HTTP(S)-прокси.
# Настройки Windows и файлы Codex не изменяются.
param([string] $Proxy)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Proxy)) {
    $Proxy = Read-Host 'Введите адрес разрешённого прокси (http://адрес:порт)'
}
$uri = $null
if (-not [Uri]::TryCreate($Proxy, [UriKind]::Absolute, [ref]$uri) -or
    $uri.Scheme -notin @('http','https') -or -not $uri.Host -or
    $uri.Port -lt 1 -or $uri.Port -gt 65535 -or $uri.UserInfo -or
    $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment) {
    throw 'Нужен корректный HTTP(S)-прокси без логина, пароля и дополнительных параметров.'
}
$codex = Get-Command codex -CommandType Application,ExternalScript -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $codex) { throw 'Codex CLI не найден в PATH. Установите официальный CLI.' }
$keys = @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','WS_PROXY','WSS_PROXY')
$previous = @{}
foreach ($key in $keys) { $previous[$key] = [Environment]::GetEnvironmentVariable($key,'Process') }
try {
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key,$Proxy,'Process') }
    Write-Host 'Запуск Codex CLI с прокси только для этого процесса и его дочерних процессов.'
    Write-Host 'NO_PROXY и параметры Codex сохраняются. Не все подключения обязаны учитывать переменные прокси.'
    & $codex.Source
} finally {
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key,$previous[$key],'Process') }
}
