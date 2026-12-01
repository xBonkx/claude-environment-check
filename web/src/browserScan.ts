import type { Check, Evidence, Report, Route, ScanOptions, Status } from './types'

type ProbeSession = { token: string; dns_name?: string }
type Observe = { ip?: string; country?: string; countryCode?: string; country_code?: string; asn?: string | number; organization?: string; tls?: Record<string, unknown>; http_version?: string }
type DNSObserve = { observed?: boolean; resolver_ip?: string; country?: string; country_code?: string; asn?: string | number; organization?: string }

export async function scanEnvironment(opts: ScanOptions, onProgress: (message: string) => void = () => {}): Promise<Report> {
  const started = Date.now()
  const timeoutMs = Math.max(3000, (Number(opts.timeout_seconds) || 8) * 1000)
  const platform = collectPlatform()
  const checks: Check[] = []
  const routes: Route[] = []
  const evidence: Evidence[] = []

  onProgress('Данные браузера получены. Проверка настроек Probe.')
  checks.push(browserProfileCheck(platform))

  const probe = normalizeProbe(opts.probe_url)
  let session: ProbeSession | null = null
  if (probe) {
    try {
      onProgress('Создание сеанса Probe и проверка внешнего адреса браузера.')
      session = await withTimeout(createSession(probe), timeoutMs, 'Истекло время ожидания сеанса Probe')
      const obs = await withTimeout(observeProbe(probe, session.token), timeoutMs, 'Истекло время ожидания проверки внешнего адреса через Probe')
      const route = routeFromObserve(obs, 'browser-probe', probe)
      routes.push(route)
      const nonPublic = Boolean(obs.ip && isIPAddress(obs.ip) && !isPublicAddress(obs.ip))
      checks.push(check('route.web_probe', 'proxy', 'Внешний IP по данным Probe', route.public_ip ? 'pass' : 'unknown', route.public_ip ? 'Probe зафиксировал публичный IP-адрес.' : nonPublic ? 'Probe получил loopback-, частный или зарезервированный адрес.' : 'Probe не вернул адрес, который можно определить как публичный.', 20, Boolean(route.public_ip), probe, { observe: obs }))
      const hasTLS = Boolean(obs.tls && ['version', 'ja3', 'ja3_hash'].some(key => typeof obs.tls?.[key] === 'string' && String(obs.tls[key]).trim()))
      checks.push(check('tls.web_probe', 'tls', 'Наблюдение TLS-отпечатка браузера', hasTLS ? 'pass' : 'unknown', hasTLS ? 'Получены версия TLS или JA3 для этого соединения браузера.' : 'Probe не вернул версию TLS или JA3. Наблюдение может быть невозможно, если используется HTTP или TLS завершается на промежуточном прокси.', 10, hasTLS, probe, obs.tls || {}))
    } catch (err) {
      checks.push(unknown('route.web_probe', 'proxy', 'Публичный IP, наблюдаемый веб-страницей', 'Собственный Probe недоступен: ' + errorText(err), 20, probe))
      checks.push(unknown('tls.web_probe', 'tls', 'Наблюдение TLS-отпечатка браузера', 'Нет доступного Probe, поэтому TLS-отпечаток не наблюдается.', 10, probe))
    }
  } else {
    onProgress('Probe не настроен. Проверки DNS, WebSocket и TLS будут отмечены как неопределённые.')
    checks.push(unknown('route.web_probe', 'proxy', 'Публичный IP, наблюдаемый веб-страницей', 'Адрес Probe не указан. Для ограниченной проверки публичного IP можно включить резервные публичные сервисы.', 20, 'Браузер'))
    checks.push(unknown('tls.web_probe', 'tls', 'Наблюдение TLS-отпечатка браузера', 'Адрес Probe не указан, поэтому TLS-отпечаток проверить нельзя.', 10, 'Браузер'))
  }

  if (!routes.some(route => route.public_ip) && opts.public_fallback) {
    try {
      const { route, failures } = await publicFallback(timeoutMs, onProgress)
      routes.push(route)
      checks.push(check('route.public_fallback', 'proxy', 'Публичный IP по данным общедоступного сервиса', route.public_ip ? 'pass' : 'unknown', route.public_ip ? 'Успешно через ' + route.source + ' зафиксирован внешний IP. Этот сервис не определяет регион или состояние учётной записи.' + (failures.length ? ' Предыдущие сервисы завершились неудачно: ' + failures.join('; ') : '') : 'Публичный сервис не вернул внешний IP.', 10, Boolean(route.public_ip), route.source || 'public', { route, failures }))
    } catch (err) {
      checks.push(unknown('route.public_fallback', 'proxy', 'Публичный IP по данным общедоступного сервиса', 'Резервный публичный сервис недоступен: ' + errorText(err), 10, 'Резервный публичный сервис'))
    }
  }

  const route = routes.find(r => r.public_ip) || routes[0]
  checks.push(ipTypeCheck(route))

  if (probe && session) {
    onProgress('Проверка WebSocket и DNS через Probe.')
    const probeRoute = routes.find(r => r.name === 'browser-probe')
    const ws = await websocketCheck(probe, session.token, probeRoute?.public_ip, timeoutMs)
    checks.push(ws.check)
    if (probeRoute && ws.ip) {
      probeRoute.websocket = ws.check.status
      probeRoute.websocket_ip = ws.ip
    }
    checks.push(await dnsCheck(probe, session, timeoutMs))
  } else {
    checks.push(unknown('websocket.web_probe', 'websocket', 'Внешний IP по WebSocket', 'Адрес Probe не указан, сравнить внешний IP для WebSocket нельзя.', 10, 'Браузер'))
    checks.push(unknown('dns.web_probe', 'dns', 'Наблюдение DNS-маршрута', 'Адрес Probe не указан, поэтому внешний адрес DNS-резолвера не наблюдается.', 10, 'Браузер'))
    if (opts.public_fallback) {
      onProgress('Проверка WebSocket-рукопожатия с публичным сервисом Postman.')
      checks.push(await publicWebSocketCheck(timeoutMs))
    }
  }

  onProgress('Отправка базового браузерного запроса к официальному сервису Claude.')
  checks.push(await anthropicCheck(timeoutMs))
  checks.push(unknown('local.proxy.web_limit', 'proxy', 'Чтение системного прокси / PAC', 'Проверьте системный прокси в локальной веб- или настольной версии.', 5, 'Ограничение браузера'))
  checks.push(unknown('local.ca.web_limit', 'tls', 'Чтение системного хранилища сертификатов', 'Проверьте настройки сертификатов в локальной веб- или настольной версии.', 5, 'Ограничение браузера'))
  checks.push(unknown('local.claude.web_limit', 'system', 'Состояние установки Claude Code', 'Проверьте установку и состояние входа в локальной веб- или настольной версии.', 5, 'Ограничение браузера'))

  const limitations = ['Системный прокси, системные сертификаты и состояние входа в CLI можно проверить в локальной версии.']
  const recommendations = checks.some(item => item.status === 'fail' || item.status === 'warn')
    ? ['Разверните соответствующую проверку, чтобы увидеть проблемную цель и ответ.'] : []

  return {
    schema_version: '2.0.0',
    tool_version: '0.3.2-web',
    rules_version: '2026.11.30-web',
    generated_at: new Date().toISOString(),
    duration_ms: Date.now() - started,
    platform,
    routes,
    checks,
    coverage: calculateCoverage(checks),
    evidence,
    recommendations,
    privacy_redactions: ['API Key、Пароли прокси и локальные файлы не считываются веб-страницей и не включаются в отчёт.'],
    metadata: { mode: 'standalone-web', limitations }
  }
}

async function publicWebSocketCheck(timeoutMs: number): Promise<Check> {
  const started = Date.now()
  const host = 'ws.postman-echo.com'
  return await new Promise(resolve => {
    let done = false
    let ws: WebSocket | undefined
    const finish = (ok: boolean, detail: string) => {
      if (done) return
      done = true
      window.clearTimeout(timer)
      try { ws?.close() } catch { /* Закрыто */ }
      resolve(check('websocket.public', 'websocket', 'Публичное WebSocket-рукопожатие', ok ? 'pass' : 'warn', detail, 5, true, host, {}, Date.now() - started))
    }
    const timer = window.setTimeout(() => finish(false, 'Истекло время ожидания подключения к публичному сервису.'), timeoutMs)
    try {
      ws = new WebSocket('wss://' + host + '/raw')
      ws.onopen = () => finish(true, 'WebSocket-соединение с публичным сервисом Postman установлено.')
      ws.onerror = () => finish(false, 'Не удалось подключиться к публичному сервису Postman.')
    } catch { finish(false, 'Не удалось создать публичное WebSocket-соединение.') }
  })
}

function collectPlatform(): Record<string, unknown> {
  const intl = Intl.DateTimeFormat().resolvedOptions()
  const parts = new Intl.NumberFormat().formatToParts(12345.6)
  return {
    os: browserOS(),
    architecture: browserArch(),
    browser: browserName(),
    timezone: intl.timeZone || '',
    utc_offset: offset(),
    locale: navigator.language || intl.locale || '',
    system_locale: intl.locale || navigator.language || '',
    user_languages: Array.from(navigator.languages || []),
    format_settings: {
      decimal: parts.find(p => p.type === 'decimal')?.value || '',
      group: parts.find(p => p.type === 'group')?.value || '',
      calendar: intl.calendar,
      numbering_system: intl.numberingSystem
    },
    online: navigator.onLine,
    hardware_concurrency: navigator.hardwareConcurrency,
    device_memory_gb: (navigator as any).deviceMemory
  }
}

function browserProfileCheck(platform: Record<string, unknown>): Check {
  return check('browser.settings', 'system', 'Настройки браузера', 'pass', 'Считаны язык и часовой пояс, настроенные в браузере.', 0, true, 'Параметры браузера Intl/Navigator', { locale: platform.locale, timezone: platform.timezone })
}

async function createSession(probe: string): Promise<ProbeSession> {
  const r = await fetch(probe + '/v1/session', { method: 'POST', cache: 'no-store' })
  if (!r.ok) throw new Error('HTTP ' + r.status)
  const j = await r.json()
  if (!j.token) throw new Error('Не получен токен Probe')
  return j
}

async function observeProbe(probe: string, token: string): Promise<Observe> {
  const r = await fetch(probe + '/v1/observe?session=' + encodeURIComponent(token), { cache: 'no-store' })
  if (!r.ok) throw new Error('HTTP ' + r.status)
  return await r.json()
}

function routeFromObserve(o: Observe, name: string, source: string): Route {
  return { name, public_ip: o.ip && isPublicAddress(o.ip) ? o.ip : '', country: o.country || '', country_code: o.country_code || o.countryCode || '', asn: asn(o.asn), organization: o.organization || '', source, websocket: 'unknown', tls: o.tls || {} }
}

async function publicFallback(timeoutMs: number, onProgress: (message: string) => void): Promise<{ route: Route; failures: string[] }> {
  const services = [
    { name: 'api64.ipify.org', url: 'https://api64.ipify.org?format=json', json: true },
    { name: 'api.ipify.org', url: 'https://api.ipify.org?format=json', json: true },
    { name: 'icanhazip.com', url: 'https://icanhazip.com/', json: false },
  ]
  const failures: string[] = []
  for (const service of services) {
    onProgress('Проверка публичного внешнего IP: ' + service.name + (failures.length ? '；Предыдущая ошибка: ' + failures.join('、') : ''))
    const controller = new AbortController()
    const timer = window.setTimeout(() => controller.abort(), timeoutMs)
    try {
      const response = await fetch(service.url, { cache: 'no-store', signal: controller.signal })
      if (!response.ok) throw new Error('HTTP ' + response.status)
      const ip = String(service.json ? (await response.json()).ip || '' : await response.text()).trim()
      if (!isIPAddress(ip) || !isPublicAddress(ip)) throw new Error('Не получен действительный публичный IP')
      return { route: { name: 'public-fallback', public_ip: ip, source: service.name, websocket: 'unknown' }, failures }
    } catch (err) {
      failures.push(service.name + ': ' + (err instanceof Error && err.name === 'AbortError' ? 'Тайм-аут' : errorText(err)))
    } finally { window.clearTimeout(timer) }
  }
  throw new Error(failures.join('; '))
}

function isIPAddress(ip: string): boolean {
  if (ip.includes(':')) {
    try { return new URL('http://[' + ip + ']/').hostname.startsWith('[') } catch { return false }
  }
  const parts = ip.split('.')
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

function isPublicAddress(ip: string): boolean {
  if (!isIPAddress(ip)) return false
  if (ip.includes(':')) {
    // Global-unicast only; IPv4-mapped and documentation prefixes remain unknown.
    const canonical = new URL('http://[' + ip + ']/').hostname.slice(1, -1).toLowerCase()
    const first = parseInt(canonical.split(':')[0] || '0', 16)
    return first >= 0x2000 && first <= 0x3fff && !canonical.startsWith('2001:db8:') && canonical !== '2001:db8::'
  }
  const [a, b, c] = ip.split('.').map(Number)
  return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113))
}

async function websocketCheck(probe: string, token: string, httpIP: string | undefined, timeoutMs: number): Promise<{ check: Check; ip?: string }> {
  const started = Date.now()
  try {
    const url = probe.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:') + '/v1/ws?session=' + encodeURIComponent(token)
    const data = await withTimeout(openWS(url), timeoutMs, 'WebSocket Тайм-аут') as Record<string, unknown>
    const ip = String(data.ip || '')
    const same = Boolean(ip && httpIP && ip === httpIP)
    return { ip, check: check('websocket.web_probe', 'websocket', 'Внешний IP по WebSocket', ip ? (!httpIP ? 'unknown' : same ? 'pass' : 'warn') : 'unknown', ip ? (same ? 'Совпадает с внешним IP HTTP.' : 'Не совпадает с внешним IP HTTP или сравнение невозможно.') : 'Внешний IP не получен.', 10, Boolean(ip), probe, { websocket_ip: ip, http_ip: httpIP || '', same_exit: same }, Date.now() - started) }
  } catch (err) {
    return { check: unknown('websocket.web_probe', 'websocket', 'Внешний IP по WebSocket', 'Ошибка WebSocket-подключения: ' + errorText(err), 10, probe) }
  }
}

function openWS(url: string): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url)
    const timer = window.setTimeout(() => { try { ws.close() } catch {}; reject(new Error('Истекло время ожидания')) }, 8000)
    ws.onmessage = e => { window.clearTimeout(timer); try { resolve(JSON.parse(String(e.data))) } catch { resolve({ raw: String(e.data) }) }; try { ws.close() } catch {} }
    ws.onerror = () => { window.clearTimeout(timer); reject(new Error('Ошибка WebSocket')) }
    ws.onclose = () => window.clearTimeout(timer)
  })
}

async function dnsCheck(probe: string, session: ProbeSession, timeoutMs: number): Promise<Check> {
  const dnsName = String(session.dns_name || '').trim().replace(/\.$/, '')
  if (!dnsName || dnsName.length > 253 || !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(dnsName)) return unknown('dns.web_probe', 'dns', 'Наблюдение DNS-маршрута', 'Probe не вернул действительное одноразовое DNS-имя; наблюдать DNS-резолвер невозможно.', 10, probe)
  try {
    triggerDNS(dnsName)
    const deadline = Date.now() + timeoutMs
    let last: DNSObserve = {}
    while (Date.now() < deadline) {
      await sleep(Math.min(400, Math.max(0, deadline - Date.now())))
      const remaining = deadline - Date.now()
      if (remaining <= 0) break
      const r = await withTimeout(fetch(probe + '/v1/session/' + encodeURIComponent(session.token) + '/dns', { cache: 'no-store' }), remaining, 'Тайм-аут наблюдения DNS')
      if (!r.ok) throw new Error('HTTP ' + r.status)
      last = await withTimeout(r.json(), Math.max(1, deadline - Date.now()), 'Тайм-аут наблюдения DNS') as DNSObserve
      if (last.observed && last.resolver_ip) return check('dns.web_probe', 'dns', 'Наблюдение DNS-маршрута', 'pass', 'Авторитетный DNS видит внешний адрес резолвера: ' + last.resolver_ip + ' ' + (last.country_code || ''), 10, true, probe, last as Record<string, unknown>)
    }
    return unknown('dns.web_probe', 'dns', 'Наблюдение DNS-маршрута', 'За время ожидания DNS-записи не обнаружены. Проверьте домен Probe и настройки авторитетного DNS.', 10, probe)
  } catch (err) {
    return unknown('dns.web_probe', 'dns', 'Наблюдение DNS-маршрута', 'Ошибка наблюдения DNS: ' + errorText(err), 10, probe)
  }
}

function triggerDNS(name: string) {
  const host = name.replace(/\.$/, '')
  const link = document.createElement('link')
  link.rel = 'dns-prefetch'
  link.href = '//' + host
  document.head.appendChild(link)
  const img = new Image()
  img.src = 'https://' + host + '/favicon.ico?_=' + Date.now()
  window.setTimeout(() => { try { document.head.removeChild(link) } catch {} }, 3000)
}

async function anthropicCheck(timeoutMs: number): Promise<Check> {
  const started = Date.now()
  try {
    const r = await withTimeout(fetch('https://api.anthropic.com/', { mode: 'no-cors', cache: 'no-store' }), timeoutMs, 'Тайм-аут запроса к официальному сервису Claude')
    return check('anthropic.web_access', 'network', 'Базовая доступность официального сервиса Claude', 'unknown', 'Браузер получил междоменный ответ, но HTTP-статус недоступен.', 25, true, 'api.anthropic.com (режим no-cors)', { response_type: r.type }, Date.now() - started)
  } catch (err) {
    return check('anthropic.web_access', 'network', 'Базовая доступность официального сервиса Claude', 'fail', 'Браузеру не удалось выполнить базовый запрос к api.anthropic.com ' + errorText(err), 25, true, 'api.anthropic.com (режим no-cors)', { error: errorText(err) }, Date.now() - started)
  }
}

function ipTypeCheck(route?: Route): Check {
  if (!route?.public_ip) return unknown('egress.ip_type', 'proxy', 'Тип текущего внешнего IP', 'Публичный внешний IP не определён, поэтому его тип установить нельзя.', 15, 'Браузер')
  const cls = classifyIP([route.organization, route.asn].join(' '))
  return check('egress.ip_type', 'proxy', 'Признаки типа сети оператора', 'unknown', 'Сведения о принадлежности внешнего IP записаны, тип выделения адреса неизвестен.', 15, true, route.source || 'Браузер', { route, classification: cls })
}

function classifyIP(s: string): { category: string; reason: string } {
  const t = s.toLowerCase()
  const bad = ['amazon','aws','google cloud','microsoft','azure','digitalocean','linode','akamai','ovh','hetzner','vultr','oracle cloud','cloudflare','datacenter','data center','hosting','colo','vpn','proxy','tor','leaseweb','contabo']
  if (bad.some(x => t.includes(x))) return { category: 'provider_name_hosting_indicator', reason: 'В названии есть ключевые слова, связанные с хостингом; тип требует проверки.' }
  const good = ['comcast','charter','spectrum','verizon','at&t','cox','frontier','centurylink','bt broadband','deutsche telekom','orange','telefonica','vodafone','telstra','bell canada','rogers','xfinity','residential','broadband','cable','fiber']
  if (good.some(x => t.includes(x))) return { category: 'provider_name_isp_indicator', reason: 'В названии есть ключевые слова, связанные с оператором связи; тип требует проверки.' }
  return { category: 'unknown', reason: 'Недостаточно данных, чтобы определить тип IP.' }
}

function calculateCoverage(checks: Check[]) {
  const total = checks.reduce((sum, c) => sum + c.weight, 0)
  const observed = checks.reduce((sum, c) => sum + (c.status === 'unknown' ? 0 : c.weight), 0)
  return total ? Math.round(observed * 100 / total) : 0
}

function check(id: string, category: string, title: string, status: Status, summary: string, weight: number, observed: boolean, source?: string, evidence?: Record<string, unknown>, duration_ms?: number): Check {
  return { id, category, title, status, summary, weight, observed, source, evidence, duration_ms }
}
function unknown(id: string, category: string, title: string, summary: string, weight: number, source: string) { return check(id, category, title, 'unknown', summary, weight, false, source) }
function normalizeProbe(v: string) { const s = String(v || '').trim().replace(/\/+$/, ''); return s ? (/^https?:\/\//i.test(s) ? s : 'https://' + s) : '' }
function withTimeout<T>(p: Promise<T>, ms: number, msg: string): Promise<T> { return new Promise((res, rej) => { const t = window.setTimeout(() => rej(new Error(msg)), ms); p.then(v => { window.clearTimeout(t); res(v) }, e => { window.clearTimeout(t); rej(e) }) }) }
function sleep(ms: number) { return new Promise(r => window.setTimeout(r, ms)) }
function errorText(e: unknown) { return e instanceof Error ? e.message : String(e) }
function asn(v: unknown) { return v ? (String(v).startsWith('AS') ? String(v) : 'AS' + String(v)) : '' }
function offset() { const m = -new Date().getTimezoneOffset(); const s = m >= 0 ? '+' : '-'; const a = Math.abs(m); return s + String(Math.floor(a / 60)).padStart(2, '0') + ':' + String(a % 60).padStart(2, '0') }
function clamp(v: number) { return Math.max(0, Math.min(100, Math.round(v))) }
function browserOS() { const u = navigator.userAgent; if (/Windows/i.test(u)) return 'Браузер Windows'; if (/Mac/i.test(u)) return 'Браузер macOS'; if (/Linux/i.test(u)) return 'Браузер Linux'; if (/Android/i.test(u)) return 'Браузер Android'; if (/iPhone|iPad/i.test(u)) return 'Браузер iOS'; return 'Неизвестная платформа браузера' }
function browserArch() { const u = navigator.userAgent.toLowerCase(); if (u.includes('arm64') || u.includes('aarch64')) return 'arm64'; if (u.includes('win64') || u.includes('x86_64') || u.includes('wow64')) return 'amd64'; return 'определяется браузером' }
function browserName() { const u = navigator.userAgent; if (/Edg\//.test(u)) return 'Edge'; if (/Chrome\//.test(u)) return 'Chrome/Chromium'; if (/Firefox\//.test(u)) return 'Firefox'; if (/Safari\//.test(u)) return 'Safari'; return 'Неизвестно' }
