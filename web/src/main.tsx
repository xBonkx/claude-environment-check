import React, { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { scanEnvironment } from './browserScan'
import type { Check, Report, Route, Status } from './types'
import './style.css'
import { ScanStatusPanel } from '../../frontend/src/diagnostics/ScanStatusPanel'
import { OfficialServiceStatus } from '../../frontend/src/diagnostics/OfficialServiceStatus'
import type { SafeReport } from '../../frontend/src/diagnostics/report'
import { DiagnosticWorkspace } from '../../frontend/src/diagnostics/Workspace'

const defaultProbe = ''
// Only the explicitly launched loopback server injects this per-process token.
// The static website keeps its existing browser-only behavior.
const localToken = document.querySelector<HTMLMetaElement>('meta[name="local-session"]')?.content || ''
const localMode = Boolean(localToken) && location.protocol === 'http:' && ['127.0.0.1', '[::1]', '::1'].includes(location.hostname)
type RouteWithProxy = Route & { proxy?: string; error?: string; egress_proxy?: string; geo_source?: string; geo_error?: string }

async function observeLocalBrowserTLS(): Promise<Record<string, string>> {
  const request = (path: string) => fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Local-Scan-Token': localToken }, body: '{}' })
  try {
    const start = await request('/api/browser-tls/start')
    if (!start.ok) throw new Error('Не удалось запустить локальное наблюдение TLS')
    const { address } = await start.json() as { address: string }
    if (!/^127\.0\.0\.1:(?:[1-9]\d{0,4})$/.test(address) || Number(address.split(':')[1]) > 65535) throw new Error('Некорректный адрес локального прослушивания')
    // The one-shot listener deliberately does not complete TLS and installs no certificate.
    // The rejected fetch is expected after the browser has sent its ClientHello.
    void fetch('https://' + address + '/', { mode: 'no-cors', cache: 'no-store' }).catch(() => {})
    const response = await request('/api/browser-tls/result')
    if (!response.ok) throw new Error(await response.text())
    const result = await response.json() as { ja3?: string; ja3_hash?: string }
    if (!result.ja3 || !result.ja3_hash) throw new Error('Не удалось получить полный отпечаток')
    return { status: 'pass', ja3: result.ja3, ja3_hash: result.ja3_hash }
  } catch (e) {
    return { status: 'unknown', reason: e instanceof Error ? e.message : String(e) }
  }
}

function App() {
  const [probe, setProbe] = useState(defaultProbe)
  const [timeout, setTimeoutSeconds] = useState(8)
  const [fallback, setFallback] = useState(true)
  const [profile, setProfile] = useState('all')
  const [authenticated, setAuthenticated] = useState(false)
  const [running, setRunning] = useState(false)
  const [progress, setProgress] = useState('')
  const [report, setReport] = useState<Report | null>(null)
  const [loaded, setLoaded] = useState<SafeReport | null>(null)
  const [error, setError] = useState('')
  const [expert, setExpert] = useState(false)

  async function run() {
    if (running) return
    setRunning(true)
    setReport(null)
    setLoaded(null)
    setError('')
    setProgress('Подготовка к проверке...')
    try {
      if (localMode) {
        setProgress('Проверка настроек компьютера и сетевого подключения...')
        const browserTLS = observeLocalBrowserTLS()
        const response = await fetch('/api/scan', {
          method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Local-Scan-Token': localToken },
          body: JSON.stringify({ profile, authenticated, timeout_seconds: Math.min(15, Math.max(1, timeout)), public_fallback: fallback, probe_url: probe.trim() })
        })
        if (!response.ok) throw new Error('Ошибка локального сканирования: ' + await response.text())
        const result = await response.json() as Report
        setReport({ ...result, routes: result.routes || [], checks: result.checks || [], evidence: result.evidence || [], recommendations: result.recommendations || [], metadata: { ...result.metadata, mode: 'local', browser_tls_local: await browserTLS } })
      } else {
        setReport(await scanEnvironment({ probe_url: probe, timeout_seconds: timeout, public_fallback: fallback }, setProgress))
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setRunning(false)
      setProgress('')
    }
  }

  return <div className="app" lang="ru">
    <main>
      <ScanStatusPanel mode={localMode ? 'local' : 'browser'} report={loaded ?? report} viewingSaved={!!loaded} running={running} progress={progress} error={error} onScan={run} />
      <OfficialServiceStatus />
      <details className="panel config-panel">
        <summary>Настройки проверки</summary>
        <fieldset className="settings" disabled={running} aria-label="Настройки проверки">
          {localMode && <label>Сетевой маршрут
            <select value={profile} onChange={e => setProfile(e.target.value)}>
              <option value="all">Прямое соединение, прокси из переменных окружения и системный прокси Windows</option>
              <option value="direct">Только прямое соединение</option>
              <option value="system-proxy">Только прокси из переменных окружения</option>
            </select>
          </label>}
          <label>{localMode ? 'Адрес собственного Probe-сервера (необязательно)' : 'Публичный адрес Probe-сервера (необязательно)'}
            <input value={probe} onChange={e => setProbe(e.target.value)} placeholder="https://probe.example.com" />
          </label>
          <label>Тайм-аут одной проверки (с)
            <input type="number" min={3} max={localMode ? 15 : 30} value={timeout} onChange={e => setTimeoutSeconds(Math.min(localMode ? 15 : 30, Math.max(3, Number(e.target.value) || 8)))} />
          </label>
          <label className="checkline">
            <input type="checkbox" checked={fallback} onChange={e => setFallback(e.target.checked)} />
            {localMode ? 'Разрешить публичные сервисы определения IP' : 'Разрешить публичную проверку IP и WebSocket через Postman'}
          </label>
          {localMode && <label className="checkline"><input type="checkbox" checked={authenticated} onChange={e => setAuthenticated(e.target.checked)} />Проверить доступ к API Claude с ключом из локального окружения</label>}
        </fieldset>
      </details>
      <DiagnosticWorkspace key={report?.generated_at || 'initial'} report={report} loaded={loaded} setLoaded={setLoaded} />
      {!loaded && report && <details className="panel raw-panel"><summary>Устройство, сеть и исходные данные</summary><ReportView report={report} expert={expert} setExpert={setExpert} /></details>}
    </main>
    <footer><span>Claude Проверка среды</span><nav aria-label="Полезные ссылки">
      <a href="https://code.claude.com/docs/" target="_blank" rel="noreferrer">Официальная документация</a>
      <a href="https://github.com/xBonkx/claude-environment-check/releases" target="_blank" rel="noreferrer">Скачать локальную версию</a>
    </nav></footer>
  </div>
}

function ReportView({ report, expert, setExpert }: { report: Report; expert: boolean; setExpert: (v: boolean) => void }) {
  const groups = groupChecks(report.checks)
  const publicRoute = report.routes.find(r => r.public_ip)
  const isLocal = report.metadata?.mode === 'local'
  const browserTLS = report.metadata?.browser_tls_local as Record<string, string> | undefined
  return <>
    <section className="panel">
      <h2>Внешний адрес на разных маршрутах</h2>
      {isLocal ? <div className="local-routes">{report.routes.map((r, i) => <div className="route-node" key={i}>
        <b>{r.name === 'direct' ? 'Прямое соединение' : r.name === 'environment' ? 'Прокси из переменных окружения' : r.name === 'windows-system' ? 'Системный прокси Windows' : r.name}</b>
        <span>Публичный IP: {r.public_ip || 'Не подтверждён'}; Источник: {r.source || 'Не записан'}{(r as RouteWithProxy).egress_proxy ? '; Прокси для проверки внешнего IP: ' + (r as RouteWithProxy).egress_proxy : ''}{(r as RouteWithProxy).proxy ? '; Прокси маршрута: ' + (r as RouteWithProxy).proxy : ''}</span>
        {(r.country || r.country_code || r.asn || r.organization) && <span>; Регион / сеть: {[r.country || r.country_code, r.asn, r.organization].filter(Boolean).join(' / ')}{(r as RouteWithProxy).geo_source ? '（Источник: ' + (r as RouteWithProxy).geo_source + '）' : ''}</span>}
        {(r as RouteWithProxy).geo_error && <span>; Не удалось определить регион: {(r as RouteWithProxy).geo_error}</span>}
        {(r as RouteWithProxy).error && <span>; Описание: {(r as RouteWithProxy).error}</span>}
      </div>)}</div> : <div className="route">
        <RouteNode title="Браузер" text={String(report.platform.browser || report.platform.os || 'Браузер')} />
        <RouteNode title="Внешний адрес браузера" text={publicRoute?.public_ip ? publicRoute.public_ip + ' / ' + (publicRoute.source || 'Источник неизвестен') : 'Публичный IP не определён'} />
        <RouteNode title="Запрос браузера к официальному сервису Claude" text={statusText(report.checks.find(c => c.id === 'anthropic.web_access')?.status || 'unknown')} />
      </div>}
    </section>

    {isLocal && <section className="panel"><h2>Настройки, считанные на этом компьютере</h2><p>Система: {String(report.platform.os || 'Неизвестно')}; Часовой пояс: {String(report.platform.timezone || 'Неизвестно')}; Язык: {String(report.platform.locale || 'Неизвестно')}</p><p>Claude Code: {String(report.platform.claude_version || report.platform.claude_path || 'Не найдено или не удалось прочитать')}; Системный прокси: {String(report.platform.system_proxy || 'Не удалось получить данные')}</p><p>Локальные DNS-серверы: {Array.isArray(report.platform.dns_servers) && report.platform.dns_servers.length ? report.platform.dns_servers.join(', ') : 'Не удалось получить данные'}</p></section>}
    {isLocal && <section className="panel"><h2>TLS-отпечаток локального соединения</h2>{browserTLS?.status === 'pass' ? <><p>Зафиксирован ClientHello, отправленный этой страницей на локальный порт. Хеш JA3: <code>{browserTLS.ja3_hash}</code></p><details><summary>Показать исходное значение JA3</summary><pre>{browserTLS.ja3}</pre></details></> : <p>Не удалось зафиксировать: {browserTLS?.reason || 'Браузер не вернул данные ClientHello'}</p>}</section>}

    <section className="panel">
      <div className="panel-head">
        <h2>Исходные записи проверок</h2>
        <button onClick={() => setExpert(!expert)}>{expert ? 'Скрыть технические подробности' : 'Показать технические подробности'}</button>
      </div>
      {Object.entries(groups).map(([name, items]) => <div className="group" key={name}>
        <h3>{categoryName(name)}</h3>
        {items.map(c => <CheckRow key={c.id} check={c} expert={expert} local={isLocal} />)}
      </div>)}
    </section>

    {report.evidence.length > 0 && <section className="panel">
      <h2>Основания диагностики</h2>
      {report.evidence.map((e, i) => <div className="evidence" key={i}><span>{e.message}</span><em>{({high:'Высокая',medium:'Средняя',low:'Низкая'} as Record<string,string>)[e.confidence] || e.confidence}</em></div>)}
    </section>}

  </>
}

function RouteNode({ title, text }: { title: string; text: string }) {
  return <div className="route-node"><b>{title}</b><span>{text}</span></div>
}

const localTitles: Record<string, string> = {
  'system.readiness': 'Система и установка Claude Code', 'network.config': 'Настройки прокси и сертификатов', 'system.proxy': 'Системный прокси Windows',
  'egress.ip_type': 'Внешний IP и сведения об операторе', 'anthropic.access': 'Подключение к официальному API Claude',
  'tls.integrity': 'TLS-сертификат API Claude', 'route.consistency': 'Внешние адреса на разных маршрутах',
  'dns.consistency': 'Системный DNS и публичные DNS-результаты', 'websocket.access': 'Возможность подключения WebSocket',
  'anthropic.authenticated': 'Аутентификация API', 'claude.auth_status': 'Состояние входа Claude', 'claude.doctor': 'Встроенная проверка Claude'
}

function CheckRow({ check, expert, local }: { check: Check; expert: boolean; local: boolean }) {
  const title = local ? (localTitles[check.id] || check.title) : check.title
  return <details className={'check ' + check.status} open={expert || check.status === 'fail'}>
    <summary><StatusBadge status={check.status} /><b>{title}</b>{check.duration_ms !== undefined && <small>{check.duration_ms} мс</small>}</summary>
    <pre>{JSON.stringify({ id: check.id, 'Исходный результат': check.summary, 'Источник': check.source, 'Данные': check.evidence }, null, 2)}</pre>
  </details>
}

function StatusBadge({ status }: { status: Status }) {
  return <i className={'badge ' + status}>{statusText(status)}</i>
}

function statusText(status: Status) {
  return status === 'pass' ? 'Проверено' : status === 'warn' ? 'Внимание' : status === 'fail' ? 'Ошибка подключения' : 'Нет данных'
}

function groupChecks(checks: Check[]) {
  const out: Record<string, Check[]> = {}
  for (const c of checks) (out[c.category] ||= []).push(c)
  return out
}

function categoryName(name: string) {
  return ({ system: 'Региональные настройки компьютера / браузера', proxy: 'Внешний IP и тип прокси', dns: 'Разрешение доменных имён', tls: 'Защищённое соединение', websocket: 'Постоянное соединение', network: 'Официальные сервисы Claude' } as Record<string, string>)[name] || name
}

createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>)
