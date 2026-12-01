import { countCheckStates, obj } from './report'
import './status-panel.css'

type Mode = 'desktop' | 'local' | 'browser'
type Props = {
  report: unknown
  running: boolean
  error?: string
  progress?: string
  onScan: () => void
  viewingSaved?: boolean
  language?: 'ru'
  mode: Mode
}
const labels = {
  ru: {
    title: 'Состояние проверки', idle: 'Готово к проверке', running: 'Выполняется проверка', complete: 'Проверка завершена', failed: 'Ошибка проверки', saved: 'Открыт сохранённый отчёт',
    start: 'Начать проверку', startLocal: 'Проверить этот компьютер', again: 'Проверить ещё раз', retry: 'Повторить',
    desktop: 'Приложение', local: 'Локальная веб-страница', browser: 'Браузер',
    checks: 'проверок', time: 'Время', seconds: 'с', reportTime: 'Время отчёта', noTime: 'Не указано',
    pass: 'Выполнено', warn: 'Внимание', fail: 'Ошибка', unknown: 'Нет данных',
  },

} as const

export function ScanStatusPanel({report, running, error, progress, onScan, viewingSaved = false, language = 'ru', mode}: Props) {
  const t = labels[language]
  const data = obj(report)
  const checks = Array.isArray(data.checks) ? data.checks : undefined
  const phase = running ? 'running' : viewingSaved && checks ? 'saved' : error ? 'failed' : checks ? 'complete' : 'idle'
  const showResults = phase === 'complete' || phase === 'saved'
  const counts = countCheckStates(showResults && checks ? checks : [])
  const duration = typeof data.duration_ms === 'number' && Number.isFinite(data.duration_ms) && data.duration_ms >= 0
    ? (data.duration_ms / 1000).toLocaleString(language, {maximumFractionDigits: 1}) : undefined
  const savedAt = phase === 'saved' && typeof data.generated_at === 'string' ? Date.parse(data.generated_at) : NaN
  const action = phase === 'running' ? t.running : phase === 'failed' ? t.retry : phase === 'complete' ? t.again : mode === 'local' ? t.startLocal : t.start

  return <section className="scan-status-panel" data-phase={phase} aria-label={t.title}>
    <div className="scan-status-heading">
      <div className="scan-status-copy">
        <div className="scan-status-label">{t.title}<span>{t[mode]}</span></div>
        <div role="status" aria-live="polite" aria-atomic="true">
          <h1>{t[phase]}</h1>
          {phase === 'running' && progress && <p>{progress}</p>}
          {phase === 'failed' && <p className="scan-status-error">{error}</p>}
          {showResults && checks && <p>{checks.length} {t.checks}{duration !== undefined && <> · {t.time} {duration} {t.seconds}</>}</p>}
          {phase === 'saved' && <p>{t.reportTime}　{Number.isFinite(savedAt) ? new Date(savedAt).toLocaleString(language) : t.noTime}</p>}
        </div>
      </div>
      <button type="button" className="scan-status-action" disabled={running} onClick={onScan}>{action}</button>
    </div>
    <p className="scan-scope-note">{mode==='browser'?'Проверки выполняет браузер.': 'Сетевые запросы выполняет диагностическая программа, не Claude Desktop.'} Результаты не подтверждают маршрут, данные, переданные клиентом, или статус учётной записи.</p>
    {!showResults&&!running&&<p className="scan-scope-note">Сетевые проверки могут отправлять запросы напрямую и через настроенные прокси к Anthropic и сторонним диагностическим сервисам. Эти сервисы видят адрес соответствующего запроса.</p>}
    {showResults && <dl className="scan-status-counts">
      {(['pass','warn','fail','unknown'] as const).map(key =>
        <div key={key} data-result={key}><dt>{t[key]}</dt><dd>{counts[key]}</dd></div>
      )}
    </dl>}
  </section>
}
