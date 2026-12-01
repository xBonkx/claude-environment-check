import { useEffect, useRef, useState } from 'react'
import { fetchServiceStatus, type parseServiceStatus } from './serviceStatus'

type Snapshot = ReturnType<typeof parseServiceStatus>
export function OfficialServiceStatus() {
  const [result, setResult] = useState<Snapshot>()
  const [checkedAt, setCheckedAt] = useState<Date>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => { active.current?.abort(); active.current = null }, [])

  async function refresh() {
    if (active.current) return
    const request = new AbortController()
    active.current = request
    const timeout = window.setTimeout(() => request.abort(), 8000)
    setBusy(true)
    setResult(undefined)
    setError('')
    try {
      const snapshot = await fetchServiceStatus(request.signal)
      if (active.current === request) setResult(snapshot)
    } catch (err) {
      if (active.current === request) {
        const detail = request.signal.aborted ? 'Истекло время ожидания запроса.' : err instanceof Error && err.message.startsWith('Официальная страница состояния') ? err.message : 'Не удалось получить данные с официальной страницы состояния.'
        setError(detail + ' Повторите попытку или откройте официальную страницу для проверки.')
      }
    } finally {
      window.clearTimeout(timeout)
      if (active.current === request) {
        active.current = null
        setCheckedAt(new Date())
        setBusy(false)
      }
    }
  }
  return <section className="panel official-status" aria-label="Состояние официальных сервисов Claude">
    <div className="diag-head"><h2>Состояние официальных сервисов Claude</h2>
      <button disabled={busy} onClick={refresh}>{busy ? 'Запрос…' : 'Проверить состояние сервисов'}</button></div>
    <div aria-live="polite">
      {error && <p>{error}</p>}
      {result && <><ul>{result.rows.map(row => <li key={row.name}>{row.name}　{row.label}</li>)}</ul>
        <small>Время обновления официальной страницы　{result.updatedAt ? new Date(result.updatedAt).toLocaleString('ru-RU') : 'Не указано'}</small></>}
      {!busy && checkedAt && <small>Время проверки на этом компьютере　{checkedAt.toLocaleString('ru-RU')}</small>}
    </div>
    <a href="https://status.claude.com/" target="_blank" rel="noreferrer">Посмотреть официальные сообщения об инцидентах</a>
  </section>
}
