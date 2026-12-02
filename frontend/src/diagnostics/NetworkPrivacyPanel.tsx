import {useEffect,useState} from 'react'
import type {Report} from '../types'
import {api,type ClaudeStabilityResult,type ProxyProbeResult} from '../api'

const names:Record<string,string>={direct:'Прямое соединение',environment:'Прокси из окружения','windows-system':'Системный прокси Windows'}
const statuses:Record<string,string>={pass:'Проверено',warn:'Есть замечания',fail:'Ошибка',unknown:'Не определено'}

function clock(time:Date,zone?:string){
 try {return new Intl.DateTimeFormat('ru-RU',{hour:'2-digit',minute:'2-digit',second:'2-digit',...(zone?{timeZone:zone}:{})}).format(time)}
 catch {return 'Не удалось определить'}
}

export function NetworkPrivacyPanel({report,saved}:{report:Report|null;saved:boolean}){
 const [now,setNow]=useState(()=>new Date())
 const [proxy,setProxy]=useState(''),[testing,setTesting]=useState(false),[proxyError,setProxyError]=useState(''),[proxyResults,setProxyResults]=useState<ProxyProbeResult[]>([])
 const [stabilityTesting,setStabilityTesting]=useState(false),[stabilityError,setStabilityError]=useState(''),[stabilityResults,setStabilityResults]=useState<ClaudeStabilityResult[]>([])
 async function testClaudeStability(){
  if(stabilityTesting||!proxy.trim())return
  setStabilityTesting(true);setStabilityError('');setStabilityResults([])
  try {setStabilityResults(await api.testClaudeStability(proxy.trim()))} catch(e) {setStabilityError(e instanceof Error?e.message:String(e))} finally {setStabilityTesting(false)}
 }
 async function testProxy(){
  if(testing||!proxy.trim())return
  setTesting(true);setProxyError('');setProxyResults([])
  try {setProxyResults(await api.testProxy(proxy.trim()))} catch(e) {setProxyError(e instanceof Error?e.message:String(e))} finally {setTesting(false)}
 }
 useEffect(()=>{const timer=window.setInterval(()=>setNow(new Date()),1000);return()=>window.clearInterval(timer)},[])
 const localZone=Intl.DateTimeFormat().resolvedOptions().timeZone
 const desktop=report?.checks.find(c=>c.id==='desktop.presence')
 const relevant=report?.checks.filter(c=>['dns.consistency','system.proxy','network.config','tls.integrity','websocket.access'].includes(c.id))??[]
 return <section className="panel" aria-label="Сетевая конфиденциальность">
  <div className="panel-title"><h2>Сетевая конфиденциальность</h2></div>
  <p className="panel-hint">Только наблюдения диагностической программы. Настройки Windows и Claude Desktop не меняются. Маршрут запросов Claude и передаваемые им сведения не подтверждены.</p>
  <div className="device-grid">
   <div className="device-signal"><b>Местные часы Windows</b><strong className="network-clock">{clock(now)}</strong><small>{localZone||'Часовой пояс неизвестен'}</small></div>
   <div className="device-signal"><b>Claude Desktop</b><span>{desktop?.summary||'Наличие приложения ещё не проверено'}</span><small>Проверяются имена процессов и стандартные пути, а не трафик.</small></div>
  </div>
  <h3>Проверка отдельного прокси — Codex и Claude</h3>
  <p className="panel-hint">Проверьте существующий разрешённый HTTP(S) или SOCKS5-прокси. Запросы к четырём сервисам выполняются без API-ключа, без входа в аккаунт и без прямого резервного маршрута. Это не проверка трафика Codex или Claude Desktop.</p>
  <div className="proxy-probe-form"><label>Адрес прокси<input value={proxy} disabled={testing||stabilityTesting} onChange={e=>{setProxy(e.target.value);setProxyResults([]);setProxyError('');setStabilityResults([]);setStabilityError('')}} placeholder="http://127.0.0.1:8080" autoComplete="off" spellCheck={false}/></label><button type="button" className="primary" disabled={testing||stabilityTesting||!proxy.trim()} onClick={()=>void testProxy()}>{testing?'Проверяем…':'Проверить прокси'}</button>
   <button type="button" disabled={testing||stabilityTesting||!proxy.trim()} onClick={()=>void testClaudeStability()}>{stabilityTesting?'Проверяем стабильность…':'Проверить стабильность Claude'}</button></div>
  {proxyError&&<p role="alert" className="error">{proxyError}</p>}
  {proxyResults.length>0&&<div className="device-grid" aria-live="polite">{proxyResults.map(row=><div className="device-signal" key={row.host}><b>{row.host}</b><span>{row.outcome==='http_response'?'Ответ HTTP '+row.http_status:row.outcome==='timeout'?'Истекло время ожидания':'Не удалось подключиться'}</span><small>{row.tls_ok?'TLS проверен':'TLS не подтверждён'} · {row.duration_ms} мс</small></div>)}</div>}
  {proxyResults.length>0&&<p className="panel-hint">Ответ HTTP не подтверждает вход в аккаунт или доступ к моделям. Ошибка может возникнуть на самом прокси, при DNS или TLS.</p>}
  {stabilityError&&<p role="alert" className="error">{stabilityError}</p>}
  {stabilityResults.length>0&&<div className="device-grid" aria-live="polite">{stabilityResults.map(row=><div className="device-signal" key={row.host}><b>{row.host}</b><span>Проверено TLS: {row.verified}/{row.total}; ошибок: {row.failures}</span><small>{row.verified?`Медиана ${row.median_ms} мс · диапазон ${row.min_ms}–${row.max_ms} мс`:'Нет подтверждённых TLS-соединений'}</small><div className="stability-attempts">{row.attempts.map(attempt=><span key={attempt.round}>#{attempt.round}: {attempt.http_status?`HTTP ${attempt.http_status}`:attempt.outcome} · {attempt.tls_ok?'TLS OK':'TLS —'} · {attempt.duration_ms} мс</span>)}</div></div>)}</div>}
  {stabilityResults.length>0&&<p className="panel-hint">Выполнено до 5 новых HTTPS-соединений к каждому адресу через указанный прокси. API-запрос не содержит ключа; HTTP 401 для API без авторизации ожидаем и подтверждает только ответ после TLS. Это не измерение трафика Claude Desktop и не проверка входа в аккаунт.</p>}
  <h3>Наблюдения по маршрутам</h3>
  {saved&&<p>В обезличенном сохранённом отчёте IP и локальные параметры не сохраняются. Для подробностей выполните новую диагностику.</p>}
  {!saved&&!report&&<p>Нажмите «Начать проверку», чтобы получить сетевые наблюдения.</p>}
  {report&&!report.routes.length&&<p>Нет наблюдений по маршрутам.</p>}
  {report?.routes.map((route,i)=><div className="device-signal network-route" key={route.name+i}>
   <b>{names[route.name]||route.name}</b>
   <span>Внешний адрес: {route.public_ip||'Не определён'}</span>
   <span>Геолокация IP: {[route.country,route.country_code].filter(Boolean).join(' · ')||'Не определена'}</span>
   <span>Прокси для проверки IP: {route.egress_proxy||'Не определён'}</span>
   <span>Часовой пояс по данным геосервиса: {route.geo_timezone||'Не определён'}</span>
   {route.geo_timezone&&<span className="network-clock">{clock(now,route.geo_timezone)}</span>}
   <small>{route.geo_source?'Источник геолокации: '+route.geo_source:'Источник геолокации не указан'}. Это оценка для IP, не физическое местоположение. Часы рассчитаны по данным последнего сканирования.</small>
  </div>)}
  <h3>Связанные проверки</h3>
  {relevant.map(c=><div className="network-check" key={c.id}><b>{c.title}</b><span>{statuses[c.status]||'Не определено'}</span><small>{c.summary}</small></div>)}
  <p className="panel-hint">Прокси может изменять внешний адрес конкретного запроса, но не часовой пояс Windows. Отдельное отображение времени не изменяет системные часы и не устанавливает часовой пояс другого приложения.</p>
 </section>
}
