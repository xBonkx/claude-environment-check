import { useRef, useState, type ChangeEvent } from 'react'
import { checkName, obj, parseError, project, openReport, reportHTML, responseExplanation, statusNames, type Bag, type ErrorObservation, type SafeReport } from './report'
import { references, verifiedOn } from './references'
import { DesktopLogPanel } from './DesktopLogPanel'
import './workspace.css'

type Format='json'|'html'
type Saver=(format:Format,content:string)=>Promise<string>
const routeText:Record<string,string>={'browser-probe':'Браузер через Probe',direct:'Прямое соединение',environment:'Прокси из переменных окружения','windows-system':'Системный прокси Windows',system:'Системный DNS'}
const observationText:Record<string,string>={ok:'Завершено',failed:'Ошибка',not_observed:'Не обнаружено',proxy_side:'Разрешено через прокси',reused:'Использовано существующее соединение',pending:'Не завершено',answered:'Есть записи',no_records:'Нет записей',timeout:'Тайм-аут',error:'Ошибка',not_run:'Не запускалось',overlap:'Есть совпадающие записи',different:'Записи различаются',unavailable:'Невозможно сравнить',authentication_required:'Требуется аутентификация',forbidden:'Доступ запрещён',not_found:'Ресурс не найден',rate_or_quota_limit:'Ограничение частоты запросов или квоты',legal_restriction:'Недоступно по юридическим причинам',overloaded:'Сервис перегружен',redirect:'Перенаправление',server_error:'Ошибка сервера',client_error:'Ошибка запроса',billing_required:'Проблема с оплатой или выставлением счёта',payload_too_large:'Слишком большой запрос',upstream_timeout:'Тайм-аут обработки на сервере'}
const stageText:Record<string,string>={dns:'Разрешение DNS',tcp:'TCP-соединение',proxy_tls:'TLS-рукопожатие с прокси',tls:'TLS-рукопожатие',first_byte:'Первый байт',http:'HTTP',proxy:'Прокси'}
const str=(v:unknown)=>typeof v==='string'||typeof v==='number'?String(v):''
const label=(v:unknown)=>observationText[str(v)]??str(v)
const routeLabel=(v:unknown)=>routeText[str(v)]??str(v)
const entries=(v:unknown)=>Object.entries(obj(v))
const ms=(v:unknown)=>typeof v==='number'?v+' мс':'—'
function localizedError(v:unknown){const s=str(v);const map:Record<string,string>={'请求已取消':'Запрос отменён','证书已过期或尚未生效':'Срок действия сертификата истёк или он ещё не вступил в силу','证书校验失败':'Проверка сертификата не пройдена','DNS 解析失败':'Не удалось выполнить DNS-разрешение','请求超时':'Истекло время ожидания запроса','查询开始前扫描已结束':'Сканирование завершилось до начала запроса','响应不是 DNS 报文':'Ответ не является DNS-сообщением','DNS 响应过大':'Ответ DNS слишком велик','DNS 响应不完整或与查询不匹配':'Ответ DNS неполный или не соответствует запросу'};return s.startsWith('代理解析失败: ')?'Не удалось разрешить адрес через прокси: '+s.slice('代理解析失败: '.length):s.startsWith('DoH 返回 HTTP ')?'DoH вернул HTTP '+s.slice('DoH 返回 HTTP '.length):s.startsWith('DNS 返回 ')?'DNS вернул '+s.slice('DNS 返回 '.length):(map[s]||s)}
function download(format:Format, content:string) {
 const url=URL.createObjectURL(new Blob([content],{type:format==='json'?'application/json;charset=utf-8':'text/html;charset=utf-8'}))
 const a=document.createElement('a'); a.href=url; a.download='Claude-проверка-отчёт.'+format
 document.body.append(a);a.click();a.remove()
 window.setTimeout(()=>URL.revokeObjectURL(url),2000)
}
function DNSMatrix({rows}:{rows:unknown[]}) {
 return <div className="diag-scroll"><table><thead><tr>{['Маршрут','DNS-резолвер','Тип','Результат','Время','Сравнение с системным DNS','Полученные записи'].map(t=><th key={t}>{t}</th>)}</tr></thead><tbody>{rows.map((raw,i)=>{
  const r=obj(raw);return <tr key={i}><td>{routeLabel(r.route)}</td><td>{str(r.resolver)}</td><td>{str(r.record_type)}</td><td>{label(r.status)}{r.error?<small>{localizedError(r.error)}</small>:null}</td><td>{ms(r.duration_ms)}</td><td>{label(r.comparison)}</td><td>{Array.isArray(r.answers)?r.answers.map(str).join(', '):typeof r.answer_count==='number'?r.answer_count+' записей':'—'}</td></tr>
 })}</tbody></table></div>
}
function Attempts({values}:{values:Bag}) {
 return <div>{Object.entries(values).map(([k,raw])=>{
  const a=obj(raw)
  const explanation=responseExplanation(a.status,a.error_type,a.error_code,a.response_detail)
  return <div className="diag-attempt" key={k}><b>{str(a.target)||k}</b><div>{a.not_attempted?'Не запускалось':a.status?'HTTP '+str(a.status):a.ok?'Рукопожатие установлено':'HTTP-статус не получен'}{a.interpretation?' · '+label(a.interpretation):''}{a.failure_stage?' · Этап сбоя '+(stageText[str(a.failure_stage)]??str(a.failure_stage)):''}{a.duration_ms!==undefined?' · '+ms(a.duration_ms):''}</div>
   {a.proxy_connect_status!==undefined&&<small>Прокси CONNECT　HTTP {str(a.proxy_connect_status)}</small>}{a.proxy?<small>Прокси для целевого адреса　{str(a.proxy)}</small>:null}{a.error?<small>Причина　{localizedError(a.error)}</small>:null}
   {entries(a.stages).length>0&&<ul className="diag-stages">{entries(a.stages).map(([name,v])=>{const s=obj(v);return <li key={name}>{stageText[name]??name}　{label(s.state)}{s.ms!==undefined?' · '+ms(s.ms):''}{s.reason?' · '+str(s.reason):''}</li>})}</ul>}
   {a.certificate_verified!==undefined&&<small>Проверка сертификата　{a.certificate_verified?'Пройдена':'Не подтверждена'}{a.certificate_expires?' · Истекает '+str(a.certificate_expires):''}</small>}
   {(a.error_type||a.error_code)?<small>Ошибка ответа　{[str(a.error_type),str(a.error_code)].filter(Boolean).join(' / ')}</small>:null}
   {explanation&&<small>{explanation}</small>}
   {typeof a.should_retry==='boolean'&&<small>x-should-retry　{a.should_retry?'Сервис рекомендует повторить запрос':'Сервис рекомендует не повторять запрос'}</small>}
   {(a.retry_after!==undefined||a.retry_after_seconds!==undefined||a.retry_after_date!==undefined)&&<small>Retry-After　{str(a.retry_after)||str(a.retry_after_seconds)||str(a.retry_after_date)}</small>}
  </div>
 })}</div>
}
const certStateText:Record<string,string>={unset:'Не настроено',valid:'Действителен',expired:'Срок действия сертификата истёк',not_yet_valid:'Сертификат ещё не вступил в силу',mixed_validity:'Сроки действия сертификатов различаются',invalid_pem:'Не удалось разобрать PEM-сертификат',partial_pem:'Часть PEM-данных не удалось разобрать',missing:'Файл не существует',unreadable:'Нет доступа к файлу',unsafe_path:'Путь нельзя использовать для локальной проверки',size_limit:'Превышен лимит чтения',key_path:'Совпадает с путём к закрытому ключу; пропущено',present:'Файл существует',empty:'Файл пуст',not_configured:'Не настроено',incomplete:'Настроен только сертификат или только закрытый ключ',both_configured:'Пути к сертификату и закрытому ключу настроены'}
function CertificateEvidence({data}:{data:Bag}) {
 const describe=(value:unknown)=>certStateText[str(value)]??'Результат не получен'
 return <div className="diag-attempt">
  {([['ca','Дополнительные сертификаты CA'],['client_cert','Клиентский сертификат']] as const).map(([key,name])=><p key={key}>{name}　{describe(data[key+'_state'])}
   {typeof data[key+'_count']==='number'&&<small>Разобрано {str(data[key+'_count'])}  шт. · просрочено {str(data[key+'_expired'])||'0'}  шт. · ещё не действует {str(data[key+'_future'])||'0'} шт.</small>}</p>)}
  <p>Файл закрытого ключа　{describe(data.key_state)}</p><p>Настройка взаимной TLS-аутентификации　{describe(data.pair_state)}</p>
 </div>
}
function Evidence({data}:{data:Bag}) {
 const children=entries(data).filter(([k])=>/^(anthropic\.access|websocket\.access|tls\.integrity)\./.test(k))
 return <>
 {Array.isArray(data.rows)&&<DNSMatrix rows={data.rows}/>}
 {entries(data.attempts).length>0&&<Attempts values={obj(data.attempts)}/>}
 {data.status!==undefined && typeof data.status==='number'&&<Attempts values={{'Запрос':data}}/>}
 {data.scan_api_origin!==undefined&&<p>Фактический адрес проверки　{str(data.scan_api_origin)}</p>}
 {data.configured_api_origin!==undefined&&<p>Адрес, настроенный для текущего процесса　{str(data.configured_api_origin)||'Не задано'}</p>}
 {typeof data.desktop_process_checked==='boolean'&&<p>Процесс Claude Desktop: {data.desktop_process_checked?(data.desktop_process_found?'Имя Claude.exe обнаружено':'Не найден среди проверенных процессов'):'Не проверено'}</p>}
 {typeof data.desktop_file_checked==='boolean'&&<p>Стандартные пути установки: {data.desktop_file_checked?(data.desktop_file_found?'Найден исполняемый файл':'Не найден в проверенных путях'):'Не проверено'}</p>}
 {typeof data.logged_in==='boolean'&&<p>Claude Code　{data.logged_in?'Выполнен вход':'Вход не выполнен'}</p>}
 {typeof data.pac_configured==='boolean'&&<p>Настройка PAC　{data.pac_configured?'Настроено':'Не настроено'}</p>}
 {typeof data.auto_detect==='boolean'&&<p>Автоматическое обнаружение прокси　{data.auto_detect?'Включено':'Выключено'}</p>}
 {children.map(([name,value])=>{const c=obj(value),route=name.substring(name.lastIndexOf('.')+1);return <div className="diag-route" key={name}><b>{routeLabel(route)} · {statusNames[str(c.status)]??'Не определено'}</b>{c.summary?<p>{str(c.summary)}</p>:null}<Evidence data={obj(c.evidence)}/></div>})}
 </>
}
function Catalog(){
 const [search,setSearch]=useState('')
 const items=references.filter(r=>Object.values(r).join(' ').toLowerCase().includes(search.trim().toLowerCase()))
 return <details className="diag-library"><summary>Проверки и источники</summary><label>Поиск по источникам и проверкам<input type="search" aria-label="Поиск по источникам и проверкам" value={search} onChange={e=>setSearch(e.target.value)} placeholder="Например: DNS, прокси, лимиты"/></label><small>Дата проверки　{verifiedOn}</small>{items.length===0&&<p>Источники не найдены.</p>}
 <ul>{items.map(r=><li key={r.name}><a href={r.url} target="_blank" rel="noreferrer">{r.name}</a><b>{r.area}</b><p>{r.used}</p><small>{r.modes} · Поисковые запросы　{r.terms}</small></li>)}</ul></details>
}
function Imported({value}:{value:ErrorObservation}) {
 const explanation=responseExplanation(value.status_code,value.error_type,value.error_code,value.response_detail,value.stream_error)
 return <div className="diag-imported"><b>Импортировано пользователем</b><p>{[value.status_code?'HTTP '+value.status_code:'',value.error_type,value.error_code,value.retry_after_seconds!==undefined?'Retry-After '+value.retry_after_seconds+' с':'',value.retry_after_date?'Retry-After '+value.retry_after_date:''].filter(Boolean).join(' · ')}</p>
 {value.stream_error&&<p>В потоковом ответе получено событие ошибки SSE.</p>}
 {value.stop_reason==='refusal'&&<p>Модель отклонила этот запрос (stop_reason = refusal). <a href="https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback" target="_blank" rel="noreferrer">Описание причин остановки в официальной документации</a></p>}
 {explanation&&<p>{explanation}</p>}
 {typeof value.should_retry==='boolean'&&<p>x-should-retry　{value.should_retry?'Сервис рекомендует повторить запрос':'Сервис рекомендует не повторять запрос'}</p>}
 {(value.error_type||value.status_code||value.stream_error)&&<a href="https://platform.claude.com/docs/en/api/errors" target="_blank" rel="noreferrer">Описание ошибок Claude API</a>}
 {value.account_notice&&<p>{value.account_notice==='account_disabled'?'В импортированном сообщении упоминается блокировка учётной записи. Войдите в затронутую учётную запись, чтобы подать апелляцию.':'В импортированном сообщении упоминается приостановка организации. Войдите в систему и выберите Request a review для соответствующей организации.'} <a href="https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals" target="_blank" rel="noreferrer">Официальная инструкция по обжалованию</a></p>}</div>
}
export function DiagnosticWorkspace({report,save,openFile,loaded,setLoaded}:{report:unknown;save?:Saver;openFile?:()=>Promise<string>;loaded:SafeReport|null;setLoaded:(r:SafeReport|null)=>void}){
 const [opening,setOpening]=useState(false)
 const [filter,setFilter]=useState<'all'|'attention'|'unknown'>('all')

 const [imported,setImported]=useState<ErrorObservation|null>(null)
 const [fileError,setFileError]=useState<ErrorObservation|null>(null)
 const [notice,setNotice]=useState(''),[error,setError]=useState('')
 const text=useRef<HTMLTextAreaElement>(null),picker=useRef<HTMLInputElement>(null)
 const raw=obj(loaded??report), checks=Array.isArray(raw.checks)?raw.checks.map(obj):[]
 const hasReport=Boolean(loaded||report)
 const parsed=loaded?(fileError??loaded.imported_error):imported
 function clearMessages(){setNotice('');setError('')}
 function parse(){
  clearMessages()
  if(!text.current)return
  const raw=text.current.value;text.current.value=''
  try{const value=parseError(raw);if(loaded)setFileError(value);else setImported(value);setNotice('Ошибка разобрана, исходный текст очищен.')}catch(e){setError((e as Error).message)}
 }
 function showReport(content:string){
  const next=openReport(content)
  setLoaded(next);setFileError(null);setNotice('Локальный отчёт открыт.')
 }
 function loadFailed(err:unknown){setError(err instanceof Error?err.message:String(err))}
 async function chooseReport(){
  if(!openFile){picker.current?.click();return}
  clearMessages();setOpening(true)
  try{
   const content=await openFile()
   if(content===''){setNotice('Открытие отменено.');return}
   showReport(content)
  }catch(err){loadFailed(err)}finally{setOpening(false)}
 }
 async function load(e:ChangeEvent<HTMLInputElement>){
  const f=e.target.files?.[0];e.target.value='';if(!f)return
  clearMessages()
  try{if(f.size>2*1024*1024)throw Error('Размер отчёта превышает 2 МиБ.');showReport(await f.text())}catch(err){loadFailed(err)}
 }
 async function exportFile(format:Format){
  clearMessages()
  try{const projection=project(raw,parsed);const content=format==='json'?JSON.stringify(projection,null,2):reportHTML(projection)
   if(save){const file=await save(format,content);setNotice(file?'Сохранён '+format.toUpperCase()+' отчёт.':'Сохранение отменено.')}
   else{download(format,content);setNotice('Создан '+format.toUpperCase()+' отчёт для передачи.')}
  }catch(e){setError(String(e instanceof Error?e.message:e))}
 }
 const sorted=[...checks].sort((a,b)=>['fail','warn','unknown','pass'].indexOf(str(a.status))-['fail','warn','unknown','pass'].indexOf(str(b.status)))
 return <section className="diag-workspace panel" aria-label="Рабочая область диагностики">
  <div className="diag-head"><h2>{loaded?'Открытый локальный отчёт':hasReport?'Подробности проверки':'Отчёты и записи'}</h2><button type="button" disabled={opening} onClick={()=>void chooseReport()}>Открыть отчёт</button>{loaded&&<button onClick={()=>{setLoaded(null);setFileError(null);clearMessages()}}>Вернуться к текущей проверке</button>}
   {!openFile&&<input hidden ref={picker} type="file" aria-label="Выберите локальный отчёт" accept=".json,.html,application/json,text/html" onChange={load}/>}</div>
  {hasReport&&<>
  <div className="diag-actions" aria-label="Фильтр результатов"><button type="button" aria-pressed={filter==='all'} onClick={()=>setFilter('all')}>Все проверки</button><button type="button" aria-pressed={filter==='attention'} onClick={()=>setFilter('attention')}>Ошибки и замечания</button><button type="button" aria-pressed={filter==='unknown'} onClick={()=>setFilter('unknown')}>Нет данных</button></div>
  {sorted.filter(c=>filter==='all'||(filter==='attention'?(c.status==='fail'||c.status==='warn'):c.status==='unknown')).length===0&&<p>Нет проверок с выбранным статусом.</p>}
  {sorted.filter(c=>filter==='all'||(filter==='attention'?(c.status==='fail'||c.status==='warn'):c.status==='unknown')).map((c,i)=>{const status=str(c.status), title=checkName(str(c.id)), skipped=c.observed===false&&c.status==='unknown';return <details className={'diag-item '+status} key={str(c.id)+i}><summary><span>{title==='Другие проверки'?(str(c.title)||title):title}</span><b>{skipped?'Нет данных / не запускалось':statusNames[status]??'Не определено'}</b></summary>
   {c.summary?<p>{str(c.summary)}</p>:null}{c.duration_ms!==undefined&&<small>Время　{ms(c.duration_ms)}</small>}{c.id==='network.certificates'?<CertificateEvidence data={obj(c.evidence)}/>:<Evidence data={obj(c.evidence)}/>}
  </details>})}</>}
  <details className="diag-paste"><summary>Импортировать сообщение об ошибке</summary><label>Вставьте сообщение об ошибке Claude<textarea ref={text} maxLength={65536} autoComplete="off" spellCheck={false} placeholder="HTTP-статус, JSON-ошибка или событие SSE без личных данных"/></label><button onClick={parse}>Разобрать ошибку</button></details>
  {parsed&&<Imported value={parsed}/>}
  <DesktopLogPanel/>
  {hasReport&&<div className="diag-actions"><button onClick={()=>void exportFile('json')}>Экспорт JSON</button><button onClick={()=>void exportFile('html')}>Экспорт HTML</button></div>}
  <Catalog/>{notice&&<p role="status">{notice}</p>}{error&&<p className="error" role="alert">{error}</p>}
 </section>
}
