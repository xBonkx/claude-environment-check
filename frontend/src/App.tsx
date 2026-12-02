import {useMemo,useState,type Dispatch,type SetStateAction} from 'react'
import {Activity,ChevronDown,ChevronRight,Globe2,Moon,Network,Settings,ShieldAlert,Sun,Terminal} from 'lucide-react'
import {api} from './api'
import { OfficialServiceStatus } from './diagnostics/OfficialServiceStatus'
import { ScanStatusPanel } from './diagnostics/ScanStatusPanel'
import type {SafeReport} from './diagnostics/report'
import {DiagnosticWorkspace} from './diagnostics/Workspace'
import {NetworkPrivacyPanel} from './diagnostics/NetworkPrivacyPanel'
import {HistoryPanel} from './diagnostics/HistoryPanel'
import {UpdatePanel} from './diagnostics/UpdatePanel'
import {dict,type Language} from './i18n'
import type{Check,Evidence,Report,Route,ScanOptions,Status}from'./types'

const initial:ScanOptions={profile:'all',probe_url:'',timeout_seconds:8,public_fallback:true,authenticated:false,api_key:'',model_request:false,run_doctor:false,language:'ru'}
type Copy = ReturnType<typeof dict>

const services = [
  'api.anthropic.com',
  'api64.ipify.org',
  'checkip.amazonaws.com',
  'icanhazip.com',
  'ifconfig.me',
  'ipwho.is',
  'cloudflare-dns.com',
  'dns.google',
  'dns.quad9.net',
  'ws.postman-echo.com',
  'echo.websocket.events',
]

function loadPreference(key: string, fallback: string) {
 try { return localStorage.getItem(key) || fallback } catch { return fallback }
}
function savePreference(key: string, value: string) {
 try { localStorage.setItem(key,value) } catch { /* Если хранилище недоступно, выбор действует только в текущем окне. */ }
}

export default function App(){
 const lang:Language='ru'
 const [theme,setTheme]=useState(()=>loadPreference('cec-theme','dark')==='light'?'light':'dark')
 const [expert,setExpert]=useState(false)
 const [settings,setSettings]=useState(false)
 const [view,setView]=useState<'diagnostics'|'privacy'|'history'>('diagnostics')
 const [running,setRunning]=useState(false)
 const [loaded,setLoaded]=useState<SafeReport|null>(null)
 const [report,setReport]=useState<Report|null>(null)
 const [error,setError]=useState('')
 const [opts,setOpts]=useState<ScanOptions>({...initial,language:lang})
 const t=dict(lang)

 const setColor=(v:string)=>{setTheme(v);savePreference('cec-theme',v)}
 const run=async()=>{
  if(running)return
  setLoaded(null)
  setReport(null)
  setRunning(true)
  setError('')
  let timeoutId: number | undefined
  try{
   const limit=((Number(opts.timeout_seconds)||8)*4+20)*1000
   const timeoutMessage='Проверка выполняется дольше '+Math.round(limit/1000)+' с. Выберите в настройках проверку только прямого соединения и повторите попытку.'
   const watchdog=new Promise<never>((_,reject)=>{timeoutId=window.setTimeout(()=>reject(new Error(timeoutMessage)),limit)})
   const raw=await Promise.race([api.scan({...opts,api_key:opts.authenticated?opts.api_key:''}),watchdog])
   setReport(normalizeReport(raw))
  }catch(e){
   const msg=e instanceof Error?e.message:String(e)
   setError(friendlyError(msg,lang));void api.logError(msg)
  }finally{
   window.clearTimeout(timeoutId)
   setRunning(false);setOpts(o=>({...o,api_key:''}))
  }
 }
 return <div className={'app '+theme} lang="ru">
  <header className="app-header">
   <div className="brand"><div className="logo"><Activity size={20}/></div><strong>{t.app}</strong></div>
   <div className="header-actions">
    <button className="icon compact" aria-label={t.theme} title={t.theme} onClick={()=>setColor(theme==='dark'?'light':'dark')}>{theme==='dark'?<Sun size={17}/>:<Moon size={17}/>}</button>
    <button className="icon compact" aria-label={t.settings} title={t.settings} onClick={()=>setSettings(!settings)}><Settings size={17}/></button>
   </div>
  </header>
  <UpdatePanel/>
  <main>
   <ScanStatusPanel mode="desktop" report={loaded??report} viewingSaved={!!loaded} running={running} error={error} onScan={run} language={lang}/>
   <nav className="network-nav segmented" aria-label="Разделы программы"><button type="button" className={view==='diagnostics'?'active':''} aria-pressed={view==='diagnostics'} onClick={()=>setView('diagnostics')}>Диагностика</button><button type="button" className={view==='privacy'?'active':''} aria-pressed={view==='privacy'} onClick={()=>setView('privacy')}>Сетевая конфиденциальность</button><button type="button" className={view==='history'?'active':''} aria-pressed={view==='history'} onClick={()=>setView('history')}>История</button></nav>
   <div hidden={view!=='diagnostics'}>
   <DiagnosticWorkspace key={report?.generated_at||"initial"} report={report} loaded={loaded} setLoaded={setLoaded} save={api.saveShare} openFile={api.openShare}/>
   <OfficialServiceStatus/>
   {!loaded&&report&&<details className="panel detail-panel"><summary>{t.deviceDetails}</summary><Dashboard report={report} expert={expert} setExpert={setExpert} t={t} lang={lang}/></details>}
   </div>
   {view==='privacy'&&<NetworkPrivacyPanel report={loaded?null:report} saved={!!loaded}/>}
   {view==='history'&&<HistoryPanel report={loaded||running?null:report}/>}
  </main>
  {settings&&<SettingsPanel opts={opts} setOpts={setOpts} close={()=>setSettings(false)} t={t}/>}
  <footer>v0.3.3{!loaded&&report&&' · '+t.rules+' '+report.rules_version}</footer>
 </div>
}

function normalizeReport(raw:Report):Report{
 const r:any=raw||{}
 return {
  schema_version:String(r.schema_version||'unknown'),
  tool_version:String(r.tool_version||'unknown'),
  rules_version:String(r.rules_version||'unknown'),
  generated_at:String(r.generated_at||new Date().toISOString()),
  duration_ms:toNumber(r.duration_ms,0),
  platform:(r.platform&&typeof r.platform==='object')?r.platform:{},
  routes:array<Route>(r.routes).map(x=>({...x,websocket:normalizeStatus((x as any).websocket)})),
  checks:array<Check>(r.checks).map(x=>({...x,status:normalizeStatus((x as any).status),category:String((x as any).category||'system'),id:String((x as any).id||'unknown')})),

  coverage:clampScore(r.coverage),
  evidence:array<Evidence>(r.evidence),
  recommendations:array<string>(r.recommendations).map(String),
  privacy_redactions:array<string>(r.privacy_redactions).map(String),
  metadata:(r.metadata&&typeof r.metadata==='object')?r.metadata:undefined,
 }
}
function array<T>(v:unknown):T[]{return Array.isArray(v)?v as T[]:[]}
function toNumber(v:unknown,fallback:number){const n=Number(v);return Number.isFinite(n)?n:fallback}
function clampScore(v:unknown){return Math.max(0,Math.min(100,Math.round(toNumber(v,0))))}
function normalizeStatus(v:unknown):Status{return v==='pass'||v==='warn'||v==='fail'||v==='unknown'?v:'unknown'}

function Dashboard({report,expert,setExpert,t,lang}:{report:Report;expert:boolean;setExpert:(v:boolean)=>void;t:Copy;lang:Language}){
 const checks=array<Check>(report.checks)
 const routes=array<Route>(report.routes)
 const evidence=array<Evidence>(report.evidence)
 const recommendations=array<string>(report.recommendations)
 const groups=useMemo(()=>{const grouped:Record<string,Check[]>={};for(const c of checks)(grouped[c.category||'system']||=[]).push(c);return Object.entries(grouped).sort(([a],[b])=>categoryRank(a)-categoryRank(b)||a.localeCompare(b))},[checks])
 return <>
  <section className="score-grid">
   <Score value={report.coverage} label={t.coverage} hint={t.coverageHint}/>
   <div className="summary-card"><div className="summary-head"><Globe2 size={19}/><span>{safeDate(report.generated_at)}</span></div><b>{overall(report,t)}</b><p>{format(t.scanStats,{duration:(toNumber(report.duration_ms,0)/1000).toFixed(1),routes:routes.length,checks:checks.length})}</p><div className="legend"><i className="dot pass"/>{t.pass}<i className="dot warn"/>{t.warn}<i className="dot fail"/>{t.fail}<i className="dot unknown"/>{t.unknown}</div></div>
  </section>
  <DeviceProfile report={report} t={t} lang={lang}/>
  <section className="panel"><div className="panel-title"><div><Network size={19}/><h2>Сетевые маршруты</h2></div></div><RouteFlow report={report} t={t}/></section>
  <section className="panel"><div className="panel-title"><div><Terminal size={19}/><h2>{t.checks}</h2></div><div className="segmented"><button className={!expert?'active':''} onClick={()=>setExpert(false)}>{t.basic}</button><button className={expert?'active':''} onClick={()=>setExpert(true)}>{t.expert}</button></div></div>
   <div className="check-groups">{groups.length?groups.map(([name,items])=><CheckGroup key={name} name={friendlyCategory(name,lang)} checks={items} expert={expert} t={t} lang={lang}/>):<div className="empty-inline">{t.unknown}</div>}</div>
  </section>
  {(evidence.length>0||recommendations.length>0)&&<section className="two-column">
   <div className="panel"><div className="panel-title"><div><ShieldAlert size={19}/><h2>{t.evidence}</h2></div></div><div className="evidence-list">{evidence.map((e,i)=><div className="evidence" key={i}><span className={'confidence '+String(e.confidence||'low')}>{friendlyConfidence(String(e.confidence||'low'),lang)}</span><p>{friendlyEvidence(String(e.message||''),lang)}</p></div>)}</div></div>
   <div className="panel"><div className="panel-title"><div><Activity size={19}/><h2>{t.recommendations}</h2></div></div><ul className="recommendations">{recommendations.map((x,i)=><li key={i}>{friendlyRecommendation(String(x),lang)}</li>)}</ul></div>
  </section>}

 </>
}

function DeviceProfile({report,t,lang}:{report:Report;t:Copy;lang:Language}){
 const p=report.platform||{}
 const system=array<Check>(report.checks).find(c=>c.id==='system.readiness')
 const proxyEnv=p.proxy_env&&typeof p.proxy_env==='object'?Object.keys(p.proxy_env as Record<string,unknown>):[]
 const dns=array<string>((p as any).dns_servers)
 const userLang=array<string>((p as any).user_languages)
 const format=(p as any).format_settings&&typeof (p as any).format_settings==='object'?(p as any).format_settings as Record<string,unknown>:{}
 const title='Параметры устройства и установка'
 const signals=[
  {label:'ОС и процессор',value:joinKnown([p.os,p.architecture||p.arch])},
  {label:'Часовой пояс и смещение',value:joinKnown([p.timezone,p.utc_offset])},
  {label:'Язык системы',value:joinKnown([p.locale,(p as any).system_locale,...userLang])},
  {label:'Форматы и кодовая страница',value:textFormatValue(format,(p as any).code_page,lang)},
  {label:'Настройки прокси',value:proxyEnv.length?proxyEnv.join(' / '):(p.system_proxy?'Системный прокси настроен':'Не настроен')},
  {label:'DNS-серверы',value:dns.length?dns.join(' / '):'Не удалось получить данные'},
  {label:'Claude Code',value:p.claude_version||p.claude_path||'Исполняемый файл не найден'}
 ]
 return <section className="panel device-panel"><div className="panel-title"><h2>{title}</h2><StatusBadge value={system?.status||'unknown'} t={t}/></div><div className="device-grid">{signals.map(s=><div className="device-signal" key={s.label}><b>{s.label}</b><span title={String(s.value)}>{String(s.value||'—')}</span></div>)}</div></section>
}

function Score({value,label,hint}:{value:number;label:string;hint:string}) {
 const v=clampScore(value)
 return <div className="score-card"><div className="ring" style={{'--value':v*3.6+'deg'} as React.CSSProperties}><div><b>{v}</b><span>%</span></div></div><div><span>{label}</span><small>{hint}</small></div></div>
}

function RouteFlow({report,t}:{report:Report;t:Copy}){
 const routes=array<Route>(report.routes)
 const checks=array<Check>(report.checks)
 return <>
  <div className="device-grid">{routes.map((route,index)=><div className="device-signal" key={route.name+'-'+index}>
   <b>{route.name==='browser-probe'?'Браузер через Probe':route.name==='direct'?'Прямое соединение':route.name==='environment'?'Прокси из переменных окружения':route.name==='windows-system'?'Системный прокси Windows':String(route.name||t.routeUnknown)}</b>
   <span>{'Прокси, выбранный для Anthropic: '}{route.proxy?maskShort(String(route.proxy)):'Прокси не обнаружен'}</span>
   <span>{'Прокси для проверки внешнего IP: '}{route.egress_proxy?maskShort(String(route.egress_proxy)):'Прямое соединение или не определено'}</span>
   <span>{'Адрес, полученный при проверке: '}{route.public_ip?String(route.public_ip)+(route.country_code?' · '+String(route.country_code):''):t.routeUnknown}</span>
   <small>{'Источник данных о внешнем адресе: '}{friendlySource(String(route.source||t.routeUnknown),'ru')}</small>
   <small>{'Страна и оператор: '}{joinKnown([route.country,route.asn,route.organization])||t.routeUnknown}{route.geo_source?' · '+route.geo_source:''}{route.geo_error?' · '+route.geo_error:''}</small>
  </div>)}</div>
  <p className="panel-hint">{'Доступность Anthropic — сводный результат по выбранным маршрутам: '}{statusText(checks.find(c=>c.id==='anthropic.access')?.status||'unknown',t)}{' Откройте проверки ниже, чтобы посмотреть подробности.'}</p>
 </>
}

function CheckGroup({name,checks,expert,t,lang}:{name:string;checks:Check[];expert:boolean;t:Copy;lang:Language}){
 const[open,setOpen]=useState(true)
 const items=array<Check>(checks)
 const worst=items.some(c=>c.status==='fail')?'fail':items.some(c=>c.status==='warn')?'warn':items.some(c=>c.status==='unknown')?'unknown':'pass'
 return <div className="check-group"><button className="group-head" onClick={()=>setOpen(!open)}>{open?<ChevronDown/>:<ChevronRight/>}<b>{name}</b><StatusBadge value={worst} t={t}/><span>{items.length}</span></button>{open&&<div>{items.map((c,i)=><CheckRow key={c.id||i} check={c} expert={expert} t={t} lang={lang}/>)}</div>}</div>
}
function CheckRow({check,expert,t,lang}:{check:Check;expert:boolean;t:Copy;lang:Language}){
 const[open,setOpen]=useState(false)
 const details=expert||open
 const h=humanCheck(check,lang)
 const status=normalizeStatus(check.status)
 return <div className="check-row"><button className="check-main" onClick={()=>setOpen(!open)}><StatusBadge value={status} t={t}/><div><b>{h.title}</b></div><span className="meta">{check.duration_ms?check.duration_ms+' мс':''}</span>{open?<ChevronDown/>:<ChevronRight/>}</button>{details&&<div className="check-detail">{h.tech&&<p className="tech-note">{h.tech}</p>}{check.source&&<p><b>{t.source}:</b> {friendlySource(String(check.source),lang)}</p>}{check.summary&&<p><b>{t.rawResult}:</b> {friendlyRawSummary(String(check.summary),lang)}</p>}{check.remediation&&<p>{friendlyRecommendation(String(check.remediation),lang)}</p>}{check.evidence!==undefined&&<details><summary>{t.rawEvidence}</summary><pre>{JSON.stringify(check.evidence,null,2)}</pre></details>}</div>}</div>
}
function StatusBadge({value,t}:{value:Status;t:Copy}){const v=normalizeStatus(value);return <span className={'status '+v}><i/>{statusText(v,t)}</span>}
function statusText(value:Status,t:Copy){return t[normalizeStatus(value)]}

function SettingsPanel({opts,setOpts,close,t}:{opts:ScanOptions;setOpts:Dispatch<SetStateAction<ScanOptions>>;close:()=>void;t:Copy}){
 const patch=(v:Partial<ScanOptions>)=>setOpts(o=>({...o,...v}))
 return <div className="drawer-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)close()}}><aside className="drawer"><div className="drawer-head"><h2>{t.settings}</h2><button aria-label={t.close} onClick={close}>×</button></div><label>{t.profile}<select value={opts.profile} onChange={e=>patch({profile:e.target.value})}><option value="all">{t.all}</option><option value="direct">{t.direct}</option><option value="system-proxy">{t.proxy}</option></select></label><label>{t.probe}<input value={opts.probe_url} placeholder="https://probe.example.com" onChange={e=>patch({probe_url:e.target.value})}/></label><label>{t.timeout}<input type="number" min="3" max="30" value={opts.timeout_seconds} onChange={e=>patch({timeout_seconds:Number(e.target.value)})}/></label><Toggle label={t.fallback} checked={opts.public_fallback} change={v=>patch({public_fallback:v})}/><Toggle label={t.auth} checked={opts.authenticated} change={v=>patch({authenticated:v,model_request:v?opts.model_request:false})}/>{opts.authenticated&&<><label>{t.key}<input type="password" autoComplete="off" value={opts.api_key} onChange={e=>patch({api_key:e.target.value})}/></label><Toggle label={t.modelRequest} checked={opts.model_request} change={v=>patch({model_request:v})}/></>}<Toggle label={t.doctor} checked={opts.run_doctor} change={v=>patch({run_doctor:v})}/><details className="service-details"><summary>{t.servicesMayContact}</summary><ul>{services.map(service=><li key={service}>{service}</li>)}</ul></details><button className="primary full" onClick={close}>{t.done}</button></aside></div>
}
function Toggle({label,checked,change}:{label:string;checked:boolean;change:(v:boolean)=>void}){return <label className="toggle"><span>{label}</span><input type="checkbox" checked={checked} onChange={e=>change(e.target.checked)}/></label>}

function overall(r:Report,t:Copy){return r.checks.some(c=>c.status==='fail')?t.attention:t.finished}
function safeDate(s:string){const d=new Date(s);return Number.isNaN(d.getTime())?s:d.toLocaleString('ru-RU')}
function format(tpl:string,v:Record<string,string|number>){return tpl.replace(/\{(\w+)\}/g,(_,k)=>String(v[k]??''))}
function maskShort(s:string){return s.length>42?s.slice(0,39)+'…':s}
function categoryRank(name:string){const order:Record<string,number>={system:0,proxy:1,dns:2,network:3,tls:4,websocket:5};return order[name]??99}
function joinKnown(values:unknown[]){const out=values.map(v=>String(v||'').trim()).filter(Boolean);return out.length?out.join(' / '):'—'}
function textFormatValue(format:Record<string,unknown>,codePage:unknown,_lang:Language){
 const parts=[format.decimal&&('десятичный знак '+format.decimal),format.list&&('разделитель списка '+format.list),format.date&&('формат даты '+format.date),format.time&&('формат времени '+format.time),codePage&&('кодовая страница '+codePage)].filter(Boolean).map(String)
 return parts.length?parts.join(' / '):'Отдельные сведения о форматах не получены'
}
function friendlyCategory(name:string,_lang:Language){
 const ru:Record<string,string>={network:'Доступность сервисов Claude',tls:'Защищённое TLS-соединение',proxy:'Работа прокси',dns:'Разрешение доменных имён',system:'Устройство и установка',websocket:'Подключение WebSocket'}
 return ru[name]||name
}
function humanCheck(c:Check,_lang:Language) {
 const methods:Record<string,[string,string]>={
  'claude.auth_status':['Состояние входа Claude Code','Проверяется командой claude auth status --json.'],
  'system.proxy':['Системный прокси Windows','Читаются ручные настройки прокси текущего пользователя, исключения и PAC.'],
  'network.config':['Сетевые настройки Claude Code','Читаются адрес целевого API и переменные прокси текущего процесса.'],
  'network.certificates':['Корпоративные CA и клиентские сертификаты','Проверяются дополнительные CA, срок действия клиентских сертификатов и состояние файлов закрытых ключей.'],
  'anthropic.access':['Подключение к API Claude','Для каждого маршрута фиксируется ответ API без использования ключа.'],
  'tls.integrity':['TLS-рукопожатие','Фиксируются этапы рукопожатия, проверка сертификата и срок его действия.'],
  'route.consistency':['Внешний сетевой маршрут','Сравниваются публичные IP-адреса, наблюдаемые на разных маршрутах.'],
  'egress.ip_type':['Тип сети оператора','Проверяются сведения об операторе и ASN, возвращённые сервисами определения IP.'],
  'dns.consistency':['DNS-разрешение','Сравниваются записи A и AAAA системного и публичных DNS-резолверов.'],
  'desktop.presence':['Claude Desktop: наличие приложения','Локальная проверка имён процессов и стандартных путей установки; сетевые запросы приложения не исследуются.'],
  'system.readiness':['Система и установка','Считываются параметры устройства и версия установленного Claude Code.'],
  'websocket.access':['Подключение WebSocket','Проверяется рукопожатие с указанным Probe-сервером или публичным сервисом эхо-ответов.'],
  'anthropic.authenticated':['Проверка API-ключа','Проверяется доступ ключа к конечной точке models.'],
  'claude.doctor':['Встроенная диагностика Claude Code','Запускается claude doctor и сохраняется краткий результат диагностики.'],
 }
 const row=methods[c.id.split('.').slice(0,2).join('.')]
 return {title:row?row[0]:c.title||c.id,tech:row?row[1]:''}
}
function friendlyRawSummary(s:string,_lang:Language){
 const map:Record<string,string>={
  'Device-side signals match Mainland China':'Параметры устройства соответствуют признакам среды материкового Китая',
  'target profile not met':'Целевой профиль не соответствует',
  'Target-like device signals; Claude Code executable was not found':'Параметры устройства похожи на целевой профиль, но исполняемый файл Claude Code не найден',
  'Target-like device signals and Claude Code executable found':'Параметры устройства похожи на целевой профиль; исполняемый файл Claude Code найден',
  'Endpoint reachable':'Официальный API доступен',
  'No checks were run':'Проверки не запускались',
  'System DNS works; DoH comparison unavailable':'Системный DNS работает, но сравнение с DoH недоступно',
  'Supported OS; Claude Code executable was not found':'Операционная система поддерживается, но исполняемый файл Claude Code не найден',
  'Supported OS and Claude Code executable found':'Операционная система поддерживается, исполняемый файл Claude Code найден',
  'WebSocket handshake succeeded':'Рукопожатие WebSocket успешно',
  'All WebSocket handshake methods failed':'Все способы рукопожатия WebSocket завершились ошибкой',
  'Direct and environment routes use different egress IPs':'Прямое соединение и прокси из переменных окружения используют разные внешние IP-адреса',
 }
 return map[s]||s
}
function friendlyEvidence(s:string,_lang:Language){
 const map:Record<string,string>={
  'Device settings contain regional indicators; they do not establish physical location or account risk':'В параметрах устройства обнаружены региональные признаки; они не устанавливают физическое местоположение и не доказывают риск для учётной записи.',
  'Current egress IP is not confirmed as residential/static':'Не подтверждено, что внешний IP является статическим домашним адресом.',
  'Effective egress geolocates to Mainland China':'По геолокации фактический внешний IP относится к материковому Китаю.',
  'Direct egress is in Mainland China while the routed egress differs':'Прямое соединение выходит через материковый Китай, а маршрут через прокси показывает другой адрес.',
  'Anthropic endpoint returned an explicit region-related denial':'Конечная точка Anthropic вернула явный отказ, связанный с регионом.',
  'Device-side signals match Mainland China target-risk profile':'Параметры устройства соответствуют признакам среды материкового Китая.',
  'System timezone or UTC offset matches Mainland China common setting':'Часовой пояс или смещение UTC соответствует распространённым настройкам материкового Китая.',
  'System language or region contains a Mainland Chinese marker':'В языке или регионе системы присутствует признак материкового Китая.',
  'System code page is 936 for Simplified Chinese/GBK':'Кодовая страница системы — 936 (упрощённый китайский/GBK).',
  'System timezone is commonly used in Mainland China':'Системный часовой пояс часто используется в материковом Китае.',
  'System locale contains a Mainland Chinese marker':'Региональные настройки системы содержат признак материкового Китая.',
  '已读取系统语言、时区和代码页。':'Считаны язык системы, часовой пояс и кодовая страница.',
 }
 return map[s]||s
}
function friendlyRecommendation(s:string,_lang:Language){
 const map:Record<string,string>={
  'Review the reported connectivity and configuration checks; an HTTP error alone does not establish account risk or eligibility.':'Проверьте результаты сетевых проверок и конфигурацию. Одна лишь ошибка HTTP не доказывает риск для учётной записи или отсутствие права доступа.',
  'Review failed endpoint, DNS, certificate, proxy, and device-region checks before using Claude Code.':'Перед использованием Claude Code проверьте ошибки конечных точек, DNS, сертификатов, прокси и региональных параметров устройства.',
  'Review failed endpoint, DNS, certificate, and proxy checks before using Claude Code.':'Перед использованием Claude Code проверьте ошибки конечных точек, DNS, сертификатов и прокси.',
  "Review Anthropic's supported-location policy and keep device region, timezone, language, DNS, and proxy configuration consistent with your permitted environment.":'Ознакомьтесь с официальным списком поддерживаемых регионов Anthropic. Настройки региона устройства, часового пояса, языка, DNS и прокси должны соответствовать фактическому разрешённому окружению.',
  "Review Anthropic's supported-location policy and use only organization-approved network configurations.":'Ознакомьтесь с официальным списком поддерживаемых регионов Anthropic и используйте только сетевые настройки, разрешённые вашей организацией.',
  "Install Claude Code using Anthropic's official instructions.":'Установите Claude Code по официальной инструкции Anthropic.',
 }
 return map[s]||s
}
function friendlySource(s:string,_lang:Language){
 const map:Record<string,string>={
  'system resolver + Cloudflare/Google/Quad9 DoH':'Системный DNS и независимые DoH-резолверы Cloudflare, Google и Quad9',
  'api.anthropic.com':'Официальный API Anthropic',
  'ws.postman-echo.com + echo.websocket.events':'Публичные сервисы проверки WebSocket',
  'self-hosted-probe':'Собственный Probe','self-hosted probe':'Собственный Probe','browser-probe':'Браузер через Probe','browser':'Браузер','browser limitation':'Ограничение браузера','public fallback':'Резервный публичный сервис','browser Intl/Navigator':'Параметры браузера Intl/Navigator','api.anthropic.com no-cors':'api.anthropic.com (режим no-cors)','process environment':'Переменные окружения процесса','current user Internet Settings':'Параметры Интернета текущего пользователя',
 }
 return map[s]||s
}
function friendlyConfidence(s:string,_lang:Language){return s==='high'?'Высокая':s==='medium'?'Средняя':s==='low'?'Низкая':s}
function friendlyError(e:string,_lang:Language){
 return e.replace('Error:','Ошибка:').replace('Wails bridge is unavailable. Run the desktop application, not the source HTML directly.','Служба сканирования приложения недоступна. Закройте и снова запустите программу.')
}
