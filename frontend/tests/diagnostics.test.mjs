import assert from 'node:assert/strict'
import test from 'node:test'
import { addHistory, compareHistory, historyEntry, historyLimit, parseHistory, sanitizeHistory } from '../src/diagnostics/history.ts'
import { inspectDesktopLog, maxLogBytes } from '../src/diagnostics/desktopLog.ts'
import { openReport, parseError, project, reportHTML, responseExplanation } from '../src/diagnostics/report.ts'

const secrets=['sk-ant-secret-fixture','192.168.99.77','internal-host.example','C:\\Users\\private-fixture','line-private']
const privateText=secrets.join(' ')
const sample={schema_version:'1.0.0',tool_version:'0.2.2',generated_at:'2026-11-30T01:02:03Z',platform:{locale:'zh-CN',timezone:'Asia/Shanghai',hostname:secrets[2]},region_exposure_score:99,compatibility_score:59,routes:[{name:'direct',public_ip:secrets[1]}],checks:[
 {id:'dns.consistency',status:'warn',summary:privateText,evidence:{rows:[{route:'direct',resolver:'google',record_type:'A',status:'timeout',error:privateText},{route:'direct',resolver:'google',record_type:'AAAA',status:'answered',answers:['2001:db8::1']}] }},
 {id:'anthropic.access',status:'warn',evidence:{'anthropic.access.windows-system':{status:'warn',evidence:{attempts:{root:{status:429,proxy:secrets[2],stages:{dns:{state:'proxy_side'},tls:{state:'failed',ms:5}},error:privateText,certificate_verified:false,retry_after:'45',error_type:'rate_limit_error',error_code:'enforced_spend_limit_reached',interpretation:'rate_or_quota_limit'}}}}}},
 {id:'websocket.access',status:'pass',evidence:{'websocket.access.direct':{status:'pass',evidence:{attempts:{'wss://ws.postman-echo.com/raw':{ok:true,status:101,duration_ms:24}}}}}},
 {id:'other-'+privateText,status:privateText,title:privateText,evidence:{foo:privateText}},
]}
test('HTTP-статус и явно указанная сервисом причина ограничения квоты сохраняются отдельно',()=>{
 for(const n of [401,403,429,451,529])assert.equal(parseError('HTTP '+n).status_code,n)
 const structured=parseError(JSON.stringify({status:429,error:{type:'rate_limit_error',details:{error_code:'enforced_spend_limit_reached'}},headers:{'retry-after':'25',authorization:secrets[0]}}))
 assert.equal(structured.error_code,'enforced_spend_limit_reached');assert.equal(structured.retry_after_seconds,25)
 assert.equal(parseError('HTTP/2 429\nRetry-After: Tue, 01 Dec 2026 12:00:00 GMT').retry_after_date,'2026-12-01T12:00:00.000Z')
 assert.equal(parseError('HTTP 429').error_code,undefined)
})
test('Ссылку на обжалование показываем только для однозначного уведомления о блокировке или приостановке',()=>{
 assert.equal(parseError('Your account has been suspended.').account_notice,'account_disabled')
 assert.equal(parseError('Your organization is on hold').account_notice,'organization_paused')
 for(const example of ['Your account is not suspended','If your account is suspended, contact support.','如果您的账号已被停用，联系支持。','Your account might be disabled.'])assert.throws(()=>parseError(example))
})
test('Вопросы, пересказы, примеры и сообщения о восстановлении не считаются уведомлением о блокировке',()=>{
 for(const text of ['Why does it say your account has been suspended?','Your account is suspended?','你的账号已被停用吗？','您的组织已被暂停？',
  'The help article says "Your account has been suspended."','Example:\nYour organization is on hold.','引用：\n您的账号已被停用。',
  '“您的账号已被停用”。','Your account was suspended but is now active.','您的账号已被停用过，后来恢复了。']) {
  assert.equal(parseError(JSON.stringify({status:403,error:{type:'permission_error',message:text}})).account_notice,undefined,text)
 }
 for(const [text,notice] of [['您的账号已被停用。','account_disabled'],['您的组织已被暂停！','organization_paused'],['Your account has been suspended for violating the Usage Policy.','account_disabled'],
  ['HTTP/2 403 Forbidden\nYour organization is on hold.','organization_paused'],['API Error: 403: Your account has been suspended. Contact support.','account_disabled']]) {
  assert.equal(parseError(text).account_notice,notice,text)
 }
})
test('Экспорт JSON и HTML скрывает произвольный текст и сохраняет результаты сетевых проверок',()=>{
 const clean=project(sample,parseError('API Error: 429\nRetry-After: 0\n'+secrets[0]))
 const json=JSON.stringify(clean),html=reportHTML(clean)
 for(const secret of [...secrets,'2001:db8::1','region_exposure_score','compatibility_score'])for(const body of [json,html])assert.ok(!body.includes(secret),secret)
 for(const tok of ['proxy_side','rate_or_quota_limit','"failed"','enforced_spend_limit_reached','AAAA','timeout','"postman"'])assert.ok(json.includes(tok),tok)
 assert.equal(JSON.stringify(openReport(json)),json);assert.equal(JSON.stringify(openReport(html)),json)
 assert.equal(JSON.stringify(openReport(JSON.stringify(sample))),JSON.stringify(project(sample)))
})
test('Некорректный ввод отклоняется, скрипты из импортированных файлов не выполняются',()=>{
 assert.throws(()=>openReport('<script>alert(1)</script>'));assert.throws(()=>openReport('{"checks":[]}'))
 assert.throws(()=>openReport('x'.repeat(2*1024*1024+1)));assert.throws(()=>parseError(secrets[0]))
})
test('Ошибки лимита расходов, браузерного доступа, оплаты, перегрузки и размера запроса различаются по официальной структуре',()=>{
 const fixtures=[
  [400,'invalid_request_error','You have reached your specified workspace API usage limits','workspace_spend_limit'],
  [400,'invalid_request_error','You have reached your specified API usage limits','organization_spend_limit'],
  [401,'authentication_error','CORS requests are not allowed for this Organization because of its settings','browser_origin_restricted'],
  [403,'permission_error','You have reached your specified API usage limits',undefined],
 ]
 for(const [status,type,message,detail] of fixtures) {
  const result=parseError('API Error: '+status+' '+JSON.stringify({error:{type,message}}))
  assert.equal(result.response_detail,detail)
 }
 for(const [status,fragment] of [[402,'оплат'],[413,'Размер'],[504,'обработки на сервере'],[529,'перегружен']]) {
  assert.match(responseExplanation(parseError('HTTP '+status).status_code),new RegExp(fragment))
 }
 const ramp=parseError(JSON.stringify({status:429,error:{type:'rate_limit_error',details:{error_code:'ramp_limit_exceeded'}},headers:{'X-Should-Retry':'true','Retry-After':'10'}}))
 assert.equal(ramp.should_retry,true);assert.equal(ramp.retry_after_seconds,10)
 assert.match(responseExplanation(ramp.status_code,ramp.error_type,ramp.error_code),/рост количества запросов/)
 const plain=parseError('HTTP 429\nX-Should-Retry: false')
 assert.equal(plain.should_retry,false);assert.equal(plain.error_code,undefined)
 const nestedMessage=parseError(JSON.stringify({status:429,error:{type:'rate_limit_error',message:'Example: enforced_spend_limit_reached'}}))
 assert.equal(nestedMessage.error_code,undefined)
})
test('HTTP-статус и ошибка SSE одного потока экспортируются отдельно; текст сообщения не создаёт ложную ошибку или уведомление о блокировке',()=>{
 const event='event: error\r\ndata: '+JSON.stringify({type:'error',error:{type:'overloaded_error',message:privateText},status:529})
 const obs=parseError('HTTP/2 200\r\nContent-Type: text/event-stream\r\n\r\n'+event)
 assert.equal(obs.status_code,200);assert.equal(obs.stream_error,true);assert.equal(obs.error_type,'overloaded_error')
 assert.equal(parseError(event).status_code,undefined)
 const delta='event: content_block_delta\ndata: '+JSON.stringify({type:'content_block_delta',delta:{text:'HTTP 429 overloaded_error. Your account is suspended.'}})
 const clean=parseError('HTTP/1.1 200 OK\n\n'+delta)
 assert.equal(clean.status_code,200);assert.equal(clean.stream_error,undefined);assert.equal(clean.error_type,undefined);assert.equal(clean.account_notice,undefined)
 assert.throws(()=>parseError('event: error\ndata: {"type":"message","error":{"type":"api_error"}}'))
 const safe=project(sample,obs)
 for(const content of [JSON.stringify(safe),reportHTML(safe)]) {
  assert.deepEqual(openReport(content).imported_error,safe.imported_error)
  for(const secret of secrets) assert.ok(!content.includes(secret))
 }
})
test('Отказ запроса определяется только по верхнеуровневой причине остановки Messages',()=>{
 const obs=parseError('HTTP 200\n'+JSON.stringify({type:'message',role:'assistant',stop_reason:'refusal',content:[{text:privateText}],stop_details:{explanation:privateText}}))
 assert.equal(obs.status_code,200);assert.equal(obs.stop_reason,'refusal');assert.equal(obs.account_notice,undefined)
 assert.throws(()=>parseError(JSON.stringify({type:'message',content:[{stop_reason:'refusal'}]})))
 for(const content of [JSON.stringify(project(sample,obs)),reportHTML(project(sample,obs))]) {
  assert.equal(openReport(content).imported_error.stop_reason,'refusal');for(const secret of secrets)assert.ok(!content.includes(secret))
 }
})
test('Экспорт и повторное открытие сохраняют состояния сертификатов и официальные коды ошибок, скрывая пути и неизвестные значения',()=>{
 const input={...sample,checks:[
  {id:'network.certificates',status:'warn',evidence:{ca_state:'partial_pem',ca_count:2,ca_expired:1,ca_future:0,client_cert_state:privateText,key_state:'empty',pair_state:'both_configured',ca_path:privateText}},
  {id:'anthropic.access',status:'warn',evidence:{attempts:{root:{status:402,interpretation:'billing_required',should_retry:false}}}}
 ]}
 const safe=project(input)
 for(const data of [JSON.stringify(safe),reportHTML(safe)]) {
  const [cert,access]=openReport(data).checks
  assert.equal(cert.id,'network.certificates');assert.equal(cert.evidence.ca_count,2);assert.equal(cert.evidence.ca_future,0)
  assert.equal(cert.evidence.key_state,'empty');assert.equal(cert.evidence.client_cert_state,undefined)
  assert.equal(access.evidence.attempts.root.should_retry,false);assert.equal(access.evidence.attempts.root.interpretation,'billing_required')
  for(const secret of secrets) assert.ok(!data.includes(secret))
 }
})

test('Офлайн-отчёт сначала показывает счётчики текущих статусов и позволяет повторно открыть старые данные', () => {
 const report=project({schema_version:'2.0.0', tool_version:'0.3.1', checks:[
  {id:'system.readiness',status:'pass'}, {id:'network.certificates',status:'warn'},
  {id:'tls.integrity',status:'fail'}, {id:'dns.consistency',status:'unknown'},
 ]})
 const html=reportHTML(report)
 assert.ok(html.indexOf('<h1>Проверка завершена</h1>')<html.indexOf('<h2>Результаты проверок</h2>'))
 assert.equal((html.match(/<dd>1<\/dd>/g)||[]).length,4)
 assert.deepEqual(openReport(html),report)
})

 test('Проверка Claude Desktop сохраняет только признаки обнаружения',()=>{
 const report=project({checks:[{id:'desktop.presence',status:'pass',observed:true,evidence:{desktop_process_checked:true,desktop_process_found:true,desktop_file_checked:false,desktop_file_found:false,path:privateText,pid:42}}]})
 assert.equal(report.checks[0].id,'desktop.presence')
 assert.deepEqual(report.checks[0].evidence,{desktop_process_checked:true,desktop_process_found:true,desktop_file_checked:false,desktop_file_found:false})
 assert.equal(openReport(JSON.stringify(report)).checks[0].id,'desktop.presence')
 assert.ok(!JSON.stringify(report).includes(privateText))
})


test('Журнал Claude Desktop: только фиксированные категории и число совпавших строк',()=>{
 const raw=[privateText+' net::ERR_NAME_NOT_RESOLVED', 'ERR_NAME_NOT_RESOLVED ERR_CONNECTION_RESET', 'ERR_CONNECTION_RESET ERR_CONNECTION_RESET', 'ERR_CERT_AUTHORITY_INVALID', 'ERR_PROXY_CONNECTION_FAILED', 'unrelatedERR_TIMED_OUT', '', 'обычная запись'].join('\n')
 const result=inspectDesktopLog(raw)
 assert.equal(result.lineCount,7);assert.equal(result.matchedLines,5)
 const counts=Object.fromEntries(result.findings.map(item=>[item.id,item.count]))
 assert.deepEqual(counts,{dns:2,reset:2,proxy:1,certificate:1})
 for(const secret of secrets)assert.ok(!JSON.stringify(result).includes(secret))
 assert.deepEqual(inspectDesktopLog('HTTP 403\\n'+privateText).findings,[])
 assert.throws(()=>inspectDesktopLog('я'.repeat(maxLogBytes)))
 assert.throws(()=>inspectDesktopLog('x'.repeat(maxLogBytes+1)))
})
test('Основные HTTP-ошибки объясняются без вывода о состоянии аккаунта',()=>{
 assert.match(responseExplanation(401),/аутентификац/)
 assert.match(responseExplanation(403),/нельзя установить/)
 assert.match(responseExplanation(451),/юридическом ограничении/)
 assert.match(responseExplanation(503),/промежуточный шлюз/)
})


test('История содержит только технические статусы и длительности',()=>{
 const entry=historyEntry({...sample,duration_ms:1300,checks:[...sample.checks,{id:'desktop.presence',status:'pass',evidence:{path:privateText}},{id:'claude.auth_status',status:'warn',evidence:{secret:privateText}},{id:'route.consistency',status:'warn',summary:privateText}]})
 assert.ok(entry)
 assert.equal(entry.duration_ms,1300)
 assert.deepEqual(entry.checks.map(c=>c.id),['dns.consistency','anthropic.access','websocket.access','desktop.presence'])
 for(const secret of [...secrets,'2001:db8::1','Asia/Shanghai','zh-CN'])assert.ok(!JSON.stringify(entry).includes(secret))
 assert.deepEqual(parseHistory(JSON.stringify([entry])),[entry])
 assert.equal(historyEntry({generated_at:'bad',checks:sample.checks}),null)
 assert.equal(historyEntry({generated_at:sample.generated_at,checks:[{id:'claude.auth_status',status:'fail'}]}),null)
 assert.throws(()=>parseHistory('{}'));assert.throws(()=>parseHistory('x'.repeat(256*1024+1)))
})
test('История ограничена по объёму, дубликаты заменяются, сравнение различает отсутствующие проверки',()=>{
 const make=(i,status='pass')=>({generated_at:new Date(Date.UTC(2026,0,i+1)).toISOString(),duration_ms:1000,checks:[{id:'dns.consistency',status,duration_ms:i+50}]})
 let history=[]
 for(let i=0;i<30;i++) history=addHistory(history,make(i))
 assert.equal(history.length,historyLimit)
 assert.equal(history[0].generated_at,make(29).generated_at)
 history=addHistory(history,make(29,'warn'))
 assert.equal(history.length,historyLimit);assert.equal(history[0].checks[0].status,'warn')
 const prev=historyEntry(make(1));const current=historyEntry({...make(2,'fail'),checks:[...make(2,'fail').checks,{id:'tls.integrity',status:'unknown',duration_ms:0}]})
 assert.deepEqual(compareHistory(prev,current),[{id:'dns.consistency',before:'pass',after:'fail',changed:true,durationDelta:1},{id:'tls.integrity',before:undefined,after:'unknown',changed:true,durationDelta:undefined}])
 assert.equal(sanitizeHistory([null,{},history[0],history[0]]).length,1)
})
