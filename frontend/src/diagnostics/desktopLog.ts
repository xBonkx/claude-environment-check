// Only fixed diagnostic codes and counts leave this function.
export const maxLogBytes = 2 * 1024 * 1024

const rules = [
 {id:'dns', label:'Ошибка DNS', pattern:/\b(?:ERR_NAME_NOT_RESOLVED|ERR_DNS_TIMED_OUT|ENOTFOUND|EAI_AGAIN)\b/i, advice:'Проверьте доступность DNS и повторите обычную сетевую диагностику.'},
 {id:'timeout', label:'Истекло время ожидания', pattern:/\b(?:ERR_CONNECTION_TIMED_OUT|ERR_TIMED_OUT|ETIMEDOUT)\b/i, advice:'Проверьте стабильность подключения и официальное состояние сервиса.'},
 {id:'reset', label:'Соединение прервано', pattern:/\b(?:ERR_CONNECTION_RESET|ERR_CONNECTION_CLOSED|ECONNRESET|EPIPE)\b/i, advice:'Проверьте стабильность сети и повторите запрос, если сервис разрешает повтор.'},
 {id:'refused', label:'Соединение отклонено', pattern:/\b(?:ERR_CONNECTION_REFUSED|ECONNREFUSED)\b/i, advice:'Проверьте, запущена ли нужная служба и разрешено ли подключение.'},
 {id:'proxy', label:'Ошибка прокси', pattern:/\b(?:ERR_PROXY_CONNECTION_FAILED|ERR_TUNNEL_CONNECTION_FAILED|ERR_NO_SUPPORTED_PROXIES|ERR_PROXY_AUTH_UNSUPPORTED|ERROR_WINHTTP_AUTODETECTION_FAILED)\b/i, advice:'Проверьте конфигурацию разрешённого прокси. Ошибка автообнаружения не означает, что весь интернет недоступен.'},
 {id:'certificate', label:'Ошибка проверки сертификата', pattern:/\b(?:ERR_CERT_DATE_INVALID|ERR_CERT_AUTHORITY_INVALID|ERR_CERT_COMMON_NAME_INVALID|CERT_HAS_EXPIRED|UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|DEPTH_ZERO_SELF_SIGNED_CERT)\b/i, advice:'Проверьте правильность системного времени и доверенные сертификаты. Не отключайте проверку TLS.'},
 {id:'tls', label:'Ошибка протокола TLS', pattern:/\b(?:ERR_SSL_PROTOCOL_ERROR|ERR_SSL_VERSION_OR_CIPHER_MISMATCH|EPROTO)\b/i, advice:'Проверьте обновления клиента, защищённое соединение и настройки корпоративной сети.'},
 {id:'offline', label:'Нет подключения к сети', pattern:/\b(?:ERR_INTERNET_DISCONNECTED|ERR_NETWORK_CHANGED|ENETUNREACH|EHOSTUNREACH)\b/i, advice:'Проверьте подключение к сети и повторите проверку после восстановления соединения.'},
] as const

type LogFinding = {id:string;label:string;count:number;advice:string}
export type DesktopLogSummary = {lineCount:number;matchedLines:number;findings:LogFinding[]}

export function inspectDesktopLog(input:string):DesktopLogSummary {
 if(input.length>maxLogBytes || new TextEncoder().encode(input).length>maxLogBytes) throw Error('Размер журнала превышает 2 МиБ. Выберите меньший фрагмент.')
 const lines=input.split(/\r\n|\n|\r/).filter(line=>line.trim()!=='')
 const counts=new Map<string,number>()
 let matchedLines=0
 for(const line of lines){
  let matched=false
  for(const rule of rules){
   if(!rule.pattern.test(line))continue
   counts.set(rule.id,(counts.get(rule.id)??0)+1)
   matched=true
  }
  if(matched)matchedLines++
 }
 const findings=rules.filter(rule=>counts.has(rule.id)).map(rule=>({id:rule.id,label:rule.label,count:counts.get(rule.id)!,advice:rule.advice}))
 return {lineCount:lines.length,matchedLines,findings}
}
