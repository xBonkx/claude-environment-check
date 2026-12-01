import {useEffect,useState} from 'react'
import type {Report} from '../types'

const names:Record<string,string>={direct:'Прямое соединение',environment:'Прокси из окружения','windows-system':'Системный прокси Windows'}
const statuses:Record<string,string>={pass:'Проверено',warn:'Есть замечания',fail:'Ошибка',unknown:'Не определено'}

function clock(time:Date,zone?:string){
 try {return new Intl.DateTimeFormat('ru-RU',{hour:'2-digit',minute:'2-digit',second:'2-digit',...(zone?{timeZone:zone}:{})}).format(time)}
 catch {return 'Не удалось определить'}
}

export function NetworkPrivacyPanel({report,saved}:{report:Report|null;saved:boolean}){
 const [now,setNow]=useState(()=>new Date())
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
