import {useState} from 'react'
import {addHistory,compareHistory,historyEntry,historyKey,historyLimit,parseHistory,sanitizeHistory,type HistoryEntry} from './history'
import {checkName,statusNames} from './report'
import type {Report} from '../types'

function loadHistory():{entries:HistoryEntry[];error:string}{
 try {return {entries:parseHistory(localStorage.getItem(historyKey)),error:''}}
 catch {return {entries:[],error:'Не удалось прочитать локальную историю. При необходимости очистите её.'}}
}
const dateLabel=(v:string)=>new Date(v).toLocaleString('ru-RU')
const label=(v:string|undefined)=>v?statusNames[v]||'Нет данных':'Не проверялось'

export function HistoryPanel({report}:{report:Report|null}){
 const [initial]=useState(loadHistory)
 const [entries,setEntries]=useState(initial.entries)
 const [error,setError]=useState(initial.error)
 const [notice,setNotice]=useState('')
 const [left,setLeft]=useState('')
 const [right,setRight]=useState('')
 const snapshot=historyEntry(report)
 const current=entries.find(x=>x.generated_at===right)||entries[0]
 const previous=entries.find(x=>x.generated_at===left&&x.generated_at!==current?.generated_at)||entries.find(x=>x.generated_at!==current?.generated_at)
 const rows=previous&&current?compareHistory(previous,current):[]
 function persist(next:HistoryEntry[],message:string){
  setNotice('');setError('')
  try{
   const clean=sanitizeHistory(next)
   if(clean.length)localStorage.setItem(historyKey,JSON.stringify(clean))
   else localStorage.removeItem(historyKey)
   setEntries(clean);setNotice(message)
  }catch{setError('Не удалось записать историю. Локальное хранилище недоступно.')}
 }
 function save(){
  if(!snapshot)return
  try{persist(addHistory(entries,snapshot),'Проверка сохранена.')}catch{setError('Не удалось сохранить результат проверки.')}
 }
 return <section className="panel" aria-label="История диагностики">
  <div className="panel-title"><h2>История диагностики Claude</h2></div>
  <p className="panel-hint">Сохраняются только выбранные статусы и длительности проверок. IP, геолокация, настройки устройства, журналы, ключи и данные аккаунта не записываются. Запись только по кнопке, до {historyLimit} последних проверок, в локальном хранилище приложения.</p>
  <div className="history-actions">
   <button type="button" className="primary" disabled={!snapshot} onClick={save}>Сохранить текущую проверку</button>
   <button type="button" disabled={!entries.length&&!error} onClick={()=>{if(window.confirm('Удалить всю локальную историю?'))persist([],'История очищена.')}}>Очистить историю</button>
  </div>
  {!snapshot&&<p className="panel-hint">Сначала выполните новую диагностику. Открытый отчёт из файла не сохраняется автоматически.</p>}
  {error&&<p role="alert" className="error">{error}</p>}
  {notice&&<p role="status">{notice}</p>}
  {!entries.length&&<p>Пока нет сохранённых проверок.</p>}
  {entries.length>0&&<div className="history-scroll"><table className="history-table"><thead><tr><th>Дата проверки</th><th>Длительность</th><th>Замечания и ошибки</th><th>Действие</th></tr></thead><tbody>
   {entries.map(entry=><tr key={entry.generated_at}><td>{dateLabel(entry.generated_at)}</td><td>{entry.duration_ms===undefined?'—':(entry.duration_ms/1000).toLocaleString('ru-RU',{maximumFractionDigits:2})+' с'}</td><td>{entry.checks.filter(c=>c.status==='warn'||c.status==='fail').length} из {entry.checks.length}</td><td><button type="button" onClick={()=>persist(entries.filter(x=>x.generated_at!==entry.generated_at),'Запись удалена.')}>Удалить</button></td></tr>)}
  </tbody></table></div>}
  {entries.length>=2&&previous&&current&&<>
   <h3>Сравнение двух проверок</h3>
   <div className="history-actions"><label>Предыдущая<select value={previous.generated_at} onChange={e=>setLeft(e.target.value)}>{entries.filter(x=>x.generated_at!==current.generated_at).map(x=><option key={x.generated_at} value={x.generated_at}>{dateLabel(x.generated_at)}</option>)}</select></label>
   <label>Текущая<select value={current.generated_at} onChange={e=>setRight(e.target.value)}>{entries.map(x=><option key={x.generated_at} value={x.generated_at}>{dateLabel(x.generated_at)}</option>)}</select></label></div>
   <p>{rows.filter(row=>row.changed).length} изменившихся статусов. Разница времени — длительность проверки, не сетевой пинг.</p>
   <div className="history-scroll"><table className="history-table"><thead><tr><th>Проверка</th><th>До</th><th>После</th><th>Изменение времени</th></tr></thead><tbody>
    {rows.map(row=><tr key={row.id}><td>{checkName(row.id)}</td><td>{label(row.before)}</td><td>{label(row.after)}{row.changed?' • изменилось':''}</td><td>{row.durationDelta===undefined?'—':(row.durationDelta>0?'+':'')+row.durationDelta.toLocaleString('ru-RU')+' мс'}</td></tr>)}
   </tbody></table></div>
   <p className="panel-hint">Сравнение помогает выявить изменения в результатах обычной диагностики. Оно не подтверждает маршрут трафика Claude Desktop, физическое местоположение или статус учётной записи.</p>
  </>}
 </section>
}
