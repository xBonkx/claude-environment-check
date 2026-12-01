import {useRef,useState,type ChangeEvent} from 'react'
import {inspectDesktopLog,maxLogBytes,type DesktopLogSummary} from './desktopLog'

export function DesktopLogPanel(){
 const [result,setResult]=useState<DesktopLogSummary|null>(null)
 const [error,setError]=useState('')
 const [busy,setBusy]=useState(false)
 const input=useRef<HTMLTextAreaElement>(null)
 const picker=useRef<HTMLInputElement>(null)
 function analyze(raw:string){
  setResult(null);setError('')
  try {setResult(inspectDesktopLog(raw))} catch(e) {setError(e instanceof Error?e.message:'Не удалось разобрать журнал.')}
 }
 async function load(e:ChangeEvent<HTMLInputElement>){
  const file=e.target.files?.[0]
  e.target.value=''
  if(!file)return
  setBusy(true);setError('');setResult(null)
  try {
   if(file.size>maxLogBytes)throw Error('Размер журнала превышает 2 МиБ. Выберите меньший фрагмент.')
   analyze(await file.text())
  } catch(e) {setError(e instanceof Error&&e.message.startsWith('Размер журнала')?e.message:'Не удалось прочитать выбранный журнал.')}
  finally {setBusy(false)}
 }
 return <details className="diag-paste">
  <summary>Claude Desktop — анализ журнала ошибок</summary>
  <p>Выберите текстовый журнал или вставьте его фрагмент. Программа ищет только известные коды сетевых ошибок. Содержимое обрабатывается локально, не отправляется и не включается в экспорт. Упоминание кода не доказывает текущую неисправность или причину ограничения аккаунта.</p>
  <label>Фрагмент журнала<textarea ref={input} disabled={busy} maxLength={maxLogBytes} autoComplete="off" spellCheck={false} placeholder="Например: net::ERR_CONNECTION_RESET"/></label>
  <div className="diag-actions">
   <button type="button" disabled={busy} onClick={()=>{if(!input.current)return;const value=input.current.value;input.current.value='';analyze(value)}}>Разобрать фрагмент</button>
   <button type="button" disabled={busy} onClick={()=>picker.current?.click()}>{busy?'Чтение…':'Открыть файл журнала'}</button>
   <button type="button" disabled={busy} onClick={()=>{if(input.current)input.current.value='';setResult(null);setError('')}}>Очистить</button>
   <input ref={picker} hidden type="file" accept=".log,.txt,.jsonl,text/plain" aria-label="Выберите журнал Claude Desktop" onChange={load}/>
  </div>
  {error&&<p role="alert" className="error">{error}</p>}
  {result&&<div aria-live="polite">
   <p>Непустых строк: {result.lineCount}. Строк с известными кодами: {result.matchedLines}.</p>
   {result.findings.length===0?<p>Известные сетевые коды не найдены. Это не означает, что ошибок нет.</p>:result.findings.map(item=><div className="diag-attempt" key={item.id}><b>{item.label} · {item.count}</b><p>{item.advice}</p></div>)}
  </div>}
 </details>
}
