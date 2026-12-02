import {useCallback,useEffect,useState} from 'react'
import {CheckCircle2,Download,RefreshCw,ShieldCheck} from 'lucide-react'
import {api,type UpdateInfo} from '../api'
import './UpdatePanel.css'

function sizeLabel(size:number){
 if(!Number.isFinite(size)||size<=0)return ''
 return size>=1024*1024?(size/1024/1024).toFixed(1)+' МБ':Math.ceil(size/1024)+' КБ'
}

export function UpdatePanel(){
 const [info,setInfo]=useState<UpdateInfo|null>(null)
 const [checking,setChecking]=useState(true)
 const [installing,setInstalling]=useState(false)
 const [error,setError]=useState('')
 const [message,setMessage]=useState('')

 const check=useCallback(async()=>{
  setChecking(true);setError('');setMessage('')
  try {setInfo(await api.checkForUpdate())}
  catch(e){setError(e instanceof Error?e.message:String(e))}
  finally {setChecking(false)}
 },[])

 useEffect(()=>{void check()},[check])

 async function install(){
  if(installing)return
  setInstalling(true);setError('');setMessage('Скачиваем установщик и проверяем SHA-256…')
  try {
   const path=await api.downloadUpdate()
   setMessage('Контрольная сумма совпала. Запускаем установщик…')
   await api.installUpdate(path)
  } catch(e) {
   setError(e instanceof Error?e.message:String(e))
   setMessage('')
   setInstalling(false)
  }
 }

 const available=!!info?.available
 const supported=!!info?.supported
 const notes=(info?.notes||'').split('\n').filter(line=>line.trim()&&!/^Version:/i.test(line)).slice(0,4)
 return <section className={'update-panel'+(available?' update-available':'')} aria-live="polite">
  <div className="update-main">
   <div className="update-icon">{available?<Download size={18}/>:<ShieldCheck size={18}/>}</div>
   <div className="update-copy">
    <strong>{checking?'Проверяем обновления…':error?'Не удалось проверить обновления':!supported?'Автообновление не настроено для этой копии':available?'Доступна новая версия '+info?.version:'Программа обновлена'}</strong>
    <span>{checking?'Подключаемся к официальному GitHub Releases':error?error:!supported?'Для автообновления установите приложение через официальный установщик Windows x64':available?'Установлена '+info?.current_version+' · '+sizeLabel(info?.download_size||0):'Установлена версия '+(info?.current_version||'—')+' · новых версий нет'}</span>
    {message&&<small>{message}</small>}
    {available&&notes.length>0&&<small className="update-notes">{notes.join(' · ')}</small>}
   </div>
   <div className="update-actions">
    {available&&supported&&<button type="button" className="primary" disabled={installing||checking} onClick={()=>void install()}>{installing?'Устанавливаем…':'Скачать и установить'}</button>}
    {!installing&&<button type="button" className="update-check" disabled={checking} onClick={()=>void check()} aria-label="Проверить обновления" title="Проверить обновления"><RefreshCw size={16}/></button>}
    {!checking&&!error&&!available&&<CheckCircle2 size={17} className="update-ok"/>}
   </div>
  </div>
  {available&&supported&&<p className="update-footnote">Установщик загружается только с официального репозитория GitHub. Перед запуском проверяется SHA-256. Приложение закроется, затем откроется обычный установщик Windows.</p>}
 </section>
}
