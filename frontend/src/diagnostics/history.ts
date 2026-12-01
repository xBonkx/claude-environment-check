// Explicitly saved troubleshooting snapshots. Never copy raw reports or log text.
export const historyKey = 'cec-diagnostic-history-v1'
export const historyLimit = 20
const allowedChecks = [
 'desktop.presence','system.readiness','network.certificates','system.proxy',
 'anthropic.access','dns.consistency','tls.integrity','websocket.access',
] as const
const allowedStatuses = ['pass','warn','fail','unknown'] as const
type CheckID = typeof allowedChecks[number]
type CheckStatus = typeof allowedStatuses[number]
export type HistoryCheck = {id:CheckID;status:CheckStatus;duration_ms?:number}
export type HistoryEntry = {generated_at:string;duration_ms?:number;checks:HistoryCheck[]}
const record = (v:unknown):Record<string,unknown> => v!==null&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,unknown>:{}
const duration = (v:unknown):number|undefined => typeof v==='number'&&Number.isSafeInteger(v)&&v>=0&&v<=86400000?v:undefined

export function historyEntry(input:unknown):HistoryEntry|null {
 const r=record(input)
 if(typeof r.generated_at!=='string'||r.generated_at.length>35||!/^\d{4}-\d{2}-\d{2}T/.test(r.generated_at))return null
 const time=Date.parse(r.generated_at)
 if(!Number.isFinite(time)||!Array.isArray(r.checks))return null
 const checks:HistoryCheck[]=[]
 const seen=new Set<string>()
 for(const item of r.checks.slice(0,512)){
  const c=record(item)
  if(typeof c.id!=='string'||!allowedChecks.includes(c.id as CheckID)||seen.has(c.id))continue
  if(typeof c.status!=='string'||!allowedStatuses.includes(c.status as CheckStatus))continue
  seen.add(c.id)
  const ms=duration(c.duration_ms)
  checks.push({id:c.id as CheckID,status:c.status as CheckStatus,...(ms===undefined?{}:{duration_ms:ms})})
 }
 if(!checks.length)return null
 const ms=duration(r.duration_ms)
 return {generated_at:new Date(time).toISOString(),...(ms===undefined?{}:{duration_ms:ms}),checks}
}

export function sanitizeHistory(input:unknown):HistoryEntry[]{
 if(!Array.isArray(input))return []
 const byTime=new Map<string,HistoryEntry>()
 for(const raw of input.slice(0,100)){
  const entry=historyEntry(raw)
  if(entry&&!byTime.has(entry.generated_at))byTime.set(entry.generated_at,entry)
 }
 return [...byTime.values()].sort((a,b)=>b.generated_at.localeCompare(a.generated_at)).slice(0,historyLimit)
}

export function parseHistory(raw:string|null):HistoryEntry[]{
 if(!raw)return []
 if(raw.length>256*1024)throw Error('Размер локальной истории превышает допустимый предел.')
 const parsed:unknown=JSON.parse(raw)
 if(!Array.isArray(parsed))throw Error('Некорректный формат локальной истории.')
 return sanitizeHistory(parsed)
}

export function addHistory(previous:HistoryEntry[],report:unknown):HistoryEntry[]{
 const entry=historyEntry(report)
 if(!entry)throw Error('Нет подходящих результатов для сохранения.')
 return sanitizeHistory([entry,...previous])
}

export function compareHistory(previous:HistoryEntry,current:HistoryEntry){
 const before=new Map(previous.checks.map(c=>[c.id,c]))
 const after=new Map(current.checks.map(c=>[c.id,c]))
 return allowedChecks.flatMap(id=>{
  const a=before.get(id),b=after.get(id)
  if(!a&&!b)return []
  return [{id,before:a?.status,after:b?.status,changed:a?.status!==b?.status,
   durationDelta:a?.duration_ms!==undefined&&b?.duration_ms!==undefined?b.duration_ms-a.duration_ms:undefined}]
 })
}
