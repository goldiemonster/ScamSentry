import { useState } from 'react'
type Preferences = {timezone:string;quiet_enabled:boolean;quiet_start:string;quiet_end:string;digest:string;override_high:boolean}
export type AlertItem = {id:string;source?:'gmail_fixture';priority:string;title:string;guidance:string;disclaimer:string;recovery:string;created:number;acknowledged:number|null;feedback:string|null;delivery_status:string;reminder_count:number;batch:string|null;scheduled:number|null}
export type AlertState = {summary:{permission:{granted:boolean};effective:boolean;legacy_effective:boolean;gmail_fixture:{effective:boolean;total:number;unread:number};unread:number;total:number;pending:number;prompts:number;failures:number;overflow:number;expired:number};items:AlertItem[];preferences:Preferences;offset:number}
const priority:Record<string,string> = {P0:'High risk',P1:'Priority review',P2:'Review',P3:'Unable to assess'}

export function withoutGmailWarnings(data: AlertState | null): AlertState | null {
  if (!data) return data
  const {summary} = data
  return {
    ...data,
    items: data.items.filter(item => item.source !== 'gmail_fixture'),
    summary: {
      ...summary,
      effective: summary.legacy_effective,
      total: summary.total - summary.gmail_fixture.total,
      unread: summary.unread - summary.gmail_fixture.unread,
      gmail_fixture: {effective: false, total: 0, unread: 0},
    },
  }
}

export function AlertsPanel({data,loading,enabled,act,changePage}:{data:AlertState|null;loading:boolean;enabled:boolean;act:(path:string,method:string,body?:object)=>void;changePage:(offset:number)=>void}){
  const [expanded,setExpanded]=useState<string|null>(null)
  const [prefs,setPrefs]=useState<Preferences|null>(null)
  const p=prefs||data?.preferences
  return <section aria-labelledby="alerts-heading"><h2 id="alerts-heading">Personal alerts</h2>
    <p>Local simulation only. No external messages are sent. Warnings are not proof of fraud.</p>
    {!data ? <p role="status">Alert permissions and inbox not confirmed. Refresh server status.</p> : <>
      <p role="status">Personal alert permission: {data.summary.permission.granted?'Granted':'Not granted'}. {data.summary.legacy_effective?'Original simulator alerts available.':'Original simulator alerts unavailable.'}</p>
      <p>Original simulator alerts require scanning, processing and assessment retention. Withdrawing personal alerts deletes the original simulator’s alert history.</p>
      <button disabled={loading||(!enabled&&!data.summary.permission.granted)} onClick={()=>{setExpanded(null);setPrefs(null);act('/alerts/consent','PUT',{granted:!data.summary.permission.granted})}}>{data.summary.permission.granted?'Withdraw personal alerts':'Enable personal alerts'}</button>
      <button disabled={loading} onClick={()=>changePage(data.offset)}>Refresh personal alerts</button>
      {data.summary.effective && <>
        <p role="status">{data.summary.unread} unacknowledged warnings and review entries.</p>
        {data.summary.legacy_effective && <>
          <p>Original simulator: {data.summary.pending} simulated prompts pending. {data.summary.prompts} delivered prompt groups.</p>
          {(data.summary.failures+data.summary.overflow+data.summary.expired)>0&&<p role="alert">Alert delivery degraded. Some prompts failed, expired or exceeded capacity. Check your mailbox independently.</p>}
        </>}
        <div aria-label="Alert inbox">{data.items.map(a=><article key={a.id} className="alert-item"><h3>{priority[a.priority]}: {a.title}</h3><p>{a.guidance}</p>
          {a.source==='gmail_fixture' ? <p>Gmail fixture · Inbox only. {a.acknowledged!==null?'Acknowledged':'Not acknowledged'}</p> : <>
            {a.batch && <p>{a.batch.startsWith('digest:')?'Digest group: '+new Date(Number(a.batch.split(':')[1])*60000).toLocaleString():'Similar high-risk warnings grouped for prompts.'}</p>}
            <p>Prompt: {a.delivery_status}. {a.acknowledged!==null?'Acknowledged':'Not acknowledged'}</p>
          </>}
          <button aria-expanded={expanded===a.id} onClick={()=>setExpanded(expanded===a.id?null:a.id)}>{expanded===a.id?'Hide verification details':'Review verification details'}</button>
          {expanded===a.id&&<div><p>{a.disclaimer}</p><p>{a.recovery}</p>{a.source!=='gmail_fixture' && <><p>{a.feedback?'Your reported outcome: '+a.feedback.replaceAll('_',' '):'No reported outcome.'}</p>
            <button disabled={loading} onClick={()=>act('/alerts/'+a.id+'/feedback','POST',{value:'suspicious'})}>I still think this may be a scam</button>
            <button disabled={loading} onClick={()=>act('/alerts/'+a.id+'/feedback','POST',{value:'verified_by_user'})}>I independently verified the request</button>
            <button disabled={loading} onClick={()=>act('/alerts/'+a.id+'/feedback','POST',{value:'dismissed'})}>Dismiss without confirming safety</button>
          </>}</div>}
          <button disabled={loading||a.acknowledged!==null} onClick={()=>act('/alerts/'+a.id+'/acknowledge','POST')}>I understand the warning</button>
          {a.source!=='gmail_fixture' && <button disabled={loading||!enabled||a.acknowledged!==null||a.reminder_count>=3} onClick={()=>act('/alerts/'+a.id+'/remind','POST',{minutes:60})}>Remind me in one hour</button>}
          {a.reminder_count>0&&<p>Reminder prompts: {a.reminder_count}</p>}
        </article>)}</div>
        {!data.items.length&&<p>No personal alerts yet.</p>}
        <button disabled={data.offset===0||loading} onClick={()=>changePage(Math.max(0,data.offset-10))}>Previous warnings</button>
        <button disabled={loading||data.offset+10>=data.summary.total} onClick={()=>changePage(data.offset+10)}>Next warnings</button>
      </>}
      {p&&<fieldset disabled={loading}><legend>Simulated notification preferences</legend>
        <p>Save changes to update the server. Inbox entries remain visible during quiet hours.</p>
        <label htmlFor="alert-zone">Timezone (IANA name)</label><input id="alert-zone" value={p.timezone} onChange={e=>setPrefs({...p,timezone:e.target.value})}/>
        <label><input type="checkbox" checked={p.quiet_enabled} onChange={e=>setPrefs({...p,quiet_enabled:e.target.checked})}/> Quiet hours enabled</label>
        <label htmlFor="quiet-start">Quiet hours start</label><input type="time" id="quiet-start" value={p.quiet_start} onChange={e=>setPrefs({...p,quiet_start:e.target.value})}/>
        <label htmlFor="quiet-end">Quiet hours end</label><input type="time" id="quiet-end" value={p.quiet_end} onChange={e=>setPrefs({...p,quiet_end:e.target.value})}/>
        <label htmlFor="digest">Review digest</label><select id="digest" value={p.digest} onChange={e=>setPrefs({...p,digest:e.target.value})}><option value="twice">9 AM and 6 PM</option><option value="once">9 AM</option><option value="manual">Manual review</option></select>
        <label><input type="checkbox" checked={p.override_high} onChange={e=>setPrefs({...p,override_high:e.target.checked})}/> Allow high-risk prompts during quiet hours</label>
        <button onClick={()=>{act('/alerts/preferences','PUT',p);setPrefs(null)}}>Save notification preferences</button>
      </fieldset>}
    </>}
  </section>
}
