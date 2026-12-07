import React, { useCallback, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'
import { AlertsPanel, type AlertState, withoutGmailWarnings } from './Alerts'
import { GmailFixturePanel } from './GmailFixtures'
import { TrustedContacts } from './TrustedContacts'

type Finding = { reason: string; points: number }
type Result = { risk_level: string; findings: Finding[]; recommendation: string; disclaimer: string }
type Permission = 'scanning' | 'processing' | 'retain'
type Permissions = Record<Permission, boolean> & {policy: string; updated: number | null}
type Coverage = { status: string; coverage: string; processed: number; jobs: Record<string, number>; permissions: Permissions; last_sync: number | null; last_processed: number | null; failure_count: number; assessments: {risk_level: string; evidence_ids: string[]; engine_version: string; assessment_status: string; uncertainty_reason: string | null; policy_version: string}[] }
const labels: Record<Permission,string> = {scanning:'Inbox scanning', processing:'Server processing', retain:'Assessment retention'}
const date = (v: number | null) => v === null ? 'Not yet recorded' : new Date(v*1000).toLocaleString()

function App() {
  const [token, setToken] = useState('')
  const [replacementKey, setReplacementKey] = useState('')
  const [message, setMessage] = useState('URGENT! Your account suspended. Click this link and pay with a gift card: https://example.invalid')
  const [result, setResult] = useState<Result | null>(null)
  const [consent, setConsent] = useState<boolean | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [alertData,setAlertData]=useState<AlertState|null>(null)
  const [coverage, setCoverage] = useState<Coverage | null>(null)
  const [scan, setScan] = useState(false)
  const [process, setProcess] = useState(false)
  const [retain, setRetain] = useState(false)
  const inboxRequest = useRef({offset: 0, foreground: false, background: null as AbortController | null})
  const warningRemoval = useRef({pending: false, revision: 0})
  const clearGmailWarnings = useCallback((pending: boolean) => {
    inboxRequest.current.background?.abort()
    warningRemoval.current = {pending, revision: warningRemoval.current.revision + 1}
    setAlertData(withoutGmailWarnings)
  }, [])
  const request = useCallback(async (path: string, method: string, body?: object, signal = AbortSignal.timeout(15000)) => {
    const response = await fetch('/api' + path, { method, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body: body ? JSON.stringify(body) : undefined, cache: 'no-store', signal })
    if (!response.ok) throw new Error(response.status === 401 ? 'Invalid or expired local token.' : response.status === 403 ? 'Consent required.' : 'Request failed. Try again later.')
    return response.json()
  }, [token])
  const readAlertPage = useCallback((offset: number, signal?: AbortSignal): Promise<Pick<AlertState, 'summary' | 'items'>> =>
    request('/alerts/page?limit=10&offset=' + offset, 'GET', undefined, signal), [request])
  const refreshGmailWarnings = useCallback(async (statusSignal: AbortSignal) => {
    const inbox = inboxRequest.current
    if (inbox.foreground || warningRemoval.current.pending) return false
    const controller = new AbortController()
    inbox.background = controller
    const signal = AbortSignal.any([controller.signal, statusSignal, AbortSignal.timeout(4500)])
    try {
      const page = await readAlertPage(inbox.offset, signal)
      if (signal.aborted) return false
      setAlertData(current => current && {...current, ...page})
      return true
    } catch {
      return false
    } finally {
      if (inbox.background === controller) inbox.background = null
    }
  }, [readAlertPage])
  function setOperationLoading(active: boolean) {
    inboxRequest.current.foreground = active
    if (active) inboxRequest.current.background?.abort()
    setLoading(active)
  }
  async function refresh(offset=0) {
    const warningRevision = warningRemoval.current.revision
    const general = await request('/consent', 'GET')
    const current = await request('/simulation', 'GET')
    const page = await readAlertPage(offset)
    const preferences=await request('/alerts/preferences','GET')
    const next = {...page,preferences,offset}
    const warningsChanged = warningRemoval.current.pending || warningRevision !== warningRemoval.current.revision
    inboxRequest.current.offset = offset
    setConsent(general.granted); setCoverage(current);setAlertData(warningsChanged ? withoutGmailWarnings(next) : next)
  }
  async function action(kind: 'grant' | 'revoke' | 'delete' | 'check') {
    setOperationLoading(true); setError(''); setResult(null)
    if (kind === 'revoke' || kind === 'delete') {
      setAlertData(null)
      setConsent(null)
    }
    try {
      if (kind === 'check') setResult(await request('/analyze', 'POST', { text: message }))
      else if (kind === 'delete') { await request('/account', 'DELETE'); setToken(''); setReplacementKey(''); setConsent(null); setMessage(''); setCoverage(null);setAlertData(null); setScan(false); setProcess(false); setRetain(false) }
      else { await request('/consent', 'PUT', { granted: kind === 'grant' }); if (kind === 'revoke') setMessage(''); await refresh() }
    } catch (e) { setError(kind === 'revoke' || kind === 'delete' ? 'Action not confirmed. Refresh server status before retrying.' : e instanceof Error ? e.message : 'Request failed'); setConsent(null); setCoverage(null);setAlertData(null) }
    finally { setOperationLoading(false) }
  }
  async function simulate(kind: string, permission?: Permission) {
    setOperationLoading(true); setError(''); setCoverage(null);setAlertData(null); setResult(null)
    try {
      if (kind === 'connect') {
        const pending = await request('/simulation/authorize', 'POST', {scanning: scan, processing: process, retain})
        await request('/simulation/callback', 'POST', {state: pending.state, approved: true, scope: pending.scope})
        setScan(false); setProcess(false); setRetain(false)
      } else if (kind === 'withdraw') await request('/simulation/permissions/withdraw', 'POST', {permission})
      else if (kind === 'inject') await request('/simulation/inject', 'POST', {fixture: 0})
      else if (kind === 'tick') await request('/simulation/tick', 'POST')
      else if (kind !== 'status') await request('/simulation/control', 'POST', {action: kind})
      await refresh()
    } catch { setConsent(null); setCoverage(null);setAlertData(null); setError('Action not confirmed. Refresh server status before retrying.') }
    finally { setOperationLoading(false) }
  }
  async function alertAction(path:string,method:string,body?:object){
    setOperationLoading(true);setError('');setAlertData(null)
    try{await request(path,method,body);await refresh()}
    catch{setAlertData(null);setCoverage(null);setConsent(null);setError('Alert action not confirmed. Refresh server status.')}
    finally{setOperationLoading(false)}
  }
  async function alertPage(offset:number){
    setOperationLoading(true);setError('');setAlertData(null)
    try{await refresh(offset)}catch{setCoverage(null);setConsent(null);setError('Alert page not confirmed. Refresh server status.')}
    finally{setOperationLoading(false)}
  }
  const connected = coverage?.status === 'active' || coverage?.status === 'paused'
  return <main><h1>ScamSentry</h1><p>Local synthetic-message prototype. Never enter real private communications.</p>
    <section aria-labelledby="account-heading"><h2 id="account-heading">Local account</h2><label htmlFor="token">Local access token</label><input id="token" type="password" autoComplete="off" disabled={loading} value={token} onChange={e => {inboxRequest.current.background?.abort(); setToken(e.target.value); setReplacementKey(''); setConsent(null); setResult(null); setCoverage(null);setAlertData(null); setMessage(''); setScan(false); setProcess(false); setRetain(false); setError('')}} />
    <p>Consent allows transient analysis of synthetic text only. Withdraw consent or delete your local account at any time.</p>
    <button disabled={!token || loading} onClick={() => simulate('status')}>Refresh server status</button>
    <button disabled={!token || loading} onClick={() => action('grant')}>Grant analysis consent</button>
    <button disabled={!token || loading} onClick={() => action('revoke')}>Withdraw analysis consent</button>
    <button disabled={!token || loading} onClick={() => {if (window.confirm('Delete this local account and invalidate its token?')) action('delete')}}>Delete local account</button>
    <p role="status">{consent === true ? 'Analysis consent granted' : consent === false ? 'Analysis consent withdrawn' : 'Analysis consent not confirmed'}</p></section>
    <section aria-labelledby="analysis-heading"><h2 id="analysis-heading">Check a synthetic message</h2><label htmlFor="message">Synthetic message</label><textarea id="message" rows={7} maxLength={10000} disabled={loading} value={message} onChange={e => {setMessage(e.target.value); setResult(null)}} />
    <button disabled={consent !== true || !message.trim() || loading} onClick={() => action('check')}>Check message</button></section>
    <GmailFixturePanel token={token} consent={consent === true} request={request} onWarningRemoval={clearGmailWarnings} onWarningsChanged={refreshGmailWarnings} />
    <section aria-labelledby="mail-heading"><h2 id="mail-heading">Simulated Gmail coverage</h2><p>Fake mailbox only. No Google connection or actual email. Background processing runs locally.</p>
      <p role="status">{loading ? 'Checking server state…' : !coverage ? 'Mailbox permissions and coverage not confirmed. Refresh server status.' : 'Server-confirmed snapshot. Refresh to check for changes.'}</p>
      {coverage && <>
        <h3>Current server permissions</h3>
        <dl>{(Object.keys(labels) as Permission[]).map(p => <React.Fragment key={p}><dt>{labels[p]}</dt><dd>{coverage.permissions[p] ? 'Granted' : 'Not granted'}</dd></React.Fragment>)}</dl>
        <p>Policy: {coverage.permissions.policy}</p>
        {connected && <>
          <p>Withdrawing scanning or processing disconnects the authorization, cancels queued work and removes retained assessments. Withdrawing retention deletes retained assessments but scanning may continue.</p>
          {(Object.keys(labels) as Permission[]).map(p => <button key={p} disabled={loading || !coverage.permissions[p]} onClick={() => simulate('withdraw',p)}>Withdraw {labels[p].toLowerCase()}</button>)}
          <button disabled={loading || coverage.status !== 'active'} onClick={() => simulate('pause')}>Pause scanning</button>
          <button disabled={loading || coverage.status !== 'paused'} onClick={() => simulate('resume')}>Resume scanning</button>
          <button disabled={loading} onClick={() => simulate('disconnect')}>Disconnect mailbox</button>
        </>}
        {!connected && <fieldset disabled={loading || consent !== true}><legend>New simulated authorization (not active until confirmed)</legend>
          <label><input type="checkbox" checked={scan} onChange={e => setScan(e.target.checked)}/> Allow synthetic Inbox scanning</label>
          <label><input type="checkbox" checked={process} onChange={e => setProcess(e.target.checked)}/> Allow synthetic server processing</label>
          <label><input type="checkbox" checked={retain} onChange={e => setRetain(e.target.checked)}/> Retain minimal synthetic assessments</label>
          <button disabled={!scan || !process} onClick={() => simulate('connect')}>Authorize simulated mailbox</button>
        </fieldset>}
        <h3>Coverage and processing</h3>
        <p>Connection: {coverage.status}. Coverage: {coverage.coverage.replaceAll('_',' ')}. Processed: {coverage.processed}.</p>
        {coverage.coverage === 'gap' && <p role="alert">Coverage gap: some eligible messages may not have been assessed. Do not rely on ScamSentry for these messages.</p>}
        <p>Last synchronization: {date(coverage.last_sync)}. Last assessment: {date(coverage.last_processed)}. Terminal failures: {coverage.failure_count}.</p>
        <p>Jobs: {Object.entries(coverage.jobs).map(([k,v]) => k + ': ' + v).join(', ') || 'None'}</p>
        <button disabled={loading || coverage.status !== 'active'} onClick={() => simulate('inject')}>Add synthetic fixture</button>
        <button disabled={loading || coverage.status !== 'active'} onClick={() => simulate('tick')}>Process simulated Inbox</button>
        <h3>Retained assessments</h3>
        {coverage.assessments.length ? <ul>{coverage.assessments.map((a,i) => <li key={i}>{a.risk_level}: {a.evidence_ids.join(', ') || 'No evidence IDs'}; detector {a.engine_version || 'unknown'}; {a.assessment_status || 'unknown'}</li>)}</ul> : <p>No retained assessments.</p>}
      </>}
    </section>
    <AlertsPanel key={'alerts:' + token} data={alertData} loading={loading} enabled={coverage?.status==='active'&&coverage.permissions.retain&&consent===true} act={alertAction} changePage={alertPage}/>
    {replacementKey && <section aria-labelledby="new-key-heading">
      <h2 id="new-key-heading">New local keys</h2>
      <p>The current access token has been updated. Record both new keys securely before you leave this page.</p>
      <p>Access token <code className="contact-code">{token}</code></p>
      <p>Separate confirmation key <code className="contact-code">{replacementKey}</code></p>
      <button onClick={() => setReplacementKey('')}>Hide new keys</button>
    </section>}
    <TrustedContacts key={'contacts:' + token} token={token} alerts={alertData?.items ?? []} onRotate={(bearer, key) => {
      inboxRequest.current.background?.abort(); setToken(bearer); setReplacementKey(key); setConsent(null); setCoverage(null); setAlertData(null); setResult(null); setMessage('')
    }}/>
    {error && <p role="alert">{error}</p>}
    {result && <section aria-live="polite" aria-labelledby="result-heading"><h2 id="result-heading">{result.risk_level === 'unable' ? 'Unable to assess' : 'Risk: ' + result.risk_level.toUpperCase()}</h2><p>{result.recommendation}</p><h3>Warning signs</h3>{result.findings.length ? <ul>{result.findings.map(f => <li key={f.reason}>{f.reason}</li>)}</ul> : <p>No strong warning signs found.</p>}<p>{result.disclaimer}</p></section>}</main>
}
createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>)
