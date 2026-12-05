import React, { useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'

type Finding = { reason: string; points: number }
type Result = { risk_score: number; risk_level: string; findings: Finding[]; recommendation: string; disclaimer: string }
type Coverage = { status: string; coverage: string; processed: number; jobs: Record<string, number>; assessments: {risk_level: string; evidence_ids: string[]}[] }
function App() {
  const [token, setToken] = useState('')
  const [message, setMessage] = useState('URGENT! Your account suspended. Click this link and pay with a gift card: https://example.invalid')
  const [result, setResult] = useState<Result | null>(null)
  const [consent, setConsent] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [coverage, setCoverage] = useState<Coverage | null>(null)
  const [scan, setScan] = useState(false)
  const [process, setProcess] = useState(false)
  const [retain, setRetain] = useState(false)
  async function request(path: string, method: string, body?: object) {
    const response = await fetch('/api' + path, { method, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body: body ? JSON.stringify(body) : undefined, cache: 'no-store', signal: AbortSignal.timeout(15000) })
    if (!response.ok) throw new Error(response.status === 401 ? 'Invalid or expired local token.' : response.status === 403 ? 'Consent required.' : 'Request failed. Try again later.')
    return response.json()
  }
  async function action(kind: 'grant' | 'revoke' | 'delete' | 'check') {
    setLoading(true); setError(''); setResult(null); setCoverage(null)
    try {
      if (kind === 'check') setResult(await request('/analyze', 'POST', { text: message }))
      else if (kind === 'delete') { await request('/account', 'DELETE'); setToken(''); setConsent(false); setMessage('') }
      else { const data = await request('/consent', 'PUT', { granted: kind === 'grant' }); setConsent(data.granted); if (kind === 'revoke') setMessage('') }
    } catch (e) { setError(kind === 'revoke' || kind === 'delete' ? 'Action not confirmed. Retry to verify the server state.' : e instanceof Error ? e.message : 'Request failed'); setConsent(false) }
    finally { setLoading(false) }
  }
  async function simulate(kind: string) {
    setLoading(true); setError(''); setCoverage(null)
    try {
      if (kind === 'connect') {
        const pending = await request('/simulation/authorize', 'POST', {scanning: scan, processing: process, retain})
        await request('/simulation/callback', 'POST', {state: pending.state, approved: true, scope: pending.scope})
      } else if (kind === 'inject') await request('/simulation/inject', 'POST', {fixture: 0})
      else if (kind === 'tick') await request('/simulation/tick', 'POST')
      else if (kind !== 'status') await request('/simulation/control', 'POST', {action: kind})
      setCoverage(await request('/simulation', 'GET'))
    } catch { setError('Simulation action not confirmed. Refresh status before retrying.') }
    finally { setLoading(false) }
  }
  return <main><h1>ScamSentry</h1><p>Local synthetic-message prototype. Never enter real private communications.</p>
    <section><label htmlFor="token">Local access token</label><input id="token" type="password" autoComplete="off" disabled={loading} value={token} onChange={e => {setToken(e.target.value); setConsent(false); setResult(null); setCoverage(null); setScan(false); setProcess(false); setRetain(false)}} />
    <p>Consent allows transient analysis of synthetic text only. No message history is stored. Withdraw consent or delete your local account at any time.</p>
    <button disabled={!token || loading} onClick={() => action('grant')}>Grant analysis consent</button>
    <button disabled={!token || loading} onClick={() => action('revoke')}>Withdraw consent</button>
    <button disabled={!token || loading} onClick={() => {if (window.confirm('Delete this local account and invalidate its token?')) action('delete')}}>Delete local account</button>
    <p aria-live="polite">{consent ? 'Consent granted' : 'Consent not confirmed'}</p></section>
    <section><label htmlFor="message">Synthetic message</label><textarea id="message" rows={7} maxLength={10000} disabled={loading} value={message} onChange={e => {setMessage(e.target.value); setResult(null)}} />
    <button disabled={!consent || !message.trim() || loading} onClick={() => action('check')}>{loading ? 'Working…' : 'Check message'}</button></section>
    <section><h2>Simulated Gmail coverage</h2><p>Fake mailbox only. No Google connection or actual email. Background processing runs locally; Process simulated Inbox triggers an additional bounded cycle. Refresh coverage to see results.</p>
      <label><input type="checkbox" checked={scan} disabled={loading} onChange={e => setScan(e.target.checked)}/> Allow synthetic Inbox scanning</label>
      <label><input type="checkbox" checked={process} disabled={loading} onChange={e => setProcess(e.target.checked)}/> Allow synthetic server processing</label>
      <label><input type="checkbox" checked={retain} disabled={loading} onChange={e => setRetain(e.target.checked)}/> Retain minimal synthetic assessments</label>
      <button disabled={!consent || !scan || !process || loading} onClick={() => simulate('connect')}>Authorize simulated mailbox</button>
      {['status','inject','tick','pause','resume','disconnect'].map(k => <button key={k} disabled={!token || loading} onClick={() => simulate(k)}>{k === 'tick' ? 'Process simulated Inbox' : k === 'inject' ? 'Add synthetic fixture' : k === 'status' ? 'Refresh coverage' : k}</button>)}
      {coverage && <div aria-live="polite"><p>Connection: {coverage.status}. Coverage: {coverage.coverage}. Processed: {coverage.processed}.</p>
      <p>Jobs: {Object.entries(coverage.jobs).map(([k,v]) => k + ': ' + v).join(', ') || 'None'}</p>
      <ul>{coverage.assessments.map((a,i) => <li key={i}>{a.risk_level}: {a.evidence_ids.join(', ') || 'No evidence IDs'}</li>)}</ul></div>}
    </section>
    {error && <p role="alert">{error}</p>}
    {result && <section aria-live="polite"><h2>{result.risk_level === 'unable' ? 'Unable to assess' : 'Risk: ' + result.risk_level.toUpperCase()}</h2><p>{result.recommendation}</p><h3>Warning signs</h3>{result.findings.length ? <ul>{result.findings.map(f => <li key={f.reason}>{f.reason}</li>)}</ul> : <p>No strong warning signs found.</p>}<p>{result.disclaimer}</p></section>}</main>
}
createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>)
