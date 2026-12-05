import React, { useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'

type Finding = { reason: string; points: number }
type Result = { risk_score: number; risk_level: string; findings: Finding[]; recommendation: string; disclaimer: string }
function App() {
  const [token, setToken] = useState('')
  const [message, setMessage] = useState('URGENT! Your account suspended. Click this link and pay with a gift card: https://example.invalid')
  const [result, setResult] = useState<Result | null>(null)
  const [consent, setConsent] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  async function request(path: string, method: string, body?: object) {
    const response = await fetch('/api' + path, { method, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body: body ? JSON.stringify(body) : undefined, cache: 'no-store', signal: AbortSignal.timeout(15000) })
    if (!response.ok) throw new Error(response.status === 401 ? 'Invalid or expired local token.' : response.status === 403 ? 'Consent required.' : 'Request failed. Try again later.')
    return response.json()
  }
  async function action(kind: 'grant' | 'revoke' | 'delete' | 'check') {
    setLoading(true); setError(''); setResult(null)
    try {
      if (kind === 'check') setResult(await request('/analyze', 'POST', { text: message }))
      else if (kind === 'delete') { await request('/account', 'DELETE'); setToken(''); setConsent(false); setMessage('') }
      else { const data = await request('/consent', 'PUT', { granted: kind === 'grant' }); setConsent(data.granted); if (kind === 'revoke') setMessage('') }
    } catch (e) { setError(kind === 'revoke' || kind === 'delete' ? 'Action not confirmed. Retry to verify the server state.' : e instanceof Error ? e.message : 'Request failed'); setConsent(false) }
    finally { setLoading(false) }
  }
  return <main><h1>ScamSentry</h1><p>Local synthetic-message prototype. Never enter real private communications.</p>
    <section><label htmlFor="token">Local access token</label><input id="token" type="password" autoComplete="off" disabled={loading} value={token} onChange={e => {setToken(e.target.value); setConsent(false); setResult(null)}} />
    <p>Consent allows transient analysis of synthetic text only. No message history is stored. Withdraw consent or delete your local account at any time.</p>
    <button disabled={!token || loading} onClick={() => action('grant')}>Grant analysis consent</button>
    <button disabled={!token || loading} onClick={() => action('revoke')}>Withdraw consent</button>
    <button disabled={!token || loading} onClick={() => {if (window.confirm('Delete this local account and invalidate its token?')) action('delete')}}>Delete local account</button>
    <p aria-live="polite">{consent ? 'Consent granted' : 'Consent not confirmed'}</p></section>
    <section><label htmlFor="message">Synthetic message</label><textarea id="message" rows={7} maxLength={10000} disabled={loading} value={message} onChange={e => {setMessage(e.target.value); setResult(null)}} />
    <button disabled={!consent || !message.trim() || loading} onClick={() => action('check')}>{loading ? 'Working…' : 'Check message'}</button></section>
    {error && <p role="alert">{error}</p>}
    {result && <section aria-live="polite"><h2>{result.risk_level === 'unable' ? 'Unable to assess' : 'Risk: ' + result.risk_level.toUpperCase()}</h2><p>{result.recommendation}</p><h3>Warning signs</h3>{result.findings.length ? <ul>{result.findings.map(f => <li key={f.reason}>{f.reason}</li>)}</ul> : <p>No strong warning signs found.</p>}<p>{result.disclaimer}</p></section>}</main>
}
createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>)
