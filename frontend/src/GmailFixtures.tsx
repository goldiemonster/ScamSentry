import { useEffect, useRef, useState } from 'react'

type Request = (path: string, method: string, body?: object, signal?: AbortSignal) => Promise<unknown>
type Snapshot = {
  connected: boolean
  retention: boolean
  warning_consent: boolean
  warning_count: number
  recovery_required: boolean
  recovery_ticket: string | null
  coverage_gap: boolean
  sync_pending: boolean
  jobs: Record<string, number>
  assessments: { message_id: string; risk_level: string }[]
}

const mailboxPath = '/simulation/gmail'
const refreshInterval = 3000
const riskLabels: Record<string, string> = {
  high: 'High risk', medium: 'Medium risk', low: 'Low concern', unable: 'Unable to assess',
}

type WarningCallbacks = {
  onWarningRemoval: (pending: boolean) => void
  onWarningsChanged: (signal: AbortSignal) => Promise<boolean>
}

function GmailFixtureControls({request, onWarningRemoval, onWarningsChanged}: WarningCallbacks & {request: Request}) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [scanning, setScanning] = useState(false)
  const [processing, setProcessing] = useState(false)
  const [fixture, setFixture] = useState(0)
  const [busy, setBusy] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const [statusFailed, setStatusFailed] = useState(false)
  const [actionFailed, setActionFailed] = useState(false)
  const [notice, setNotice] = useState('')
  const statusRequest = useRef<AbortController | null>(null)
  const actionRequest = useRef<AbortController | null>(null)
  const removingWarnings = useRef(false)
  const inboxState = useRef<string | null>(null)

  useEffect(() => () => {
    actionRequest.current?.abort()
    if (removingWarnings.current) onWarningRemoval(false)
  }, [onWarningRemoval])

  useEffect(() => {
    if (busy) return
    let timer: number | undefined

    async function load() {
      if (document.hidden) return
      statusRequest.current?.abort()
      const controller = new AbortController()
      statusRequest.current = controller
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(4500)])
        const next = await request(mailboxPath, 'GET', undefined, signal) as Snapshot
        if (controller.signal.aborted) return
        setSnapshot(next)
        setStatusFailed(false)
        // Every new warning commits with an assessment. The count also catches expiry.
        const state = next.warning_consent ? `${next.jobs.assessed ?? 0}:${next.warning_count}` : 'off'
        if (state !== inboxState.current) {
          if (!next.warning_consent) onWarningRemoval(false)
          if (await onWarningsChanged(controller.signal) && !controller.signal.aborted) {
            inboxState.current = state
          }
        }
        if (!controller.signal.aborted && next.connected) timer = window.setTimeout(load, refreshInterval)
      } catch {
        if (!controller.signal.aborted) {
          inboxState.current = null
          setSnapshot(null)
          setStatusFailed(true)
        }
      }
    }

    function stop() {
      window.clearTimeout(timer)
      statusRequest.current?.abort()
    }

    function visibilityChanged() {
      stop()
      if (document.hidden) {
        inboxState.current = null
        setSnapshot(null)
      }
      else void load()
    }

    void load()
    document.addEventListener('visibilitychange', visibilityChanged)
    return () => {
      stop()
      document.removeEventListener('visibilitychange', visibilityChanged)
    }
  }, [request, busy, refresh, onWarningRemoval, onWarningsChanged])

  async function change(path: string, method: string, body?: object, clear?: 'summaries' | 'warnings') {
    statusRequest.current?.abort()
    const controller = new AbortController()
    actionRequest.current = controller
    setBusy(true)
    setActionFailed(false)
    setNotice('')
    if (clear) {
      inboxState.current = null
      removingWarnings.current = true
      onWarningRemoval(true)
      if (clear === 'summaries') setSnapshot(current => current && {...current, assessments: []})
    }
    try {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10000)])
      await request(mailboxPath + path, method, body, signal)
      if (controller.signal.aborted) return
      if (path === '/connect') {
        setScanning(false)
        setProcessing(false)
      }
      if (path === '/inject') setNotice('Fixture added for background assessment.')
    } catch {
      if (!controller.signal.aborted) {
        setSnapshot(null)
        setActionFailed(true)
      }
    } finally {
      if (!controller.signal.aborted) {
        if (clear) {
          removingWarnings.current = false
          onWarningRemoval(false)
        }
        setBusy(false)
      }
    }
  }

  function refreshStatus() {
    statusRequest.current?.abort()
    setActionFailed(false)
    setRefresh(current => current + 1)
  }

  const jobs = snapshot?.jobs ?? {}
  const waiting = (jobs.staged ?? 0) + (jobs.pending ?? 0) + (jobs.leased ?? 0)

  return <>
    <p role="status">{snapshot ? (snapshot.connected ? 'Gmail fixture mailbox connected.' : 'Gmail fixture mailbox disconnected.')
      : statusFailed ? 'Gmail fixture status unavailable.' : 'Checking Gmail fixture status…'}</p>
    <button disabled={busy} onClick={refreshStatus}>Refresh Gmail fixture status</button>
    {(statusFailed || actionFailed) && <p role="alert">{actionFailed
      ? 'Gmail fixture action could not be confirmed. Refresh its status before retrying.'
      : 'Gmail fixture state could not be confirmed. Refresh its status to try again.'}</p>}

    {snapshot && (snapshot.connected ? <>
      <h3>Processing</h3>
      <p role="status">{waiting} queued or in progress. {jobs.assessed ?? 0} assessed. {jobs.skipped ?? 0} skipped. {jobs.failed ?? 0} failed.</p>
      {snapshot.sync_pending && !snapshot.recovery_required && <p>Inbox changes are waiting to be synchronized.</p>}
      {snapshot.recovery_ticket ? <>
        <p role="alert">The Gmail fixture checkpoint expired. Scanning for new practice messages is paused.</p>
        <p id="gmail-recovery-help">Resume at the newest practice message. Messages missed during the gap will be skipped. Saved assessments stay available.</p>
        <button disabled={busy} aria-describedby="gmail-recovery-help"
          onClick={() => void change('/recover', 'POST', {ticket: snapshot.recovery_ticket})}>
          Resume Gmail fixture scanning
        </button>
      </> : snapshot.coverage_gap && <p role="status">Gmail fixture coverage gap. Some practice messages may have gone unchecked before scanning resumed.</p>}
      <label htmlFor="gmail-fixture-choice">Practice message</label>
      <select id="gmail-fixture-choice" disabled={busy} value={fixture} onChange={event => setFixture(Number(event.target.value))}>
        <option value={0}>Family member asks for money</option>
        <option value={1}>Scheduled computer repair completed</option>
        <option value={2}>Reminder to keep verification codes private</option>
      </select>
      <div><button disabled={busy} onClick={() => void change('/inject', 'POST', {fixture})}>Add Gmail practice message</button></div>
      <p role="status">{notice}</p>

      <h3>Saved assessments</h3>
      <p role="status">Summary retention is {snapshot.retention ? 'on' : 'off'}.</p>
      <p>Saving applies to new practice messages. Turning it off deletes saved summaries and their warnings.</p>
      <button disabled={busy} onClick={() => void change('/retention', 'PUT', {granted: !snapshot.retention}, snapshot.retention ? 'summaries' : undefined)}>
        {snapshot.retention ? 'Withdraw Gmail summary retention' : 'Enable Gmail summary retention'}
      </button>
      {snapshot.retention && snapshot.assessments.length ? <ul>{snapshot.assessments.map(assessment => <li key={assessment.message_id}>
        <strong>{riskLabels[assessment.risk_level] ?? 'Assessment available'}</strong> · {assessment.message_id.replace(/^fixture-(\d+)$/, 'Practice message $1')}
      </li>)}</ul> : <p>No saved Gmail assessments.</p>}

      <h3>Gmail fixture warnings</h3>
      <p role="status">Gmail fixture warnings are {snapshot.warning_consent ? 'on' : 'off'}.</p>
      <p id="gmail-warning-consent-help">
        Warnings for new practice messages appear in Personal alerts. Withdrawing warnings deletes them and keeps saved assessments.
        {!snapshot.retention && ' Enable Gmail summary retention first.'}
      </p>
      <button disabled={busy || !snapshot.retention} aria-describedby="gmail-warning-consent-help"
        onClick={() => void change('/warning-consent', 'PUT', {granted: !snapshot.warning_consent}, snapshot.warning_consent ? 'warnings' : undefined)}>
        {snapshot.warning_consent ? 'Withdraw Gmail fixture warnings' : 'Enable Gmail fixture warnings'}
      </button>
      <div><button disabled={busy} onClick={() => void change('', 'DELETE', undefined, 'summaries')}>Disconnect Gmail fixture mailbox</button></div>
    </> : <fieldset disabled={busy}>
      <legend>Mailbox permissions</legend>
      <label><input type="checkbox" checked={scanning} onChange={event => setScanning(event.target.checked)} />Allow fixture Inbox scanning</label>
      <label><input type="checkbox" checked={processing} onChange={event => setProcessing(event.target.checked)} />Allow local fixture analysis</label>
      <button disabled={!scanning || !processing} onClick={() => void change('/connect', 'POST', {scanning, processing})}>Connect Gmail fixture mailbox</button>
    </fieldset>)}
  </>
}

export function GmailFixturePanel({token, consent, request, onWarningRemoval, onWarningsChanged}: WarningCallbacks & {
  token: string; consent: boolean; request: Request
}) {
  return <section aria-labelledby="gmail-fixture-heading">
    <h2 id="gmail-fixture-heading">Gmail fixture mailbox</h2>
    <p>Built-in practice messages are processed locally.</p>
    {consent ? <GmailFixtureControls key={token} request={request} onWarningRemoval={onWarningRemoval} onWarningsChanged={onWarningsChanged} /> : <p>Grant local analysis consent to use this mailbox.</p>}
  </section>
}
