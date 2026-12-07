import React, {useEffect, useRef, useState} from 'react'

type Link = {id: string; state: string; automatic_after?: number | null; owner_alias?: string; recipient_alias?: string}
type Overview = {address: string; alias: string; sharing: 'disabled' | 'enabled' | 'suspended'; outgoing: Link[]; incoming: Link[]}
type Preview = {owner_alias: string; priority: string; time_bucket: string; guidance_code: string}
type Warning = Preview & {id: string; acknowledged: boolean}
type Invitation = {token: string; phrase: string}
type Audit = {event: string; recorded: number}

const endpoint = '/trusted-contacts'
const keyPattern = '^[A-Za-z0-9_-]{43}$'

async function contactRequest<T>(token: string, path: string, method = 'GET', body?: object, signal?: AbortSignal) {
  const response = await fetch('/api' + endpoint + path, {
    method, headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + token},
    body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store',
    signal: signal ?? AbortSignal.timeout(8000),
  })
  if (!response.ok) {
    if (response.status === 401) throw new Error('Use your current local access token.')
    if (response.status === 403) throw new Error('Sharing authorization is required. Check the separate confirmation key and sharing status.')
    if (response.status === 404) throw new Error('This trusted contact item is unavailable.')
    if (response.status === 409) throw new Error('This change is no longer available. Refresh trusted contacts and check its status.')
    throw new Error('Trusted contact action could not be confirmed.')
  }
  return response.json() as Promise<T>
}

function useInbox(token: string) {
  const [warnings, setWarnings] = useState<Warning[] | null>(null)
  useEffect(() => {
    if (!new RegExp(keyPattern).test(token)) return
    let active = true
    let pending: AbortController | undefined
    let expiry: ReturnType<typeof setTimeout> | undefined
    const clear = () => {
      pending?.abort()
      pending = undefined
      clearTimeout(expiry)
      setWarnings(null)
    }
    async function refresh() {
      if (document.hidden || pending) return
      const request = new AbortController()
      pending = request
      const started = performance.now()
      const deadline = setTimeout(() => request.abort(), 1250)
      try {
        const next = await contactRequest<Warning[]>(token, '/inbox', 'GET', undefined, request.signal)
        if (!active || pending !== request || document.hidden) return
        clearTimeout(expiry)
        setWarnings(next)
        expiry = setTimeout(() => setWarnings(null), Math.max(0, 4750 - (performance.now() - started)))
      } catch {
        if (active && pending === request) clear()
      } finally {
        clearTimeout(deadline)
        if (pending === request) pending = undefined
      }
    }
    function visibility() {
      clear()
      if (!document.hidden) void refresh()
    }
    void refresh()
    const timer = setInterval(refresh, 2700)
    document.addEventListener('visibilitychange', visibility)
    window.addEventListener('pagehide', clear)
    window.addEventListener('pageshow', visibility)
    return () => {
      active = false
      pending?.abort()
      clearTimeout(expiry)
      clearInterval(timer)
      document.removeEventListener('visibilitychange', visibility)
      window.removeEventListener('pagehide', clear)
      window.removeEventListener('pageshow', visibility)
    }
  }, [token])
  return warnings
}

function WarningSummary({warning}: {warning: Preview}) {
  return <><p>{warning.owner_alias} may need help. Warning day (UTC) {warning.time_bucket}.</p>
    <p>Check in privately using a number you already know. A warning is a reason to check in. Fraud has not been confirmed.</p></>
}

export function TrustedContacts({token, alerts, onRotate}: {
  token: string; alerts: {id: string; priority: string; title: string; source?: string}[]; onRotate: (bearer: string, secret: string) => void
}) {
  const [overview, setOverview] = useState<Overview | null>(null)
  const [secret, setSecret] = useState('')
  const [recipient, setRecipient] = useState('')
  const [invite, setInvite] = useState<Invitation | null>(null)
  const [inviteToken, setInviteToken] = useState('')
  const [phrase, setPhrase] = useState('')
  const [tz, setZone] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC')
  const [alert, setAlert] = useState('')
  const [preview, setPreview] = useState<{link: string; alert: string; warning: Preview} | null>(null)
  const [audit, setAudit] = useState<Audit[] | null>(null)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const inviteTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const warnings = useInbox(token)
  const ready = new RegExp(keyPattern).test(token)
  const refresh = () => contactRequest<Overview>(token, '').then(setOverview)
  useEffect(() => () => clearTimeout(inviteTimer.current), [])

  function run(callback: () => Promise<void | string>, success: string) {
    setBusy(true); setError(''); setNotice('')
    void callback().then(message => setNotice(message || success)).catch(e => setError(e.message)).finally(() => setBusy(false))
  }
  async function challenge(action: string, target: string) {
    if (!new RegExp(keyPattern).test(secret)) throw new Error('Enter the separate confirmation key first.')
    const supplied = secret
    setSecret('')
    const result = await contactRequest<{challenge: string}>(token, '/challenge', 'POST', {action, target, secret: supplied})
    return result.challenge
  }
  function change(action: string, path: string, target: string, message: string, body: object = {}, method = 'POST') {
    run(async () => {
      await contactRequest(token, path, method, {...body, challenge: await challenge(action, target)})
      setPreview(null)
      await refresh()
    }, message)
  }
  function reduce(path: string, message: string, method = 'POST', body?: object) {
    run(async () => {
      await contactRequest(token, path, method, body)
      setPreview(null)
      await refresh()
    }, message)
  }
  const shareable = alerts.filter(item => item.priority === 'P0' && item.source === undefined)
  const currentPreview = overview?.sharing === 'enabled' && shareable.some(item => item.id === preview?.alert)
    ? preview : null
  return <section aria-labelledby="contact-heading">
    <h2 id="contact-heading">Trusted contacts</h2>
    <p>Share a brief synthetic warning with someone you choose. They can check in and mark it received. Your contacts have no access to your mailbox or account controls.</p>
    <button disabled={!ready || busy} onClick={() => run(refresh, 'Trusted contacts refreshed.')}>Refresh trusted contacts</button>
    <button disabled={!ready} onClick={() => reduce('/suspend', 'Sharing stopped for all contacts.')}>Stop all sharing now</button>
    <p>Stopping sharing removes access here. A contact may already have seen or copied a warning.</p>
    {overview && <>
      <p>Sharing is {overview.sharing}. Your contact label is {overview.alias}. Your contact address is <code className="contact-code">{overview.address}</code>.</p>
      <label htmlFor="contact-key">Separate confirmation key</label>
      <input id="contact-key" value={secret} type="password" autoComplete="off" spellCheck={false} maxLength={43} onChange={event => setSecret(event.target.value)}/>
      <p>Use the key supplied separately by the local operator when you approve a change. You can stop sharing without it.</p>
      <button disabled={busy || overview.sharing !== 'disabled'} onClick={() => change('enable', '/enable', overview.address, 'Sharing enabled. Automatic sharing requires separate approval.')}>Enable trusted contact sharing</button>
      <button disabled={busy || overview.sharing !== 'suspended'} onClick={() => change('resume', '/resume', overview.address, 'Sharing resumed. Automatic sharing requires separate approval.')}>Resume trusted contact sharing</button>
      <h3>Invite someone</h3>
      <label htmlFor="contact-address">Recipient contact address</label>
      <input id="contact-address" value={recipient} autoComplete="off" spellCheck={false} maxLength={32} onChange={event => setRecipient(event.target.value)}/>
      <button disabled={busy || !/^[a-f0-9]{32}$/.test(recipient)} onClick={() => run(async () => {
        setInvite(null)
        const result = await contactRequest<Invitation>(token, '/invitations', 'POST', {recipient, challenge: await challenge('invite', recipient)})
        setInvite(result); setRecipient('')
        clearTimeout(inviteTimer.current)
        inviteTimer.current = setTimeout(() => setInvite(null), 900000)
        await refresh()
      }, 'Invitation created.')}>Create invitation</button>
      {invite && <div>
        <p>Give the invitation code and verification phrase directly to your chosen contact. They expire in 15 minutes.</p>
        <p>Invitation code <code className="contact-code">{invite.token}</code></p>
        <p>Verification phrase <code>{invite.phrase}</code></p>
        <button onClick={() => setInvite(null)}>Hide invitation codes</button>
      </div>}
      <h3>Accept an invitation</h3>
      <form onSubmit={event => {
        event.preventDefault()
        run(async () => {
          await contactRequest(token, '/redeem', 'POST', {token: inviteToken, phrase})
          setInviteToken(''); setPhrase('')
          await refresh()
        }, 'Invitation found. Confirm the contact and accept below.')
      }}>
        <label htmlFor="contact-invitation">Invitation code</label>
        <input id="contact-invitation" type="password" autoComplete="off" required minLength={43} maxLength={43} value={inviteToken} onChange={event => setInviteToken(event.target.value)}/>
        <label htmlFor="contact-phrase">Verification phrase</label>
        <input id="contact-phrase" type="password" autoComplete="off" required pattern="^[a-f0-9]{16}$" maxLength={16} value={phrase} onChange={event => setPhrase(event.target.value)}/>
        <button disabled={busy}>Find invitation</button>
      </form>
      {overview.incoming.some(link => link.state === 'redeemed') && <>
        <label htmlFor="contact-zone">Quiet hours time zone</label>
        <input id="contact-zone" value={tz} maxLength={80} onChange={event => setZone(event.target.value)}/>
        <p>Automatic warnings wait during quiet hours, from 10 PM to 7 AM in this time zone.</p>
      </>}
      {overview.incoming.map(link => <div key={link.id}>
        <p>{link.owner_alias} · {link.state === 'redeemed' ? 'Ready for your decision' : link.state === 'accepted' ? 'Waiting for owner approval' : 'Enrolled'}</p>
        {link.state === 'redeemed' && <button disabled={busy} onClick={() => change('accept', '/relationships/' + link.id + '/accept', link.id, 'Invitation accepted. The owner must approve sharing.', {timezone: tz})}>Accept from {link.owner_alias}</button>}
        <button disabled={busy} onClick={() => reduce('/relationships/' + link.id + '/opt-out', 'You opted out and can no longer view shared warnings.')}>Opt out of {link.owner_alias}</button>
      </div>)}
      <h3>Manage who receives warnings</h3>
      {overview.outgoing.length === 0 && <p>No outgoing trusted contacts.</p>}
      {overview.outgoing.some(link => link.state === 'active') && <>
        <label htmlFor="share-alert">High-risk warning to share</label>
        <p id="share-alert-source">Sharing is available for high-risk warnings from the original simulator.</p>
        <select id="share-alert" aria-describedby="share-alert-source" value={alert} onChange={event => {setAlert(event.target.value); setPreview(null)}}>
          <option value="">Choose a warning from your personal alerts</option>
          {shareable.map(item => <option value={item.id} key={item.id}>{item.title}</option>)}
        </select>
      </>}
      {overview.outgoing.map(link => {
        const path = '/relationships/' + link.id
        return <div key={link.id}>
          <p>{link.recipient_alias} · {link.state}</p>
          <button disabled={busy} onClick={() => reduce(path + '/revoke', 'Contact access removed.')}>Remove contact access</button>
          {link.state === 'accepted' && <button disabled={busy} onClick={() => change('confirm', path + '/confirm', link.id, 'Contact approved for manual sharing.')}>Approve trusted contact</button>}
          {link.state === 'active' && <>
            <button disabled={busy || overview.sharing !== 'enabled' || !shareable.some(item => item.id === alert)} onClick={() => run(async () => {
              const warning = await contactRequest<Preview>(token, path + '/preview', 'POST', {alert})
              setPreview({link: link.id, alert, warning})
            }, 'Manual sharing preview ready.')}>Preview shared warning</button>
            {currentPreview?.link === link.id && <div>
              <WarningSummary warning={currentPreview.warning}/>
              <button disabled={busy} onClick={() => run(async () => {
                const result = await contactRequest<{status: 'queued' | 'already_submitted'}>(token, path + '/share', 'POST', {
                  alert: currentPreview.alert, challenge: await challenge('share', link.id + ':' + currentPreview.alert),
                })
                setPreview(null)
                if (result.status === 'already_submitted') return 'This warning was already submitted to this contact.'
              }, 'Warning queued for the local contact inbox.')}>Confirm and share this warning</button>
              <button onClick={() => setPreview(null)}>Close sharing preview</button>
            </div>}
            <p>Automatic sharing applies to new high-risk warnings from the original simulator after a 24-hour waiting period.</p>
            {link.automatic_after ? <><p>Automatic sharing eligible from {new Date(link.automatic_after * 1000).toLocaleString()}.</p>
              <button disabled={busy} onClick={() => reduce(path + '/automatic', 'Automatic sharing turned off.', 'PUT', {enabled: false})}>Turn off automatic sharing</button>
            </> : <button disabled={busy || overview.sharing !== 'enabled'} onClick={() => change('automatic', path + '/automatic', link.id, 'Automatic sharing starts its 24-hour waiting period.', {enabled: true}, 'PUT')}>Approve automatic high-risk sharing</button>}
          </>}
        </div>
      })}
      <h3>Sharing history and security</h3>
      <button disabled={busy} onClick={() => run(async () => setAudit(await contactRequest<Audit[]>(token, '/audit')), 'Your sharing changes loaded.')}>View my sharing changes</button>
      {audit && <ul>{audit.map((entry, index) => <li key={index}>{entry.event.replaceAll('_', ' ')} · {new Date(entry.recorded * 1000).toLocaleString()}</li>)}</ul>}
      <button disabled={busy} onClick={() => run(async () => {
        const updated = await contactRequest<{bearer: string; secret: string}>(token, '/rotate', 'POST', {challenge: await challenge('rotate', overview.address)})
        onRotate(updated.bearer, updated.secret)
      }, 'Local access and confirmation keys replaced.')}>Replace both local keys and stop sharing</button>
    </>}
    <h3>Warnings shared with you</h3>
    {ready && !warnings && <p>Checking access to shared warnings.</p>}
    {warnings?.length === 0 && <p>No shared warnings are available.</p>}
    {warnings?.map(warning => <article key={warning.id}>
      <WarningSummary warning={warning}/>
      {warning.acknowledged ? <p>Marked received. This does not resolve the warning.</p>
        : <button disabled={busy} onClick={() => run(async () => {
          await contactRequest(token, '/inbox/' + warning.id + '/acknowledge', 'POST')
        }, 'Warning marked received.')}>Mark warning from {warning.owner_alias} received</button>}
    </article>)}
    <p role="status">{notice}</p>
    {error && <p role="alert">{error}</p>}
  </section>
}
