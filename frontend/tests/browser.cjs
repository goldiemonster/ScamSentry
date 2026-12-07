// Real local backend + browser, fixed synthetic fixtures only.
const {createRequire}=require('node:module')
const assert=require('node:assert/strict')
const {runContactFlow}=require('./contact-flow.cjs')
const {spawn,execFileSync}=require('node:child_process')
const {mkdtempSync,rmSync}=require('node:fs')
const os=require('node:os')
const path=require('node:path')
const req=createRequire(path.join(process.env.BROWSER_TOOLS,'package.json'))
const {chromium}=req('playwright')
const axe=req.resolve('axe-core/axe.min.js')
const root=path.resolve(__dirname,'../..')
const temp=mkdtempSync(path.join(os.tmpdir(),'scamsentry-browser-'))
const env={...process.env,SCAMSENTRY_DB:path.join(temp,'local.sqlite3')}
const py=path.join(root,'backend','.venv','bin','python')
const children=[]
const sleep=ms=>new Promise(r=>setTimeout(r,ms))
async function wait(url){
  for(let i=0;i<100;i++){try{if((await fetch(url)).ok)return}catch{} await sleep(200)}
  throw Error('Local test service unavailable')
}

async function pressUsingKeyboard(page, control) {
  await control.waitFor()
  for (let step = 0; step < 100; step++) {
    if (await control.evaluate(element => element === document.activeElement)) {
      await page.keyboard.press('Space')
      return
    }
    await page.keyboard.press('Tab')
  }
  throw new Error('Gmail fixture control was not reachable by keyboard')
}

async function connectGmailFixture(page, panel) {
  const connect = panel.getByRole('button', {name: 'Connect Gmail fixture mailbox', exact: true})
  await connect.waitFor()
  assert(await connect.isDisabled())
  await pressUsingKeyboard(page, panel.getByRole('checkbox', {name: 'Allow fixture Inbox scanning'}))
  assert(await connect.isDisabled())
  await pressUsingKeyboard(page, panel.getByRole('checkbox', {name: 'Allow local fixture analysis'}))
  await pressUsingKeyboard(page, connect)
  await panel.getByText('Summary retention is off.', {exact: true}).waitFor()
}

async function checkAccessibility(page) {
  const violations = await page.evaluate(async () => {
    const report = await axe.run({runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa']}})
    return report.violations.filter(item => ['serious', 'critical'].includes(item.impact)).map(item => item.id)
  })
  assert.deepEqual(violations, [])
}

async function runGmailFixtureFlow(page, token) {
  const panel = page.getByRole('region', {name: 'Gmail fixture mailbox', exact: true})
  await connectGmailFixture(page, panel)
  const enableWarnings = panel.getByRole('button', {name: 'Enable Gmail fixture warnings'})
  const warningsOff = panel.getByText('Gmail fixture warnings are off.', {exact: true})
  await warningsOff.waitFor()
  assert(await enableWarnings.isDisabled())

  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Enable Gmail summary retention'}))
  await panel.getByText('Summary retention is on.', {exact: true}).waitFor()
  const refresh = panel.getByRole('button', {name: 'Refresh Gmail fixture status'})
  const fail = route => route.fulfill({status: 503, body: '{}'})
  await page.route('**/api/simulation/gmail/warning-consent', fail)
  await pressUsingKeyboard(page, enableWarnings)
  await panel.getByRole('alert').filter({hasText: 'Gmail fixture action could not be confirmed.'}).waitFor()
  await page.unroute('**/api/simulation/gmail/warning-consent', fail)
  await pressUsingKeyboard(page, refresh)
  await warningsOff.waitFor()
  await pressUsingKeyboard(page, enableWarnings)
  const warningsOn = panel.getByText('Gmail fixture warnings are on.', {exact: true})
  await warningsOn.waitFor()
  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Add Gmail practice message'}))
  await panel.getByText(/1 assessed\./).waitFor()
  const summary = panel.getByRole('listitem').filter({hasText: /Practice message 1$/})
  await summary.getByText('High risk', {exact: true}).waitFor()

  const personalAlerts = page.getByRole('region', {name: 'Personal alerts', exact: true})
  const refreshAlerts = personalAlerts.getByRole('button', {name: 'Refresh personal alerts'})
  const gmailWarning = personalAlerts.getByRole('article').filter({hasText: 'Gmail fixture · Inbox only.'})
  await gmailWarning.getByRole('heading', {name: 'High risk: Possible family impersonation'}).waitFor({timeout: 8000})
  await pressUsingKeyboard(page, gmailWarning.getByRole('button', {name: 'Review verification details'}))
  await gmailWarning.getByText(/Warning signs are not proof of fraud/).waitFor()
  assert.equal(await gmailWarning.getByRole('button', {name: 'Remind me in one hour'}).count(), 0)
  await pressUsingKeyboard(page, gmailWarning.getByRole('button', {name: 'I understand the warning'}))
  await gmailWarning.getByText('Gmail fixture · Inbox only. Acknowledged', {exact: true}).waitFor()

  for (const width of [320, 390, 1280]) {
    await page.setViewportSize({width, height: 844})
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  }
  await page.setViewportSize({width: 390, height: 844})
  await checkAccessibility(page)

  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Withdraw Gmail fixture warnings'}))
  await gmailWarning.waitFor({state: 'detached'})
  await warningsOff.waitFor()
  await summary.waitFor()
  await pressUsingKeyboard(page, refreshAlerts)
  const legacyWarning = personalAlerts.getByRole('heading', {name: 'High risk: Possible family impersonation'})
  await legacyWarning.waitFor()
  assert.equal(await gmailWarning.count(), 0)

  await pressUsingKeyboard(page, enableWarnings)
  await warningsOn.waitFor()
  for (let count = 0; count < 10; count++) {
    const response = await page.request.post('http://127.0.0.1:5173/api/simulation/gmail/inject', {
      headers: {Authorization: 'Bearer ' + token}, data: {fixture: 0},
    })
    assert.equal(response.status(), 200)
  }
  await panel.getByText(/11 assessed\./).waitFor()
  await personalAlerts.getByRole('button', {name: 'Next warnings'}).click()
  const previous = personalAlerts.getByRole('button', {name: 'Previous warnings'})
  await legacyWarning.waitFor()
  assert(await previous.isEnabled())
  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Add Gmail practice message'}))
  await panel.getByText(/12 assessed\./).waitFor()
  await gmailWarning.getByText('Gmail fixture · Inbox only. Not acknowledged', {exact: true}).waitFor()
  assert(await previous.isEnabled())
  await previous.click()

  await page.route('**/api/simulation/gmail', fail)
  await pressUsingKeyboard(page, refresh)
  await panel.getByText('Gmail fixture status unavailable.', {exact: true}).waitFor()
  await summary.waitFor({state: 'detached'})
  await page.unroute('**/api/simulation/gmail', fail)
  await pressUsingKeyboard(page, refresh)
  await summary.waitFor()

  const alertPage = '**/api/alerts/page?*'
  const captured = Promise.withResolvers()
  const release = Promise.withResolvers()
  const holdOldInbox = async route => {
    const response = await route.fetch()
    if ((await response.json()).summary.gmail_fixture.total === 12) {
      captured.resolve(route.request())
      await release.promise
    }
    await route.fulfill({response})
  }
  await page.route(alertPage, holdOldInbox)
  const confirmedWithdrawal = page.waitForResponse(async response => {
    if (!response.url().endsWith('/api/simulation/gmail') || response.request().method() !== 'GET' || !response.ok()) return false
    return (await response.json()).retention === false
  })
  try {
    await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Add Gmail practice message'}))
    const delayedRead = await Promise.race([captured.promise, new Promise((_, reject) => {
      setTimeout(() => reject(new Error('Expected an automatic inbox read after assessment')), 10000).unref()
    })])
    const cancelledRead = page.waitForEvent('requestfailed', {predicate: request => request === delayedRead})
    await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Withdraw Gmail summary retention'}))
    await cancelledRead
  } finally {
    release.resolve()
    await page.unroute(alertPage, holdOldInbox)
  }
  await gmailWarning.waitFor({state: 'detached'})
  await legacyWarning.waitFor()
  await panel.getByText('Summary retention is off.', {exact: true}).waitFor()
  await warningsOff.waitFor()
  await panel.getByText('No saved Gmail assessments.', {exact: true}).waitFor()
  assert.deepEqual((await (await confirmedWithdrawal).json()).assessments, [])
  const inboxAfterWithdrawal = page.waitForResponse(response => response.url().includes('/api/alerts/page?'))
  await pressUsingKeyboard(page, refreshAlerts)
  const {items: remainingAlerts} = await (await inboxAfterWithdrawal).json()
  assert.equal(remainingAlerts.length, 1)
  assert.equal(remainingAlerts[0].source, undefined)
  await gmailWarning.waitFor({state: 'detached'})
  await panel.getByLabel('Practice message').selectOption('1')
  const selectedFixture = page.waitForRequest(request => request.url().endsWith('/api/simulation/gmail/inject'))
  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Add Gmail practice message'}))
  assert.equal((await selectedFixture).postDataJSON().fixture, 1)
  await panel.getByText(/14 assessed\./).waitFor()
  assert.equal(await summary.count(), 0)
  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Disconnect Gmail fixture mailbox'}))
  await panel.getByText('Gmail fixture mailbox disconnected.', {exact: true}).waitFor()
  console.log('GMAIL_FIXTURE_BROWSER keyboard consent, automatic inbox updates, pagination, and delayed read cancellation passed')
}

async function runGmailRecoveryFlow(page) {
  const panel = page.getByRole('region', {name: 'Gmail fixture mailbox', exact: true})
  const add = panel.getByRole('button', {name: 'Add Gmail practice message'})
  await connectGmailFixture(page, panel)
  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Enable Gmail summary retention'}))
  await panel.getByText('Summary retention is on.', {exact: true}).waitFor()
  await pressUsingKeyboard(page, add)
  const saved = panel.getByRole('listitem').filter({hasText: /Practice message 1$/})
  await saved.waitFor()

  // Stage the entire synthetic burst before the scheduler can read its first page.
  execFileSync(py, ['-c', `
from os import environ
from time import time
from app.ingestion.gmail_fixture import HISTORY_WINDOW
from app.security import Store
with Store(environ["SCAMSENTRY_DB"]).transaction() as db:
    [(connection_id,)] = db.execute("SELECT connection_id FROM gmail_history_connections").fetchall()
    latest = db.execute("SELECT max(seq) FROM gmail_fixtures WHERE connection_id = ?", (connection_id,)).fetchone()[0]
    db.executemany("INSERT INTO gmail_fixtures VALUES (?, ?, ?, 1, 0)",
                   ((connection_id, seq, time()) for seq in range(latest + 1, latest + HISTORY_WINDOW + 2)))
`], {cwd: path.join(root, 'backend'), env})
  const resume = panel.getByRole('button', {name: 'Resume Gmail fixture scanning'})
  await panel.getByRole('alert').filter({hasText: 'The Gmail fixture checkpoint expired.'}).waitFor()
  await panel.getByText(/1 assessed\./).waitFor()
  await checkAccessibility(page)
  await pressUsingKeyboard(page, resume)
  const gap = panel.getByRole('status').filter({hasText: 'Gmail fixture coverage gap.'})
  await gap.waitFor()
  await resume.waitFor({state: 'detached'})
  await saved.waitFor()
  await pressUsingKeyboard(page, add)
  await panel.getByText(/2 assessed\./).waitFor()
  await panel.getByRole('listitem').nth(1).waitFor()
  await gap.waitFor()
  assert.equal(await panel.getByRole('listitem').count(), 2)
  await pressUsingKeyboard(page, panel.getByRole('button', {name: 'Disconnect Gmail fixture mailbox'}))
  await panel.getByText('Gmail fixture mailbox disconnected.', {exact: true}).waitFor()
  console.log('GMAIL_FIXTURE_RECOVERY_BROWSER expired checkpoint, keyboard resume, persistent gap, and new assessment passed')
}

async function run(){
  let browser
  try{
    const token=execFileSync(py,['-m','app.security'],{cwd:path.join(root,'backend'),env,encoding:'utf8'}).trim()
    // Run both UI flows on the same loopback client without exhausting its shared request window.
    children.push(spawn(py,['-c','from app.main import create_app; import uvicorn; uvicorn.run(create_app(rate=1000, scheduler_interval=1.0), host="127.0.0.1", port=8000, access_log=False, proxy_headers=False)'],{cwd:path.join(root,'backend'),env,stdio:'ignore'}))
    children.push(spawn('node',['node_modules/vite/bin/vite.js','--host','127.0.0.1','--port','5173','--strictPort'],{cwd:path.join(root,'frontend'),stdio:'ignore'}))
    await wait('http://127.0.0.1:8000/ready'); await wait('http://127.0.0.1:5173')
    browser=await chromium.launch({headless:true})
    const page=await browser.newPage({viewport:{width:390,height:844}})
    const pageErrors=[]
    page.on('pageerror', error => pageErrors.push(error.message))
    await page.route('**/*',route=>{const u=new URL(route.request().url()); return ['127.0.0.1','localhost'].includes(u.hostname)?route.continue():route.abort()})
    await page.goto('http://127.0.0.1:5173')
    await page.keyboard.press('Tab')
    assert.equal(await page.evaluate(()=>document.activeElement.id),'token')
    await page.getByLabel('Local access token').fill(token)
    await page.getByRole('button',{name:'Grant analysis consent'}).click()
    await page.getByText('Analysis consent granted',{exact:true}).waitFor()
    await page.getByLabel('Allow synthetic Inbox scanning').check()
    await page.getByLabel('Allow synthetic server processing').check()
    await page.getByLabel('Retain minimal synthetic assessments').check()
    await page.getByRole('button',{name:'Authorize simulated mailbox'}).click()
    await page.getByRole('button',{name:'Withdraw assessment retention'}).waitFor()
    await page.getByRole('button',{name:'Enable personal alerts'}).click()
    await page.getByRole('button',{name:'Withdraw personal alerts'}).waitFor()
    await page.getByRole('button',{name:'Add synthetic fixture'}).click()
    await page.getByRole('button',{name:'Process simulated Inbox'}).click()
    await page.getByText(/detector rules-v2e-directed/).waitFor()
    await page.getByRole('heading',{name:/High risk: Possible family impersonation/}).waitFor()
    await page.getByRole('button',{name:'Review verification details'}).click()
    await page.getByText(/Warning signs are not proof of fraud/).waitFor()
    await page.getByRole('button',{name:'I understand the warning'}).click()
    await page.getByText(/Prompt: .*Acknowledged/).waitFor()
    await page.getByLabel('Timezone (IANA name)').fill('America/New_York')
    await page.getByRole('button',{name:'Save notification preferences'}).click()
    await page.getByRole('button',{name:'Withdraw personal alerts'}).waitFor()
    assert.equal(await page.getByLabel('Timezone (IANA name)').inputValue(),'America/New_York')
    await page.addScriptTag({path:axe})
    await checkAccessibility(page)
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
    await runGmailFixtureFlow(page, token)
    await runGmailRecoveryFlow(page)
    await page.setViewportSize({width:320,height:844})
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
    await page.getByRole('button',{name:'Withdraw assessment retention'}).click()
    await page.getByText(/Personal alert permission: Not granted/).waitFor()
    assert.equal(await page.getByRole('heading',{name:/High risk: Possible family impersonation/}).count(),0)
    await page.getByText('No retained assessments.',{exact:true}).waitFor()
    assert.equal(await page.getByRole('button',{name:'Withdraw assessment retention'}).isDisabled(),true)
    await page.getByRole('button',{name:'Withdraw inbox scanning'}).click()
    await page.getByText(/Connection: revoked/).waitFor()
    assert.equal(await page.getByRole('button',{name:'Add synthetic fixture'}).isDisabled(),true)
    await page.route('**/api/simulation',route=>route.fulfill({status:503,body:'{}'}))
    await page.getByRole('button',{name:'Refresh server status'}).click()
    await page.getByText('Mailbox permissions and coverage not confirmed. Refresh server status.',{exact:true}).waitFor()
    assert.equal(await page.getByText('Current server permissions',{exact:true}).count(),0)
    await page.getByText('Alert permissions and inbox not confirmed. Refresh server status.',{exact:true}).waitFor()
    assert.deepEqual(pageErrors,[])
    console.log('PHASE4A_BROWSER alert consent, review, acknowledgement, preferences, retention purge, 320/390px; serious/critical axe violations=0')
    console.log('PHASE3A5_BROWSER consent lifecycle, failure state, keyboard, mobile layout; serious/critical axe violations=0')
    await runContactFlow(browser,axe,()=>JSON.parse(execFileSync(py,['-c',`
import json, os
from app.security import Store, authenticate
from app.trusted_contacts.identity import Identity
store=Store(os.environ['SCAMSENTRY_DB'])
bearer=store.provision()
with store.transaction(read_only=True) as db:
    address=authenticate(db,'Bearer '+bearer)['id']
print(json.dumps(dict(bearer=bearer,address=address,secret=Identity(store).provision(address))))
`],{cwd:path.join(root,'backend'),env,encoding:'utf8'})))

  } finally {
    if(browser)await browser.close()
    for(const child of children)child.kill('SIGTERM')
    await Promise.all(children.map(c=>new Promise(r=>{if(c.exitCode!==null||c.signalCode!==null)r();else c.once('exit',r)})))
    rmSync(temp,{recursive:true,force:true})
  }
}
run().catch(e=>{console.error(e.message);process.exitCode=1})
