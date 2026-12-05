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
async function run(){
  let browser
  try{
    const token=execFileSync(py,['-m','app.security'],{cwd:path.join(root,'backend'),env,encoding:'utf8'}).trim()
    children.push(spawn(py,['-c','from app.main import create_app; import uvicorn; uvicorn.run(create_app(rate=1000, scheduler_interval=1.0), host="127.0.0.1", port=8000, access_log=False, proxy_headers=False)'],{cwd:path.join(root,'backend'),env,stdio:'ignore'}))
    children.push(spawn('node',['node_modules/vite/bin/vite.js','--host','127.0.0.1','--port','5173','--strictPort'],{cwd:path.join(root,'frontend'),stdio:'ignore'}))
    await wait('http://127.0.0.1:8000/ready'); await wait('http://127.0.0.1:5173')
    browser=await chromium.launch({headless:true})
    const page=await browser.newPage({viewport:{width:390,height:844}})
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
    const a=await page.evaluate(async()=>{const r=await axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}});return r.violations.filter(v=>['serious','critical'].includes(v.impact)).map(v=>v.id)})
    assert.deepEqual(a,[])
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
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
