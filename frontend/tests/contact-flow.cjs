// Drive the complete owner and recipient workflow through the local prototype.
const assert = require('node:assert/strict')

async function tabTo(page, locator) {
  await locator.waitFor()
  for (let i = 0; i < 150; i++) {
    if (await locator.evaluate(el => el === document.activeElement)) return
    await page.keyboard.press('Tab')
  }
  throw new Error('Control was not reachable by keyboard: ' + locator)
}

async function enter(page, label, value) {
  const field = page.getByLabel(label, {exact: true})
  await tabTo(page, field)
  await page.keyboard.press('ControlOrMeta+a')
  await page.keyboard.insertText(value)
  assert.equal(await field.inputValue(), value)
}

async function press(page, name) {
  const button = page.getByRole('button', {name, exact: typeof name === 'string'})
  await tabTo(page, button)
  await page.keyboard.press('Space')
}

async function open(browser, account) {
  const page = await browser.newPage({viewport: {width: 390, height: 844}})
  await page.route('**/*', route => {
    const url = new URL(route.request().url())
    return url.hostname === '127.0.0.1' ? route.continue() : route.abort()
  })
  await page.goto('http://127.0.0.1:5173')
  await enter(page, 'Local access token', account.bearer)
  await press(page, 'Refresh trusted contacts')
  try {
    await page.getByText('Trusted contacts refreshed.', {exact: true}).waitFor({timeout: 8000})
  } catch (error) {
    const status = await page.locator('section[aria-labelledby="contact-heading"] [role=alert]').allTextContents()
    throw new Error('Trusted contact setup: ' + (status.join(' ') || error.message))
  }
  return page
}

async function enterStep(page, account, button) {
  await enter(page, 'Separate confirmation key', account.secret)
  await press(page, button)
}

async function enroll(owner, ownerAccount, recipient, recipientAccount) {
  await enter(owner, 'Recipient contact address', recipientAccount.address)
  await enterStep(owner, ownerAccount, 'Create invitation')
  await owner.getByText('Invitation created.', {exact: true}).waitFor()
  const invitation = await owner.getByText(/^Invitation code /).locator('code').textContent()
  const phrase = await owner.getByText(/^Verification phrase /).locator('code').textContent()
  await press(owner, 'Hide invitation codes')
  await enter(recipient, 'Invitation code', invitation)
  await enter(recipient, 'Verification phrase', phrase)
  await press(recipient, 'Find invitation')
  await recipient.getByText(/Ready for your decision/).waitFor()
  await enterStep(recipient, recipientAccount, /Accept from Contact/)
  await recipient.getByText(/Waiting for owner approval/).waitFor()
  await press(owner, 'Refresh trusted contacts')
  await enterStep(owner, ownerAccount, 'Approve trusted contact')
  await owner.getByText('Contact approved for manual sharing.', {exact: true}).waitFor()
}

async function runContactFlow(browser, axe, provision) {
  const ownerAccount = provision()
  const recipientAccount = provision()
  const owner = await open(browser, ownerAccount)
  const recipient = await open(browser, recipientAccount)

  await press(owner, 'Grant analysis consent')
  await owner.getByText('Analysis consent granted', {exact: true}).waitFor()
  for (const label of ['Allow synthetic Inbox scanning', 'Allow synthetic server processing', 'Retain minimal synthetic assessments']) {
    await tabTo(owner, owner.getByLabel(label))
    await owner.keyboard.press('Space')
  }
  await press(owner, 'Authorize simulated mailbox')
  await owner.getByRole('button', {name: 'Enable personal alerts'}).waitFor()
  await press(owner, 'Enable personal alerts')
  await owner.getByRole('button', {name: 'Withdraw personal alerts'}).waitFor()
  await enterStep(owner, ownerAccount, 'Enable trusted contact sharing')
  await owner.getByText(/Sharing is enabled/).waitFor()

  await enroll(owner, ownerAccount, recipient, recipientAccount)

  const gmail = owner.getByRole('region', {name: 'Gmail fixture mailbox'})
  for (const label of ['Allow fixture Inbox scanning', 'Allow local fixture analysis']) {
    await tabTo(owner, gmail.getByLabel(label, {exact: true}))
    await owner.keyboard.press('Space')
  }
  await press(owner, 'Connect Gmail fixture mailbox')
  await press(owner, 'Enable Gmail summary retention')
  await gmail.getByText('Summary retention is on.', {exact: true}).waitFor()
  await press(owner, 'Enable Gmail fixture warnings')
  await gmail.getByText('Gmail fixture warnings are on.', {exact: true}).waitFor()
  await press(owner, 'Add Gmail practice message')
  const gmailWarning = owner.getByRole('article').filter({hasText: 'Gmail fixture · Inbox only.'})
  await gmailWarning.waitFor()

  await press(owner, 'Add synthetic fixture')
  await press(owner, 'Process simulated Inbox')
  const select = owner.getByLabel('High-risk warning to share')
  await select.locator('option').nth(1).waitFor({state: 'attached'})
  assert.equal(await select.locator('option[value^="gmail-"]').count(), 0)
  assert.equal(await select.locator('option').count(), 2)
  await tabTo(owner, select)
  await owner.keyboard.press('ArrowDown')
  await owner.keyboard.press('Enter')
  assert.notEqual(await select.inputValue(), '')
  await press(owner, 'Preview shared warning')
  await owner.getByText(/may need help/).waitFor()
  await enterStep(owner, ownerAccount, 'Confirm and share this warning')
  await owner.getByText('Warning queued for the local contact inbox.', {exact: true}).waitFor()
  await recipient.getByText(/may need help/).waitFor({timeout: 8000})
  await press(recipient, /Mark warning from Contact .* received/)
  await recipient.getByText(/Marked received/).waitFor()
  await press(owner, 'Withdraw Gmail fixture warnings')
  await gmailWarning.waitFor({state: 'detached'})
  await recipient.getByText(/Marked received/).waitFor()

  const reports = []
  for (const page of [owner, recipient]) {
    await page.addScriptTag({path: axe})
    reports.push(await page.evaluate(async () => {
      const report = await axe.run({runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa']}})
      return report.violations.filter(item => ['serious', 'critical'].includes(item.impact)).map(item => item.id)
    }))
    for (const width of [320, 390, 1280]) {
      await page.setViewportSize({width, height: 844})
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
    }
  }
  assert.deepEqual(reports, [[], []])

  await enterStep(owner, ownerAccount, 'Approve automatic high-risk sharing')
  await owner.getByText(/Automatic sharing eligible from/).waitFor()
  await press(owner, 'Turn off automatic sharing')
  await owner.getByText('Automatic sharing turned off.', {exact: true}).waitFor()
  await press(owner, 'View my sharing changes')
  await owner.getByText('Your sharing changes loaded.', {exact: true}).waitFor()

  // An unavailable endpoint must remove previously visible warning content.
  await recipient.route('**/api/trusted-contacts/inbox', route => route.abort())
  await recipient.getByText(/may need help/).waitFor({state: 'detached', timeout: 5000})
  await recipient.unroute('**/api/trusted-contacts/inbox')
  await recipient.getByText(/may need help/).waitFor({timeout: 5000})

  const suspended = owner.waitForResponse(response =>
    response.url().endsWith('/trusted-contacts/suspend') && response.ok())
  await press(owner, 'Stop all sharing now')
  await suspended
  const start = performance.now()
  await recipient.getByText(/may need help/).waitFor({state: 'detached', timeout: 5000})
  const removal = performance.now() - start
  assert(removal <= 5000)
  await owner.getByText(/Sharing is suspended/).waitFor()
  await enterStep(owner, ownerAccount, 'Resume trusted contact sharing')
  await owner.getByText(/Sharing is enabled/).waitFor()
  await press(recipient, 'Refresh trusted contacts')
  await press(recipient, /Opt out of Contact/)
  await recipient.getByText(/You opted out/).waitFor()
  await press(owner, 'Refresh trusted contacts')
  await owner.getByText('No outgoing trusted contacts.', {exact: true}).waitFor()
  await enroll(owner, ownerAccount, recipient, recipientAccount)
  await press(owner, 'Remove contact access')
  await owner.getByText('Contact access removed.', {exact: true}).waitFor()
  await press(recipient, 'Refresh trusted contacts')
  await recipient.getByRole('button', {name: /Opt out of Contact/}).waitFor({state: 'detached'})
  await enterStep(owner, ownerAccount, 'Replace both local keys and stop sharing')
  await owner.getByRole('heading', {name: 'New local keys'}).waitFor()
  await press(owner, 'Hide new keys')
  assert.equal((await owner.getByLabel('Local access token').inputValue()).length, 43)
  const old = await fetch('http://127.0.0.1:8000/trusted-contacts', {headers: {Authorization: 'Bearer ' + ownerAccount.bearer}})
  assert.equal(old.status, 401)
  console.log(`PHASE4B_BROWSER owner/recipient keyboard flows passed; layouts 320/390/1280px; serious/critical axe violations=0; visible revocation after ${Math.round(removal)}ms`)
  await owner.close()
  await recipient.close()
}

module.exports = {runContactFlow}
