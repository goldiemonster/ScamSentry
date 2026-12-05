from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import authenticate


@pytest.fixture
def contacts(tmp_path):
    return setup_contacts(tmp_path)


def post(user, path, **body):
    return user.client.post('/trusted-contacts' + path, json=body)


def step(user, action, target):
    response = post(user, '/challenge', action=action, target=target, secret=user.secret)
    assert response.status_code == 200, response.text
    return response.json()['challenge']


def sharing_source(owner):
    assert owner.client.put('/consent', json={'granted': True}).is_success
    pending = owner.client.post('/simulation/authorize', json=dict(scanning=True, processing=True, retain=True)).json()
    assert owner.client.post('/simulation/callback', json=dict(state=pending['state'], scope=pending['scope'], approved=True)).is_success
    assert owner.client.put('/alerts/consent', json={'granted': True}).is_success


def enroll(owner, recipient, outsider=None):
    response = post(owner, '/invitations', recipient=recipient.account,
                    challenge=step(owner, 'invite', recipient.account))
    assert response.status_code == 200, response.text
    invite = response.json()
    payload = {'token': invite['token'], 'phrase': invite['phrase']}
    if outsider:
        assert post(outsider, '/redeem', **payload).status_code == 404
    result = post(recipient, '/redeem', **payload)
    assert result.status_code == 200, result.text
    link = result.json()['id']
    assert post(recipient, '/redeem', **payload).status_code == 404
    assert post(recipient, f'/relationships/{link}/accept', challenge=step(recipient, 'accept', link)).is_success
    assert post(owner, f'/relationships/{link}/confirm', challenge=step(owner, 'confirm', link)).is_success
    return link


def source_alert(owner):
    assert owner.client.post('/simulation/inject', json={'fixture': 0}).is_success
    assert owner.client.post('/simulation/tick').is_success
    return owner.client.get('/alerts').json()[0]['id']


def test_local_manual_delivery_emergency_stop_and_acknowledgement(contacts):
    app, (owner, recipient, outsider) = contacts
    sharing_source(owner)
    link = enroll(owner, recipient, outsider)
    alert = source_alert(owner)
    assert post(owner, f'/relationships/{link}/share', alert=alert,
                challenge=step(owner, 'share', f'{link}:{alert}')).status_code == 403
    assert post(owner, '/enable', challenge=step(owner, 'enable', owner.account)).is_success
    for _ in range(2):
        assert post(owner, f'/relationships/{link}/preview', alert=alert).is_success
        assert post(owner, f'/relationships/{link}/share', alert=alert,
                    challenge=step(owner, 'share', f'{link}:{alert}')).is_success
    assert app.state.contacts.work()
    assert not app.state.contacts.work()
    inbox = recipient.client.get('/trusted-contacts/inbox')
    assert inbox.headers['cache-control'] == 'no-store'
    warning, = inbox.json()
    assert set(warning) == {'id', 'owner_alias', 'priority', 'time_bucket', 'guidance_code', 'acknowledged'}
    assert post(outsider, f"/inbox/{warning['id']}/acknowledge").status_code == 404
    assert post(recipient, f"/inbox/{warning['id']}/acknowledge").is_success
    assert recipient.client.get('/trusted-contacts/inbox').json()[0]['acknowledged']
    assert post(owner, '/suspend').is_success
    assert recipient.client.get('/trusted-contacts/inbox').json() == []
    assert post(recipient, f"/inbox/{warning['id']}/acknowledge").status_code == 404
    assert post(owner, '/resume', challenge=step(owner, 'resume', owner.account)).is_success
    assert recipient.client.get('/trusted-contacts/inbox').json() == []


class Clock:
    def __init__(self):
        import time
        self.now = int(time.time())

    def __call__(self):
        return self.now


def enable(owner):
    assert post(owner, '/enable', challenge=step(owner, 'enable', owner.account)).is_success


def queue_sources(app, owner, count, *, canary=None, first=1):
    import secrets

    service = app.state.contacts
    with service.store.transaction() as db:
        auth = service.alerts.allowed(db, owner.account)
        now = service.clock()
        rows = [(secrets.token_hex(16), owner.account, auth[0], seq, auth[1], 'P0',
                 'family_impersonation', canary or 'fixture', 'fixture', now, now)
                for seq in range(first, first + count)]
        db.executemany("""INSERT INTO alert_events(id,account,connection_generation,seq,consent_generation,
            priority,category,engine_version,policy_version,created,visible) VALUES(?,?,?,?,?,?,?,?,?,?,?)""", rows)
        return [row[0] for row in rows]


def setup_contacts(tmp_path, clock=None):
    from app.main import create_app

    app = create_app(tmp_path / 'contacts.sqlite3', rate=100000, **({'clock': clock} if clock else {}))
    users = [make_user(app) for _ in range(3)]
    return app, users


def make_user(app):
    bearer = app.state.store.provision()
    client = TestClient(app, headers={'Authorization': 'Bearer ' + bearer})
    with app.state.store.transaction() as db:
        account = authenticate(db, client.headers['Authorization'])['id']
    return SimpleNamespace(client=client, bearer=bearer, account=account,
                           secret=app.state.contacts.identity.provision(account, lifetime_days=7))


def submit_rows(service, owner, link_id, sources):
    with service.store.transaction() as db:
        link = service.relationship(db, owner.account, link_id, "owner")
        sharing = service.authorized_link(db, link)
        for source in sources:
            service.enqueue(db, link, source, sharing, "manual", service.clock())


def assert_status(status, operation, *args, **kwargs):
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as error:
        operation(*args, **kwargs)
    assert error.value.status_code == status


def test_invitation_credential_and_permission_gates(tmp_path):
    import secrets

    clock = Clock()
    app, (owner, recipient, outsider) = setup_contacts(tmp_path, clock)
    service = app.state.contacts
    sharing_source(owner)
    sibling = enroll(owner, outsider)
    assert owner.client.get('/trusted-contacts').json()['sharing'] == 'disabled'
    enable(owner)
    response = post(owner, '/invitations', recipient=recipient.account,
                    challenge=step(owner, 'invite', recipient.account))
    assert response.status_code == 200
    invitation = response.json()
    link = invitation['id']
    payload = {k: invitation[k] for k in ('token', 'phrase')}
    with service.store.transaction() as db:
        for _ in range(1000):
            assert_status(404, service.redeem, db, outsider.account, **payload)
            assert_status(404, service.redeem, db, recipient.account, invitation['token'], secrets.token_hex(8))
            assert_status(403, service.identity.issue, db, owner.account, owner.bearer, 'confirm', link)
            bogus = secrets.token_urlsafe(32)
            assert_status(403, service.automatic_permission, db, owner.account, sibling, True, bogus)
        assert service.redeem(db, recipient.account, **payload)['id'] == link
        for _ in range(1000):
            assert_status(404, service.redeem, db, recipient.account, **payload)
        usable = service.identity.issue(db, recipient.account, recipient.secret, 'accept', link)
        assert_status(403, service.identity.consume, db, owner.account, usable, 'accept', link)
        assert_status(403, service.identity.consume, db, recipient.account, usable, 'confirm', link)
        assert_status(403, service.identity.consume, db, recipient.account, usable, 'accept', sibling)
        service.accept(db, recipient.account, link, usable, 'UTC')
        for _ in range(1000):
            assert_status(403, service.identity.consume, db, recipient.account, usable, 'accept', link)

    expiring = step(owner, 'confirm', link)
    clock.now += 120
    assert post(owner, f'/relationships/{link}/confirm', challenge=expiring).status_code == 403
    assert post(owner, f'/relationships/{link}/confirm', challenge=step(owner, 'confirm', link)).is_success
    for _ in range(2):
        person = make_user(app)
        res = post(owner, '/invitations', recipient=person.account,
                   challenge=step(owner, 'invite', person.account))
        if res.is_success:
            expired_invite = {key: res.json()[key] for key in ('token', 'phrase')}
            invited = person
        else:
            assert res.status_code == 409
    clock.now += 900
    assert post(invited, '/redeem', **expired_invite).status_code == 404
    assert post(recipient, f'/relationships/{link}/opt-out').is_success
    assert post(owner, f'/relationships/{link}/confirm', challenge=step(owner, 'confirm', link)).status_code == 404
    assert owner.client.get('/trusted-contacts/audit').json()
    assert outsider.client.get('/trusted-contacts/audit').json() == []
    print('PHASE4B_ENROLLMENT: substitution=1000, phrase mismatch=1000, bearer-only=1000, permission expansion=1000, invitation replay=1000, challenge replay=1000; violations=0')


@pytest.mark.parametrize('previous_invitation', ['expired', 'revoked'])
def test_replacing_invitation_requires_fresh_enrollment_authorization(tmp_path, previous_invitation):
    clock = Clock()
    app, (owner, recipient, _) = setup_contacts(tmp_path, clock)
    invite = post(owner, '/invitations', recipient=recipient.account,
                  challenge=step(owner, 'invite', recipient.account)).json()
    link = invite['id']
    path = f'/relationships/{link}'
    assert post(recipient, '/redeem', token=invite['token'], phrase=invite['phrase']).is_success

    if previous_invitation == 'revoked':
        assert post(owner, path + '/revoke').is_success
    else:
        clock.now += 899
    step(recipient, 'accept', link)
    if previous_invitation == 'expired':
        clock.now += 1

    replacement = post(owner, '/invitations', recipient=recipient.account,
                       challenge=step(owner, 'invite', recipient.account))
    assert replacement.status_code == 200
    assert replacement.json()['id'] == link
    with app.state.store.transaction(read_only=True) as db:
        assert not db.execute('SELECT 1 FROM contact_challenges WHERE account=? AND target=?',
                              (recipient.account, link)).fetchone()

    invitation = replacement.json()
    assert post(recipient, '/redeem', token=invitation['token'], phrase=invitation['phrase']).is_success
    assert post(recipient, path + '/accept', challenge=step(recipient, 'accept', link)).is_success
    assert post(owner, path + '/confirm', challenge=step(owner, 'confirm', link)).is_success


def test_automatic_admission_cooling_quiet_hours_group_cap_and_no_backfill(tmp_path):
    from datetime import datetime, timezone
    from app.trusted_contacts.service import DAY

    clock = Clock()
    clock.now = datetime.fromtimestamp(clock.now, timezone.utc).replace(hour=12, minute=0, second=0).timestamp()
    app, (owner, recipient, _) = setup_contacts(tmp_path, clock)
    service = app.state.contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    before = queue_sources(app, owner, 1000)
    assert post(owner, f'/relationships/{link}/preview', alert=before[0]).is_success
    response = owner.client.put(f'/trusted-contacts/relationships/{link}/automatic',
                                json={'enabled': True, 'challenge': step(owner, 'automatic', link)})
    effective = response.json()['automatic_after']
    assert effective == clock.now + DAY
    clock.now += DAY - 1
    with service.store.transaction() as db:
        for alert in before:
            service.automatic(db, owner.account, alert, clock())
        assert db.execute('SELECT count(*) FROM contact_jobs').fetchone()[0] == 0
    clock.now += 1
    with service.store.transaction() as db:
        for i, alert in enumerate(before):
            service.automatic(db, owner.account, alert, effective - i - 1)
        assert db.execute('SELECT count(*) FROM contact_jobs').fetchone()[0] == 0
    after = queue_sources(app, owner, 8, first=1001)
    with service.store.transaction() as db:
        db.execute("UPDATE alert_events SET priority='P1' WHERE id=?", (after[0],))
        service.automatic(db, owner.account, after[0], clock())
        assert db.execute('SELECT count(*) FROM contact_jobs').fetchone()[0] == 0
        for i, alert in enumerate(after[1:]):
            service.automatic(db, owner.account, alert, clock())
            if i:
                clock.now += 1800
        assert db.execute('SELECT count(*) FROM contact_jobs').fetchone()[0] == 5
    while service.work():
        pass
    assert len(recipient.client.get('/trusted-contacts/inbox').json()) == 5
    clock.now = datetime.fromtimestamp(clock.now + DAY, timezone.utc).replace(hour=23, minute=0).timestamp()
    with service.store.transaction() as db:
        service.cleanup(db)
    night, = queue_sources(app, owner, 1, first=2001)
    with service.store.transaction() as db:
        service.automatic(db, owner.account, night, clock())
        due = db.execute("SELECT due FROM contact_jobs WHERE source_alert_id=?", (night,)).fetchone()[0]
        assert due == clock.now + 8 * 3600
    assert service.claim() is None
    clock.now = due
    assert service.work()
    assert len(recipient.client.get('/trusted-contacts/inbox').json()) == 6
    assert post(owner, '/suspend').is_success
    assert post(owner, '/resume', challenge=step(owner, 'resume', owner.account)).is_success
    assert owner.client.get('/trusted-contacts').json()['outgoing'][0]['automatic_after'] is None
    assert recipient.client.get('/trusted-contacts/inbox').json() == []
    print('PHASE4B_AUTOMATIC: cooling-off=1000, historical admission=1000; violations=0; 30m grouping, 5/24h cap, quiet hours and no backfill verified')


def test_authorization_model_and_redaction(tmp_path, caplog):
    import itertools
    import secrets

    from app.main import Message, score_message

    app, (owner, recipient, outsider) = setup_contacts(tmp_path)
    service = app.state.contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    alert, = queue_sources(app, owner, 1, canary='synthetic-private-engine-marker')
    submit_rows(service, owner, link, [alert])
    assert service.work()
    with service.store.transaction() as db:
        base = db.execute('SELECT * FROM contact_jobs').fetchone()
        job_id = base['id']
        inputs = tuple(itertools.product((False, True), repeat=7))
        for index in range(10000):
            enrolled, enabled, owner_fresh, recipient_fresh, link_fresh, global_fresh, source_valid = inputs[index % len(inputs)]
            db.execute('SAVEPOINT model_case')
            db.execute("UPDATE contact_relationships SET state=? WHERE id=?", ('active' if enrolled else 'accepted', link))
            db.execute("UPDATE contact_sharing SET state=?,generation=? WHERE owner=?",
                       ('enabled' if enabled else 'suspended', 1 if global_fresh else 2, owner.account))
            db.execute("UPDATE contact_security SET generation=? WHERE account=?", (1 if owner_fresh else 2, owner.account))
            db.execute("UPDATE contact_security SET generation=? WHERE account=?", (1 if recipient_fresh else 2, recipient.account))
            db.execute("UPDATE contact_relationships SET generation=? WHERE id=?", (1 if link_fresh else 2, link))
            db.execute("UPDATE alert_events SET priority=?, engine_version=? WHERE id=?",
                       ('P0' if source_valid else 'P1', 'test-private-' + secrets.token_hex(12), alert))
            expected = all((enrolled, enabled, owner_fresh, recipient_fresh, link_fresh, global_fresh, source_valid))
            assert bool(service.inbox(db, recipient.account, job_id)) == expected
            assert service.inbox(db, outsider.account, job_id) == []
            if index < 1000:
                assert_status(404, service.acknowledge, db, outsider.account, job_id)
            db.execute('ROLLBACK TO model_case')
            db.execute('RELEASE model_case')

        def canary_text(index):
            return f"synthetic-canary-{index:05d} Alice Account #123456789 pin 992277 https://example.invalid/{index}"

        for index in range(10000):
            # Only sanitized fixture metadata passes through to the local source rows.
            canary = canary_text(index)
            if index < 10:
                result = score_message(Message(text='Urgent, send gift cards ' + canary))
                assert 'https://' not in repr(service.inbox(db, recipient.account, job_id))
                assert result
            db.execute("UPDATE alert_events SET engine_version=?,category=? WHERE id=?", (canary, canary, alert))
            warning, = service.inbox(db, recipient.account, job_id)
            assert set(warning) == {'id', 'owner_alias', 'priority', 'time_bucket', 'guidance_code', 'acknowledged'}
            assert warning['priority'] == 'assistance_requested'
            assert canary not in repr(warning)
            source_link = service.relationship(db, owner.account, link, 'owner')
            service.enqueue(db, source_link, alert, service.sharing(db, owner.account), 'manual', service.clock())
        assert db.execute('SELECT count(*) FROM contact_jobs').fetchone()[0] == 1
        assert db.execute('SELECT count(*) FROM contact_receipts').fetchone()[0] == 1
        contacts_tables = db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name LIKE 'contact_%'")
        for (name,) in contacts_tables:
            records = repr([tuple(row) for row in db.execute(f'SELECT * FROM {name}')])
            assert 'synthetic-canary' not in records and 'example.invalid' not in records
            assert all(user.secret not in records for user in (owner, recipient, outsider))
    assert 'synthetic-canary' not in caplog.text
    assert all(user.secret not in caplog.text for user in (owner, recipient, outsider))
    print('PHASE4B_MODEL: 128 authorization states, 10000 cross-account reads, 1000 unauthorized acknowledgements, 10000 redaction canaries and 10000 duplicate replays; violations=0')


def test_preview_requires_fresh_matching_owner_consent(contacts):
    _, (owner, recipient, outsider) = contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    first = source_alert(owner)
    another = source_alert(owner)
    path = f'/relationships/{link}'
    assert post(owner, path + '/share', alert=first,
                challenge=step(owner, 'share', f'{link}:{first}')).status_code == 409
    assert post(outsider, path + '/preview', alert=first).status_code == 404
    assert post(owner, path + '/preview', alert=first).is_success
    assert post(owner, path + '/share', alert=another,
                challenge=step(owner, 'share', f'{link}:{another}')).status_code == 409
    assert post(owner, '/suspend').is_success
    assert post(owner, '/resume', challenge=step(owner, 'resume', owner.account)).is_success
    assert post(owner, path + '/share', alert=first,
                challenge=step(owner, 'share', f'{link}:{first}')).status_code == 409


def test_automatic_quota_is_recipient_wide_under_concurrent_admission(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timezone
    from threading import Barrier

    clock = Clock()
    clock.now = datetime.fromtimestamp(clock.now, timezone.utc).replace(hour=12, minute=0, second=0).timestamp()
    app, (owner, recipient, second) = setup_contacts(tmp_path, clock)
    service = app.state.contacts
    for sender in (owner, second):
        sharing_source(sender)
        link = enroll(sender, recipient)
        enable(sender)
        assert sender.client.put(f'/trusted-contacts/relationships/{link}/automatic',
                                 json={'enabled': True, 'challenge': step(sender, 'automatic', link)}).is_success
    clock.now += 86400
    for index in range(6):
        barrier = Barrier(2)

        def admit(sender):
            source, = queue_sources(app, sender, 1, first=index+1)
            barrier.wait(5)
            with service.store.transaction() as db:
                service.automatic(db, sender.account, source, clock())

        with ThreadPoolExecutor(max_workers=2) as workers:
            operations = [workers.submit(admit, sender) for sender in (owner, second)]
            for operation in operations:
                operation.result(timeout=10)
        clock.now += 1800
    assert sum(iter(service.work, False)) == 5
    assert len(recipient.client.get('/trusted-contacts/inbox').json()) == 5


def test_expired_contact_does_not_occupy_enrollment_slot(contacts):
    app, (owner, first, second) = contacts
    third, replacement = (make_user(app) for _ in range(2))
    for person in (first, second, third):
        enroll(owner, person)
    with app.state.store.transaction() as db:
        db.execute('UPDATE accounts SET expires=0 WHERE id=?', (first.account,))
    assert len(owner.client.get('/trusted-contacts').json()['outgoing']) == 2
    assert enroll(owner, replacement)


def test_replay_after_suspension_reports_no_new_delivery(contacts):
    app, (owner, recipient, _) = contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    alert = source_alert(owner)
    path = f'/relationships/{link}'

    def share():
        assert post(owner, path + '/preview', alert=alert).is_success
        return post(owner, path + '/share', alert=alert, challenge=step(owner, 'share', f'{link}:{alert}'))

    assert share().json()['status'] == 'queued'
    assert share().json()['status'] == 'already_submitted'
    assert app.state.contacts.work()
    assert post(owner, '/suspend').is_success
    assert post(owner, '/resume', challenge=step(owner, 'resume', owner.account)).is_success
    assert share().status_code == 409
    assert app.state.contacts.claim() is None


def test_post_cooldown_provider_event_reaches_recipient(tmp_path):
    from datetime import datetime, timezone

    clock = Clock()
    clock.now = datetime.fromtimestamp(clock.now, timezone.utc).replace(hour=12, minute=0, second=0).timestamp()
    app, (owner, recipient, _) = setup_contacts(tmp_path, clock)
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    rule = owner.client.put(f'/trusted-contacts/relationships/{link}/automatic',
                            json={'enabled': True, 'challenge': step(owner, 'automatic', link)})
    assert rule.is_success
    clock.now = rule.json()['automatic_after'] - 1
    assert owner.client.post('/simulation/inject', json={'fixture': 0}).is_success
    app.state.ingestion.synchronize(owner.account)
    clock.now += 2
    assert owner.client.post('/simulation/tick').is_success
    assert app.state.contacts.claim() is None
    source_alert(owner)
    assert app.state.contacts.work()
    assert len(recipient.client.get('/trusted-contacts/inbox').json()) == 1


def test_quiet_hour_release_also_observes_rolling_delivery_limit(tmp_path):
    from datetime import datetime, timezone

    clock = Clock()
    clock.now = datetime.fromtimestamp(clock.now, timezone.utc).replace(hour=21, minute=30, second=0).timestamp()
    app, (owner, recipient, _) = setup_contacts(tmp_path, clock)
    service = app.state.contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    rule = owner.client.put(f'/trusted-contacts/relationships/{link}/automatic',
                            json={'enabled': True, 'challenge': step(owner, 'automatic', link)})
    clock.now = rule.json()['automatic_after']
    start = clock.now
    for index in range(5):
        clock.now = start + index * 1800
        source, = queue_sources(app, owner, 1, first=index+1)
        with service.store.transaction() as db:
            service.automatic(db, owner.account, source, clock())
    clock.now = start + 9.5 * 3600
    assert sum(iter(service.work, False)) == 5
    assert len(recipient.client.get('/trusted-contacts/inbox').json()) == 5

    clock.now = start + 86400
    source, = queue_sources(app, owner, 1, first=6)
    with service.store.transaction() as db:
        service.automatic(db, owner.account, source, clock())
    claim = service.claim()
    assert claim
    assert not service.finish(claim)
    with service.store.transaction(read_only=True) as db:
        job = db.execute('SELECT due,status FROM contact_jobs WHERE id=?', (claim[0],)).fetchone()
        assert tuple(job) == (start + 86400 + 9.5 * 3600, 'pending')
    clock.now = job['due']
    assert service.work()
    assert len(recipient.client.get('/trusted-contacts/inbox').json()) == 6
