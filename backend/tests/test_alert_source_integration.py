import pytest

from test_gmail_application import GMAIL
from test_trusted_contacts import enable, enroll, post, setup_contacts, sharing_source, source_alert, step


@pytest.mark.parametrize("withdrawal", ["gmail-warning", "gmail-retention", "personal", "sharing", "general"])
def test_source_boundaries(tmp_path, withdrawal):
    app, (owner, recipient, _) = setup_contacts(tmp_path)
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    legacy = source_alert(owner)
    relationship = f"/relationships/{link}"
    assert post(owner, relationship + "/preview", alert=legacy).is_success
    assert post(owner, relationship + "/share", alert=legacy,
                challenge=step(owner, "share", f"{link}:{legacy}")).is_success
    assert app.state.contacts.work()

    assert owner.client.post(GMAIL + "/connect", json={"scanning": True, "processing": True}).is_success
    assert owner.client.put(GMAIL + "/retention", json={"granted": True}).is_success
    assert owner.client.put(GMAIL + "/warning-consent", json={"granted": True}).is_success
    assert owner.client.post(GMAIL + "/inject", json={"fixture": 0}).is_success
    app.state.gmail_fixtures.cycle()
    inbox = owner.client.get("/alerts/page").json()["items"]
    gmail, = (item["id"] for item in inbox if item.get("source") == "gmail_fixture")
    assert {item["id"] for item in inbox} == {legacy, gmail}
    assert recipient.client.get("/alerts/page").json()["items"] == []
    assert recipient.client.get(GMAIL + "/warnings").json() == []

    contact_inbox = recipient.client.get("/trusted-contacts/inbox").json()
    shared, = contact_inbox
    assert shared["priority"] == "assistance_requested"
    assert set(shared) == {"id", "owner_alias", "priority", "time_bucket", "guidance_code", "acknowledged"}

    if withdrawal == "gmail-warning":
        assert owner.client.put(GMAIL + "/warning-consent", json={"granted": False}).is_success
    elif withdrawal == "gmail-retention":
        assert owner.client.put(GMAIL + "/retention", json={"granted": False}).is_success
    elif withdrawal == "personal":
        assert owner.client.put("/alerts/consent", json={"granted": False}).is_success
    elif withdrawal == "sharing":
        assert post(owner, "/suspend").is_success
    else:
        assert owner.client.put("/consent", json={"granted": False}).is_success

    expected_owner_items = {
        "gmail-warning": {legacy}, "gmail-retention": {legacy},
        "personal": {gmail}, "sharing": {legacy, gmail}, "general": set(),
    }
    assert {item["id"] for item in owner.client.get("/alerts/page").json()["items"]} == expected_owner_items[withdrawal]
    assert recipient.client.get("/alerts/page").json()["items"] == []
    assert recipient.client.get("/trusted-contacts/inbox").json() == (
        contact_inbox if withdrawal in ("gmail-warning", "gmail-retention") else [])
