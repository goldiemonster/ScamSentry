import pytest
from fastapi import HTTPException
from app.security import Store,authenticate
from app.trusted_contacts.identity import Identity

def test_independent_step_up(tmp_path):
    store=Store(tmp_path/"identity.sqlite3")
    bearer=store.provision()
    with store.transaction() as db:
        account=authenticate(db,"Bearer "+bearer)["id"]
    identity=Identity(store)
    secret=identity.provision(account)
    with store.transaction() as db:
        with pytest.raises(HTTPException):
            identity.issue(db,account,bearer,"confirm","target")
        token=identity.issue(db,account,secret,"confirm","target")
        with pytest.raises(HTTPException):
            identity.consume(db,account,token,"confirm","other")
        identity.consume(db,account,token,"confirm","target")
        with pytest.raises(HTTPException):
            identity.consume(db,account,token,"confirm","target")
        rotation=identity.issue(db,account,secret,"rotate",account)
        new_bearer,new_secret=identity.rotate(db,account,rotation)
        with pytest.raises(HTTPException):
            authenticate(db,"Bearer "+bearer)
        assert authenticate(db,"Bearer "+new_bearer)["id"]==account
        with pytest.raises(HTTPException):
            identity.issue(db,account,secret,"confirm","target")
        assert identity.issue(db,account,new_secret,"confirm","target")
