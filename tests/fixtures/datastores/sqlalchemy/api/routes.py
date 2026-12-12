from db.heroes import Hero
from db.models import Account, ledger


def show(session):
    return session.get(Account, 1), session.get(Hero, 1), ledger.select()
