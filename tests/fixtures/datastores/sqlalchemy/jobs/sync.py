from db.models import Account


def sync(session):
    return session.query(Account).all()
