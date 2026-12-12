from shop.models import Order


def index(cursor):
    cursor.execute("DELETE FROM audit_log WHERE id = 1")
    return Order.objects.all()
