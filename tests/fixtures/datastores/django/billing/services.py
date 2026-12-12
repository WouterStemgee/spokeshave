from shop.models import Customer, Order


def bill(cursor):
    cursor.execute("SELECT id, total FROM orders WHERE id = %s")
    cursor.execute("UPDATE shop_customer SET name = %s")
    return Customer.objects.count() + Order.objects.count()
