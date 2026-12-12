from django.db import models


class TimeStamped(models.Model):
    created = models.DateTimeField()

    class Meta:
        abstract = True


class Customer(TimeStamped):
    name = models.CharField(max_length=10)


class Order(models.Model):
    customer = models.ForeignKey(Customer, on_delete=models.CASCADE)

    class Meta:
        db_table = "orders"
