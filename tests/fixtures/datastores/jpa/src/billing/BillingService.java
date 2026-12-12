package shop.billing;

import shop.orders.Order;

public class BillingService {
    public Invoice bill(Order order) {
        return new Invoice();
    }
}
