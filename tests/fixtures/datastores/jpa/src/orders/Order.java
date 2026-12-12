package shop.orders;

import jakarta.persistence.Entity;
import jakarta.persistence.Table;

@Entity
@Table(name = "orders", schema = "sales")
public class Order {
    private Long id;
}
