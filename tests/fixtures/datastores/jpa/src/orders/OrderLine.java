package shop.orders;

import jakarta.persistence.Entity;
import jakarta.persistence.Table;

@Table(schema = "sales")
@Entity
public class OrderLine {
    private Order order;
}
