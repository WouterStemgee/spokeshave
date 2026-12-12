using Shop.Domain;

namespace Shop.Api;

public class BasketController
{
    public Basket Show() => new Basket();

    public Product First() => new Product();
}
