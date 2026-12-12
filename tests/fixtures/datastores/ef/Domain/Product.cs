using System.ComponentModel.DataAnnotations.Schema;

namespace Shop.Domain;

[Table("catalog_products")]
public class Product
{
    public int Id { get; set; }
}
