package report;

public class Query {
    static final String SQL = "select s.name from Suppliers s join stock_view v on v.id = s.id";
}
