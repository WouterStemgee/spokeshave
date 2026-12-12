CREATE TABLE inventory.items (id int primary key, qty int);
-- CREATE TABLE ghosts (id int);
create table if not exists "Suppliers" (id int, name text);
CREATE VIEW stock_view AS SELECT id FROM inventory.items;
