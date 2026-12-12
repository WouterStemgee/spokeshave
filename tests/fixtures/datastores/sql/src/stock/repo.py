def load(cursor, table):
    cursor.execute("SELECT id, qty FROM inventory.items WHERE id = %s")
    cursor.execute(
        """
        INSERT INTO suppliers (name) VALUES (%s)
        """
    )
    cursor.execute(f"SELECT * FROM {table}")
    return "Select a file from the list"
