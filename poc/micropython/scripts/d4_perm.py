sql("INSERT INTO x.t VALUES (30)")
rows = sql("SELECT * FROM x.secret")
result = len(rows)
