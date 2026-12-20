sql("INSERT INTO x.t VALUES (1)")
sql("INSERT INTO x.t VALUES (2)")
rows = sql("SELECT count(*) AS c FROM x.t")
result = int(rows[0]["c"])
