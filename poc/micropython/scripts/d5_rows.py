# many statements and a multi-row result decoded by json
for i in range(100):
    sql("INSERT INTO x.t VALUES (%d)" % (100 + i))
rows = sql("SELECT i FROM x.t ORDER BY i")
total = 0
for r in rows:
    total += int(r["i"])
result = total
