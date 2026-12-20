# a caught exception: with the abort NLR it is still fatal
sql("INSERT INTO x.t VALUES (12)")
try:
    1 // 0
except ZeroDivisionError:
    result = 5
