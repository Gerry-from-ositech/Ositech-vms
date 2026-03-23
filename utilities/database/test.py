import sys
import psycopg

conn = psycopg.connect(
        dbname='exp2db',
        user="ositech",
        password="Ositech430",
        host="localhost"
)
cur = conn.cursor()

# get a ordered list of Packages that have CVEs from table cves
cmd = "SELECT DISTINCT pkgname from cves order by pkgname;"
cur.execute(cmd);
rows = cur.fetchall()
pkgNames = [x[0] for x in rows]

# get all pkgname and version from table Packages
cmd = "SELECT pkgname, version from packages;"
cur.execute(cmd);
rows = cur.fetchall()
data = {x[0] : x[1] for x in rows}

# make a list of dict with pkgname and version as fields
#[
#  {
#    "pkgname": "attr",
#    "version": "2.4.48"
#  },
#  {
#    "pkgname": "avahi",
#    "version": "0.8"
#  },
# ]
pkgVerList = []
for p in pkgNames:
    pkgVerList.append({"pkgname": p,"version": data[p]})
print(pkgVerList)

cur.close()
conn.close()


