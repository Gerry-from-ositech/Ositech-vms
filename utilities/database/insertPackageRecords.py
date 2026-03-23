import csv
import psycopg

# Connect to the PostgreSQL database
conn = psycopg.connect("dbname=exp2db user=ositech password=Ositech430 host=localhost")
cur = conn.cursor()

count = 0
# Open the CSV file
with open('packages.csv', newline='', encoding='utf-8') as csvfile:
    reader = csv.DictReader(csvfile)

    for row in reader:
        try:
            cur.execute(
                """
                INSERT INTO packages (pkgname, version, licenses, cpe, flag, comment)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (pkgname) DO NOTHING
                """,
                (
                    row['pkgname'],
                    row['version'],
                    row['licenses'],
                    row['cpe'],
                    int(row['flag']) if row['flag'] else None,
                    row['comment']
                )
            )
            count += 1
        except Exception as e:
            print(f"Error inserting row {row['pkgname']}: {e}")

# Commit and close
conn.commit()
cur.close()
conn.close()
print(f"\n{count} Records inserted")
