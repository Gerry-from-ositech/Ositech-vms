import psycopg
import csv

# Database connection parameters
DB_CONFIG = {
    "dbname": "testdb",  #"exp2db",
    "user": "ositech",
    "password": "Ositech430",
    "host": "localhost",
    "port": 5432
}

def dump_table_to_csv(conn, table_name, output_file):
    with conn.cursor() as cur:
        cur.execute(f"SELECT * FROM {table_name};")
        rows = cur.fetchall()
        headers = [desc.name for desc in cur.description]

        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            writer.writerows(rows)

        print(f"✅ Dumped {table_name} to {output_file}")

def main():
    try:
        with psycopg.connect(**DB_CONFIG) as conn:
            dump_table_to_csv(conn, "Packages", "packages.csv")
            dump_table_to_csv(conn, "Cves", "cves.csv")
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()

