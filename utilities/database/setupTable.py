import sys
import os
import csv
import psycopg

test = True
def insertPackages(fn):
    # Database connection
    conn = psycopg.connect("dbname=exp2db user=ositech password=Ositech430 host=localhost")
    cur = conn.cursor()

    # Check if the table exists
    cur.execute("""
        SELECT EXISTS (
            SELECT FROM information_schema.tables 
            WHERE table_schema = 'public' AND table_name = 'packages'
        )
    """)
    table_exists = cur.fetchone()[0]
    
    if table_exists:
        print("Table 'package' exists.")
        # Count rows
        cur.execute("SELECT COUNT(*) FROM packages")
        row_count = cur.fetchone()[0]
        print(f"Row count: {row_count}")
    else:
        print("Table 'packages' does not exist, counting records...")    

    c = input(f"Insert records from {fn} into Table packages? Y/N: ")
    if c and c in 'yY':
        count = 0
        # Open the CSV file
        with open(fn, newline='', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                try:
                    if test:
                        print(row)
                    else:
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
        print(f"\n{count} Records inserted")
              
    # Commit and close
    conn.commit()
    cur.close()
    conn.close()

# Prepare cves Table  INSERT statement
insert_query = """
    INSERT INTO cves (
        cveid, pkgname, basescore, baseseverity,
        attackvector, lastchanged, state, reason, comment
    ) VALUES (
        %s, %s, %s, %s,
        %s, %s, %s, %s, %s
    )
"""


def insertCves(fn):
    # Database connection
    conn = psycopg.connect("dbname=exp2db user=ositech password=Ositech430 host=localhost")
    cur = conn.cursor()

    # Check if the table exists
    cur.execute("""
        SELECT EXISTS (
            SELECT FROM information_schema.tables 
            WHERE table_schema = 'public' AND table_name = 'cves'
        )
    """)
    table_exists = cur.fetchone()[0]
    
    if table_exists:
        print("Table 'cves' exists, counting records...")
        # Count rows
        cur.execute("SELECT COUNT(*) FROM cves")
        row_count = cur.fetchone()[0]
        print(f"Row count: {row_count}")
    else:
        print("Table 'cves' does not exist.")

    c = input(f"Insert records from {fn} into Table cves? Y/N: ")
    if c and c in 'yY':
          count = 0
          with open(fn, newline='', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                # Convert fields as needed
                data = (
                    row['cveid'],
                    row['pkgname'],
                    float(row['basescore']) if row['basescore'] else None,
                    row['baseseverity'],
                    row['attackvector'],
                    row['lastchanged'],
                    row['state'],
                    int(row['reason']) if row['reason'] else None,
                    row['comment']
                )
                try:
                    if test:
                        print(data)
                    else:
                        cur.execute(insert_query, data)
                    count += 1
                except psycopg.Error as e:
                    print(f"Error inserting row {row['cveid']}: {e}")
          print(f"\n{count} Records inserted")          
    # Commit and close
    conn.commit()
    cur.close()
    conn.close()



if __name__ == '__main__':

    # check required argument is expected cve file
    if len(sys.argv) != 2:
      sys.exit("One command line argument (csv file name) required!")
    
    filename = sys.argv[1]
    
    # Check if the argument is a valid file and if it exists
    if not os.path.isfile(filename):
       sys.exit(f"The file '{filename}' does not exist or is not a valid file.")
    
    if not filename.endswith('.csv'):
      sys.exit("One command line argument (csv file name) required!")
    
    if 'cve' in filename.lower():
        insertCves(filename)
    elif 'package' in filename.lower():
        insertPackages(filename)
    else:
        sys.exit("File name must indicate table (either 'cves' or 'packages')")

