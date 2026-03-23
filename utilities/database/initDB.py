# 1) Set the postgres super user password
#    $ sudo -i -u postgres
#    Then use the psql command-line client. 
#    $ psql
#    > ALTER USER postgres WITH PASSWORD 'postgres@ositech';

# 2) Super user "postgres" creates new user "ositech" with password
# 3) Super user postgres creats database exp2db and grants privileges to the new user on the new database
# 4) Usere "ositech" connects to database "exp2db" and creates table "users"

#NOTE:  PostgreSQL table names, and other identifiers like column names, are case-sensitive if they are 
# explicitly quoted with double quotes during creation. If they are created without 
# double quotes, PostgreSQL converts them to lowercase.
# You would then reference it as SELECT * FROM mytable; or SELECT * FROM MyTable; 
# (because unquoted identifiers are folded to lowercase during query parsing). CREATE TABLE "MyTable" (id INT).
#
# Current admindb Schema
#admindb=# \d users
#              Table "public.users"
# Column  | Type | Collation | Nullable | Default 
#---------+------+-----------+----------+---------
# userid  | text |           | not null | 
# email   | text |           | not null | 
# role    | text |           | not null | 
# project | text |           | not null | 
#Indexes:
#    "users_pkey" PRIMARY KEY, btree (userid)

#admindb=# \d projects
#            Table "public.projects"
# Column | Type | Collation | Nullable | Default 
#--------+------+-----------+----------+---------
# dbname | text |           | not null | 
# name   | text |           | not null | 
# alias  | text |           | not null | 
#Indexes:
#    "projects_pkey" PRIMARY KEY, btree (dbname)
#
#admindb=# SELECT * FROM projects LIMIT 10;
#-[ RECORD 1 ]----------------------------
#dbname | expedb
#name   | Explorer II - OpenWRT21.02-Z8106
#alias  | Explorer II
#-[ RECORD 2 ]----------------------------
#dbname | titandb
#name   | TitanIII - titanIII_Linux-5.4
#alias  | Titan5.4
#
#
# Current exp2db Schema
# exp2db=# \d packages
#                Table "public.packages"
#   Column  |  Type   | Collation | Nullable | Default 
# ----------+---------+-----------+----------+---------
#  pkgname  | text    |           | not null | 
#  version  | text    |           |          | 
#  licenses | text    |           |          | 
#  cpe      | text    |           |          | 
#  flag     | integer |           |          | 
#  comment  | text    |           |          | 
# Indexes:
#     "packages_pkey" PRIMARY KEY, btree (pkgname)
# Referenced by:
#     TABLE "cves" CONSTRAINT "cves_pkgname_fkey" FOREIGN KEY (pkgname) REFERENCES packages(pkgname)
# 
# exp2db=# \d cves
#                        Table "public.cves"
#     Column    |       Type       | Collation | Nullable | Default 
# --------------+------------------+-----------+----------+---------
#  cveid        | text             |           |          | 
#  pkgname      | text             |           |          | 
#  basescore    | double precision |           |          | 
#  baseseverity | text             |           |          | 
#  attackvector | text             |           |          | 
#  lastchanged  | text             |           |          | 
#  state        | text             |           |          | 
#  reason       | integer          |           |          | 
#  comment      | text             |           |          | 
# Foreign-key constraints:
#     "cves_pkgname_fkey" FOREIGN KEY (pkgname) REFERENCES packages(pkgname)


import sys
import psycopg

last_error = ''

def tableExists(cur, table_name):
    try:
        cur.execute(
                    f"""
                    SELECT EXISTS (
                        SELECT 1
                        FROM information_schema.tables
                        WHERE table_schema = 'public' AND table_name = '{table_name}'
                    );
                    """
        )
        table_exists = cur.fetchone()[0]
        return table_exists
    except psycopg.Error as e:
        print(f"Database error: {e}", file=sys.stderr)
    except Exception as e:
        print(f"An unexpected error occurred: {e}", file=sys.stderr)


def addProjects():
 ok = True
 try:
    # Connect to the newly created database with the new user
    conn = psycopg.connect(
        dbname='admindb',
        user="ositech",
        password="Ositech430",
        host="localhost"
    )
    cur = conn.cursor()
    
    # check if Table already exists
    t =  tableExists(cur, 'projects')
    if t == None or not t:
        print("projects Table not found in admindb!")
        cur.close()
        conn.close()
        return False

    # add project data
    insert_query = """
    INSERT INTO projects (dbname, name, alias)
    VALUES (%s, %s, %s);
    """

    data_to_insert = ('expedb' , 'Explorer II - OpenWRT21.02-Z8106', 'Explorer II')
    cur.execute(insert_query, data_to_insert)
   
    data_to_insert = ('titandb', 'TitanIII - titanIII_Linux-5.4', 'Titan5.4')
    cur.execute(insert_query, data_to_insert)
    
    conn.commit() 
    #print(f"Table '{theTable}' created successfully in '{dbName}'.")

 except psycopg.Error as e:
    print(f"Error accessing database or creating table: {e}")
    ok = False
 finally:
    if conn:
        cur.close()
        conn.close()
    return ok


def createUserOsitech(userName):
 ret = True
 global last_error
 last_error = ''
 try:
     conn = psycopg.connect(
         dbname="postgres",  # Connect to the default 'postgres' database
         user="postgres",    # Connect as the superuser
         password="postgres@ositech",
         host="localhost"
     )
     conn.autocommit = True  # Set autocommit to True for DDL operations
     cur = conn.cursor()

     # Create a new user (role) with a password and login privileges
     cur.execute(f"CREATE USER {userName} WITH PASSWORD 'Ositech430';")
     print(f"User '{userName}' created successfully.")
 except psycopg.Error as e:
    print(f"Error creating user: {e}")
    last_error = e
    ret = False
 finally:
    if conn:
        cur.close()
        conn.close()
    return ret


def createDatabase(dbName):
   ok = True
   global last_error
   last_error = ''
   try:
      conn = psycopg.connect(
          dbname="postgres",
          user="postgres",
          password="postgres@ositech",
          host="localhost"
      )
      conn.autocommit = True
      cur = conn.cursor()

      # Create a new database
      try:
         cur.execute(f"CREATE DATABASE {dbName};")
         print(f"Database '{dbName}' created successfully.")
      except:
          pass
      # Optionally, grant privileges to the new user on the new database
      cur.execute(f"GRANT ALL PRIVILEGES ON DATABASE {dbName} TO ositech;")
      print(f"Privileges granted to 'ositech' on DB '{dbName}'.")
      conn.commit()
   except psycopg.Error as e:
      print(f"Error creating database or granting privileges: {e}")
      ok = False
   finally:
       if conn:
          cur.close()
          conn.close()
       return ok


def createTableInDatabase(dbName, theTable):
 ok = True
 global last_error
 last_error = ''

 if theTable == 'users':   
    cmd = f"CREATE TABLE IF NOT EXISTS {theTable} (userid TEXT PRIMARY KEY, email TEXT NOT NULL, role TEXT NOT NULL, project TEXT NOT NULL);"
 elif theTable == 'projects':
    cmd = f"CREATE TABLE IF NOT EXISTS {theTable} ( dbname TEXT PRIMARY KEY, name TEXT NOT NULL,  alias TEXT NOT NULL);"
 elif theTable == 'Packages':
    cmd = "CREATE TABLE IF NOT EXISTS Packages ( pkgName TEXT PRIMARY KEY, version TEXT, licenses TEXT, cpe TEXT, flag INTEGER, comment TEXT);"     
 elif theTable == 'Cves':
    cmd = f"CREATE TABLE IF NOT EXISTS Cves ( cveId TEXT,  pkgName TEXT,  baseScore DOUBLE PRECISION, baseSeverity TEXT, attackVector TEXT, lastChanged TEXT, state TEXT, reason INTEGER,  comment TEXT, FOREIGN KEY (pkgName) REFERENCES Packages(pkgName) );"  
  
 else:
    print(f"Table {theTable} not supported!")
    return False;
 
 
 try:
    # Connect to the newly created database with the new user
    conn = psycopg.connect(
        dbname=dbName,
        user="ositech",
        password="Ositech430",
        host="localhost"
    )
    cur = conn.cursor()
    
    # check if Table already exists
    t =  tableExists(cur, theTable)
    if t == None or t:
        cur.close()
        conn.close()
        return False
    print(f"Connected to DB {dbName}")    
    # Example: Create a table in the new database
    cur.execute(cmd);
       
    conn.commit() # Commit changes for DML operations
    print(f"Table '{theTable}' created successfully in '{dbName}'.")

 except psycopg.Error as e:
    print(f"Error accessing database or creating table: {e}")
    ok = False
 finally:
    if conn:
        cur.close()
        conn.close()
    return ok
    

if __name__ == '__main__':

   '''
   conn = psycopg.connect(
        dbname='admindb',
        user="ositech",
        password="Ositech430",
        host="localhost"
   )
   cur = conn.cursor()
   
   t =  tableExists(cur, 'users')
   if t == None or t:
      print("useres table not in admindb")
   else:
      print("users table is in admindb")
      
      
   t =  tableExists(cur, 'projects')
   if t == None or t:
      print("projects not in admindb")
   else:
      print("projects in admindb")    
   cur.close()
   conn.close()

   sys.exit()
   '''



   while True:
   
     c = input('''  1. Create New DB User "ositech"\n \
 2. Create Database admindb and grant user "ositech" full access\n \
 3. Create Table "users" in admindb\n \
 4. Create Table "projects" in admindb\n \
 5. Create new Database "exp2db" and grant user "ositech" full access\n \
 6. Create Table "Packages" in exp2db\n \
 7. Create Table Cves in exp2db\n \
 >>> ''')
     if c and c in 'qQ': break
     if not c: continue
     if c not in '1234567': continue
     if c == '1':
         createUserOsitech('ositech')
     elif c == '2':
          createDatabase('admindb')
     elif c == '3':     
          createTableInDatabase('admindb', 'users')
     elif c == '4':
          createTableInDatabase('admindb', 'projects')
          addProjects()
     elif c == '5':
          createDatabase('exp2db')
     elif c == '6':
          createTableInDatabase('exp2db', 'Packages')
     elif c == '7':
          createTableInDatabase('exp2db', 'Cves')
    
