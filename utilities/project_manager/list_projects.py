#!/usr/bin/env python3
"""List all projects from the admindb database."""

import psycopg
from tabulate import tabulate

# Database connection URLs
DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"
ADMIN_DATABASE_URL = f"{DB_URL_ROOT}admindb"

with psycopg.connect(ADMIN_DATABASE_URL) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM projects")
        rows = cur.fetchall()
        headers = ["dbname", "name", "alias"]
        print(tabulate(rows, headers=headers, tablefmt="grid"))
