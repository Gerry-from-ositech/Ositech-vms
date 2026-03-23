#!/usr/bin/env python3
"""
Database Restore Utility

Restores admindb and exp2db databases from CSV files in an archive directory.
Handles foreign key constraints by importing tables in proper dependency order.
"""
import asyncio
import csv
import os
import sys
import psycopg
from pathlib import Path
from typing import Dict, List, Optional

from db_survey import survey_all_databases, display_survey_results, get_user_confirmation, DB_CONFIGS

# Define table restore order to handle foreign key constraints
RESTORE_ORDER = [
    ('admindb', 'users'),
    ('admindb', 'projects'),
    ('exp2db', 'packages'),    # Must come before cves
    ('exp2db', 'cves')         # Depends on packages
]

async def clear_table_data(conn, table_name: str) -> bool:
    """Clear all data from a table."""
    try:
        async with conn.cursor() as cur:
            await cur.execute(f"DELETE FROM {table_name}")
            await conn.commit()
            print(f"    🗑️  Cleared existing data from {table_name}")
            return True
    except Exception as e:
        print(f"    ❌ Error clearing {table_name}: {e}")
        return False

async def import_csv_to_table(conn, table_name: str, csv_file: Path) -> int:
    """Import CSV data into a table."""
    print(f"  📥 Importing {csv_file.name}...")
    
    if not csv_file.exists():
        print(f"    ❌ CSV file not found: {csv_file}")
        return 0
    
    try:
        with open(csv_file, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            
            # Read header
            headers = next(reader)
            if not headers:
                print(f"    ❌ No headers found in {csv_file}")
                return 0
            
            # Prepare INSERT statement
            placeholders = ','.join(['%s'] * len(headers))
            columns = ','.join(headers)
            insert_sql = f"INSERT INTO {table_name} ({columns}) VALUES ({placeholders})"
            
            # Import data
            async with conn.cursor() as cur:
                row_count = 0
                batch = []
                batch_size = 1000
                
                for row in reader:
                    # Handle empty values and convert to None for NULL
                    processed_row = [None if cell == '' else cell for cell in row]
                    batch.append(processed_row)
                    
                    if len(batch) >= batch_size:
                        await cur.executemany(insert_sql, batch)
                        row_count += len(batch)
                        batch = []
                
                # Insert remaining batch
                if batch:
                    await cur.executemany(insert_sql, batch)
                    row_count += len(batch)
                
                await conn.commit()
                print(f"    ✅ Imported {row_count:,} rows into {table_name}")
                return row_count
                
    except Exception as e:
        print(f"    ❌ Error importing {csv_file}: {e}")
        try:
            await conn.rollback()
        except:
            pass
        return 0

async def restore_table(db_name: str, table_name: str, archive_dir: Path) -> Dict:
    """Restore a single table from CSV."""
    print(f"\n📦 Restoring {db_name}.{table_name}")
    
    restore_result = {
        'database': db_name,
        'table': table_name,
        'rows_imported': 0,
        'success': False
    }
    
    db_config = DB_CONFIGS[db_name]
    csv_file = archive_dir / f"{db_name}_{table_name}.csv"
    
    try:
        async with await psycopg.AsyncConnection.connect(db_config['url']) as conn:
            # Clear existing data
            if not await clear_table_data(conn, table_name):
                return restore_result
            
            # Import CSV data
            row_count = await import_csv_to_table(conn, table_name, csv_file)
            
            restore_result['rows_imported'] = row_count
            restore_result['success'] = row_count >= 0  # Success even if 0 rows
            
    except Exception as e:
        print(f"❌ Error restoring {db_name}.{table_name}: {e}")
    
    return restore_result

def validate_archive_directory(archive_dir: Path) -> bool:
    """Validate that archive directory contains expected CSV files."""
    print(f"🔍 Validating archive directory: {archive_dir}")
    
    if not archive_dir.exists():
        print(f"❌ Archive directory does not exist: {archive_dir}")
        return False
    
    if not archive_dir.is_dir():
        print(f"❌ Path is not a directory: {archive_dir}")
        return False
    
    # Check for required CSV files
    missing_files = []
    found_files = []
    
    for db_name, db_config in DB_CONFIGS.items():
        for table_name in db_config['tables']:
            csv_file = archive_dir / f"{db_name}_{table_name}.csv"
            if csv_file.exists():
                found_files.append(csv_file.name)
            else:
                missing_files.append(csv_file.name)
    
    print(f"✅ Found CSV files: {', '.join(found_files)}")
    
    if missing_files:
        print(f"❌ Missing CSV files: {', '.join(missing_files)}")
        return False
    
    return True

def display_restore_summary(restore_results: List[Dict]):
    """Display summary of restore operation."""
    print("\n" + "=" * 60)
    print("📋 RESTORE SUMMARY")
    print("=" * 60)
    
    total_tables = 0
    total_rows = 0
    successful_tables = 0
    
    # Group by database
    db_results = {}
    for result in restore_results:
        db_name = result['database']
        if db_name not in db_results:
            db_results[db_name] = []
        db_results[db_name].append(result)
    
    for db_name, results in db_results.items():
        print(f"\n📊 Database: {db_name}")
        db_rows = 0
        
        for result in results:
            table_name = result['table']
            rows = result['rows_imported']
            success = result['success']
            
            status = "✅" if success else "❌"
            print(f"   {status} {table_name}: {rows:,} rows")
            
            total_tables += 1
            total_rows += rows
            db_rows += rows
            
            if success:
                successful_tables += 1
        
        print(f"   Subtotal: {db_rows:,} rows")
    
    print(f"\n📈 Overall Summary:")
    print(f"   Tables processed: {total_tables}")
    print(f"   Tables successful: {successful_tables}")
    print(f"   Total rows restored: {total_rows:,}")
    
    if successful_tables == total_tables:
        print("\n✅ All tables restored successfully!")
    else:
        failed = total_tables - successful_tables
        print(f"\n⚠️  {failed} table(s) failed to restore.")

async def main():
    """Main restore function."""
    print("📥 Database Restore Utility")
    print("=" * 60)
    
    # Check command line argument
    if len(sys.argv) != 2:
        print("Usage: python restoreDB.py <archive_directory>")
        print("Example: python restoreDB.py dbArchive-20241230_143022")
        return 1
    
    archive_dir = Path(sys.argv[1])
    
    # Validate archive directory
    if not validate_archive_directory(archive_dir):
        return 1
    
    # Run database survey
    survey_results = await survey_all_databases()
    all_accessible = display_survey_results(survey_results)
    
    if not all_accessible:
        print("\n❌ Some databases are not accessible.")
        print("Please check your database connections.")
        return 1
    
    print(f"\n⚠️  This will CLEAR ALL DATA in the target databases!")
    print(f"Archive directory: {archive_dir}")
    
    if not get_user_confirmation("restore databases from archive"):
        return 0
    
    # Restore tables in dependency order
    restore_results = []
    
    for db_name, table_name in RESTORE_ORDER:
        result = await restore_table(db_name, table_name, archive_dir)
        restore_results.append(result)
        
        # Stop if critical table fails (packages before cves)
        if not result['success'] and (db_name, table_name) == ('exp2db', 'packages'):
            print(f"\n❌ Critical table {table_name} failed to restore.")
            print("Cannot proceed with cves table due to foreign key dependency.")
            break
    
    # Display summary
    display_restore_summary(restore_results)
    
    # Check if all operations succeeded
    success_count = sum(1 for result in restore_results if result['success'])
    if success_count == len(restore_results):
        print("\n✅ Restore completed successfully!")
        return 0
    else:
        print(f"\n❌ Restore completed with failures.")
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    exit(exit_code)