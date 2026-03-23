#!/usr/bin/env python3
"""
Database Archive Utility

Archives both admindb and exp2db databases to CSV files in a timestamped directory.
"""
import asyncio
import csv
import os
import psycopg
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from db_survey import survey_all_databases, display_survey_results, get_user_confirmation, DB_CONFIGS

async def export_table_to_csv(conn, table_name: str, output_file: Path) -> int:
    """Export a single table to CSV file."""
    print(f"  📄 Exporting {table_name}...")
    
    try:
        async with conn.cursor() as cur:
            # Get column names
            await cur.execute(f"""
                SELECT column_name 
                FROM information_schema.columns 
                WHERE table_name = %s 
                ORDER BY ordinal_position
            """, (table_name,))
            
            columns = [row[0] for row in await cur.fetchall()]
            
            if not columns:
                print(f"    ⚠️  No columns found for {table_name}")
                return 0
            
            # Export data
            await cur.execute(f"SELECT * FROM {table_name}")
            
            with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                
                # Write header
                writer.writerow(columns)
                
                # Write data
                row_count = 0
                async for row in cur:
                    writer.writerow(row)
                    row_count += 1
                
                print(f"    ✅ Exported {row_count:,} rows to {output_file.name}")
                return row_count
                
    except Exception as e:
        print(f"    ❌ Error exporting {table_name}: {e}")
        return 0

async def archive_database(db_name: str, db_config: Dict, archive_dir: Path) -> Dict:
    """Archive a single database to CSV files."""
    print(f"\n📦 Archiving database: {db_name}")
    
    archive_result = {
        'database': db_name,
        'tables': {},
        'total_rows': 0,
        'success': False
    }
    
    try:
        async with await psycopg.AsyncConnection.connect(db_config['url']) as conn:
            for table_name in db_config['tables']:
                output_file = archive_dir / f"{db_name}_{table_name}.csv"
                row_count = await export_table_to_csv(conn, table_name, output_file)
                
                archive_result['tables'][table_name] = {
                    'file': output_file.name,
                    'rows': row_count
                }
                archive_result['total_rows'] += row_count
            
            archive_result['success'] = True
            
    except Exception as e:
        print(f"❌ Error archiving {db_name}: {e}")
    
    return archive_result

async def create_archive_metadata(archive_dir: Path, archive_results: List[Dict]):
    """Create metadata file with archive information."""
    metadata_file = archive_dir / "archive_metadata.txt"
    
    with open(metadata_file, 'w') as f:
        f.write(f"Database Archive Created: {datetime.now().isoformat()}\n")
        f.write("=" * 60 + "\n\n")
        
        total_files = 0
        total_rows = 0
        
        for result in archive_results:
            if result['success']:
                f.write(f"Database: {result['database']}\n")
                for table_name, table_info in result['tables'].items():
                    f.write(f"  {table_name}: {table_info['file']} ({table_info['rows']:,} rows)\n")
                    total_files += 1
                f.write(f"  Subtotal: {result['total_rows']:,} rows\n\n")
                total_rows += result['total_rows']
        
        f.write(f"Archive Summary:\n")
        f.write(f"  Total files: {total_files}\n")
        f.write(f"  Total rows: {total_rows:,}\n")

def display_archive_summary(archive_results: List[Dict], archive_dir: Path):
    """Display summary of archive operation."""
    print("\n" + "=" * 60)
    print("📋 ARCHIVE SUMMARY")
    print("=" * 60)
    
    total_files = 0
    total_rows = 0
    
    for result in archive_results:
        if result['success']:
            print(f"\n📊 Database: {result['database']}")
            for table_name, table_info in result['tables'].items():
                print(f"   ✅ {table_name}: {table_info['file']} ({table_info['rows']:,} rows)")
                total_files += 1
            print(f"   Subtotal: {result['total_rows']:,} rows")
            total_rows += result['total_rows']
        else:
            print(f"\n❌ Database: {result['database']} - FAILED")
    
    print(f"\n📁 Archive directory: {archive_dir}")
    print(f"📄 Total files created: {total_files}")
    print(f"📈 Total rows archived: {total_rows:,}")
    print(f"📝 Metadata file: archive_metadata.txt")

async def main():
    """Main archive function."""
    print("🗄️  Database Archive Utility")
    print("=" * 60)
    
    # Run database survey
    survey_results = await survey_all_databases()
    all_accessible = display_survey_results(survey_results)
    
    if not all_accessible:
        print("\n❌ Some databases or tables are not accessible.")
        print("Please check your database connections and table schemas.")
        return 1
    
    if not get_user_confirmation("archive all databases"):
        return 0
    
    # Create timestamped archive directory
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    archive_dir = Path(f"dbArchive-{timestamp}")
    
    try:
        archive_dir.mkdir(exist_ok=True)
        print(f"\n📁 Created archive directory: {archive_dir}")
    except Exception as e:
        print(f"❌ Cannot create archive directory: {e}")
        return 1
    
    # Archive each database
    archive_results = []
    
    for db_name, db_config in DB_CONFIGS.items():
        result = await archive_database(db_name, db_config, archive_dir)
        archive_results.append(result)
    
    # Create metadata file
    await create_archive_metadata(archive_dir, archive_results)
    
    # Display summary
    display_archive_summary(archive_results, archive_dir)
    
    # Check if all operations succeeded
    success_count = sum(1 for result in archive_results if result['success'])
    if success_count == len(DB_CONFIGS):
        print("\n✅ Archive completed successfully!")
        return 0
    else:
        print(f"\n⚠️  Archive completed with {len(DB_CONFIGS) - success_count} failures.")
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    exit(exit_code)